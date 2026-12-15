using System.Runtime.CompilerServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch
{
    /// <summary>Implements <see cref="ArchHal"/> for 64-bit x86_64 processors (UEFI, ACPI MADT/X2APIC, PML4, and VT-d/AMD-Vi).</summary>
    internal static unsafe class ArchHalBackend
    {
        /// <summary>Gets the COFF machine code for x86_64 PE32+ executables (0x8664).</summary>
        internal static ushort ExpectedPeMachine => PageTables.ExpectedPeMachine;

        /// <summary>Gets the count of online logical x86_64 processors.</summary>
        internal static uint OnlineCpuCount => CpuLocal.OnlineCpuCount > 0u ? CpuLocal.OnlineCpuCount : 1u;

        /// <summary>Gets the calibrated TSC frequency in Hertz.</summary>
        internal static ulong CycleFrequencyHz => LocalApic.TscHz != 0UL ? LocalApic.TscHz : 2_000_000_000UL;

        /// <summary>Gets the cumulative count of completed cross-core TLB shootdown IPI acknowledgements.</summary>
        internal static ulong CompletedTlbIpiAcks => TlbShootdown.CompletedIpiAcks;

        /// <summary>Gets the cumulative count of VT-d or AMD-Vi hardware faults observed.</summary>
        internal static ulong TotalIommuHardwareFaults => IommuHardware.TotalHardwareFaults;

        /// <summary>Initializes COM1 serial telemetry output.</summary>
        internal static void InitializeEarlySerial() => SerialCom1.Initialize();

        /// <summary>Reads the serialized 64-bit x86_64 Time Stamp Counter.</summary>
        /// <returns>Current 64-bit TSC tick count.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ulong ReadCycleCounter() => CpuNative.Rdtsc();

        /// <summary>Arms the Local APIC one-shot timer for <paramref name="deadlineTicks"/>.</summary>
        /// <param name="deadlineTicks">Absolute TSC deadline.</param>
        internal static void ArmOneShotDeadline(ulong deadlineTicks) => LocalApic.ArmOneShotTscDeadline(deadlineTicks);

        /// <summary>Disarms the Local APIC one-shot timer.</summary>
        internal static void DisarmTimer() => LocalApic.DisarmTimer();

        /// <summary>Sends a reschedule IPI to logical processor <paramref name="targetCpuId"/>.</summary>
        /// <param name="targetCpuId">Zero-based destination logical processor identifier.</param>
        internal static void SendRescheduleIpi(uint targetCpuId)
        {
            CpuLocalData* target = CpuLocal.GetCpuSlot(targetCpuId);
            if (target != null)
            {
                LocalApic.SendIpi(target->ApicId, LocalApic.VectorReschedule);
            }
        }

        /// <summary>Halts all secondary x86_64 logical processors.</summary>
        internal static void HaltOtherCpus() => LocalApic.HaltOtherCpus();

        /// <summary>Enables interrupts, halts for one interrupt, and disables interrupts.</summary>
        internal static void EnableIrqsAndHaltOnce() => CpuNative.EnableIrqsAndHaltOnce();

        /// <summary>Verifies the baseline x86-64-v1 CPUID floor and ACPI RSDP.</summary>
        /// <param name="systemTable">UEFI System Table pointer.</param>
        /// <returns>True when mandatory x86_64 baseline features and ACPI RSDP are valid.</returns>
        internal static bool VerifyCpuAndFirmwareFloor(EfiSystemTable* systemTable)
        {
            return CpuIdFloor.VerifyCpuIdFloor() && CpuIdFloor.VerifyAcpiRsdp(systemTable);
        }

        /// <summary>Constructs higher-half W^X PML4 tables and activates virtual memory.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="memMapSize">Valid byte length of <paramref name="memMapBuffer"/>.</param>
        /// <param name="descriptorSize">Byte stride of each UEFI memory descriptor.</param>
        /// <param name="appliedRelocs">Receives the count of rebased DIR64 relocations.</param>
        /// <returns>True when higher-half activation succeeded.</returns>
        internal static bool PrepareHigherHalfAndActivate(
            byte* memMapBuffer,
            nuint memMapSize,
            nuint descriptorSize,
            out ulong appliedRelocs)
        {
            return PageTablesBootInit.PrepareHigherHalfAndActivate(memMapBuffer, memMapSize, descriptorSize, out appliedRelocs);
        }

        /// <summary>Initializes the shared IDT and BSP per-CPU GDT/TSS/GS state.</summary>
        internal static void InitializeInterruptsAndBsp()
        {
            DescriptorTables.InitializeIdt();
            CpuLocal.InitializeBsp();
        }

        /// <summary>Parses ACPI MADT and brings all discovered x86_64 APs online.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="memMapSize">Valid byte length of <paramref name="memMapBuffer"/>.</param>
        /// <param name="descriptorSize">Byte stride of each UEFI memory descriptor.</param>
        /// <returns>True when all discovered processors are online.</returns>
        internal static bool InitializeSmp(byte* memMapBuffer, nuint memMapSize, nuint descriptorSize)
        {
            return SmpBoot.InitializeSmp(memMapBuffer, memMapSize, descriptorSize);
        }

        /// <summary>Discovers PCIe endpoints and initializes VT-d or AMD-Vi hardware IOMMUs.</summary>
        internal static void InitializeIommuAfterSmp() => IommuHardware.InitializeAfterSmp();

        /// <summary>Drains pending VT-d or AMD-Vi fault records queued from interrupt context.</summary>
        internal static void DrainPendingIommuFaults() => IommuHardware.DrainPendingFaults();

        /// <summary>Writes an ASCII string to COM1 serial output.</summary>
        /// <param name="text">ASCII string to emit.</param>
        internal static void SerialWrite(string text) => SerialCom1.Write(text);

        /// <summary>Writes an ASCII line terminated by CRLF to COM1 serial output.</summary>
        /// <param name="text">ASCII string line.</param>
        internal static void SerialWriteLine(string text) => SerialCom1.WriteLine(text);

        /// <summary>Writes a 64-bit unsigned integer as 0x-prefixed hexadecimal to COM1.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteHex(ulong value) => SerialCom1.WriteHex(value);

        /// <summary>Writes a 64-bit unsigned integer in base 10 to COM1.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteDec(ulong value) => SerialCom1.WriteDec(value);

        /// <summary>Writes a raw ASCII byte buffer directly to COM1.</summary>
        /// <param name="buffer">Pointer to ASCII bytes.</param>
        /// <param name="length">Number of bytes to emit.</param>
        internal static void SerialWriteAsciiBuffer(byte* buffer, int length) => SerialCom1.WriteAsciiBuffer(buffer, length);
    }
}
