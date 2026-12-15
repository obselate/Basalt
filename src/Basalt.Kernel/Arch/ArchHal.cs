using System.Runtime.CompilerServices;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch
{
    /// <summary>Provides the architecture-neutral Ring-0 Hardware Abstraction Layer contract isolating machine-specific boot, clock, console, and SMP operations.</summary>
    internal static unsafe class ArchHal
    {
        /// <summary>Gets the expected PE32+ COFF machine identifier for Ring-3 executables on this architecture.</summary>
        internal static ushort ExpectedPeMachine => ArchHalBackend.ExpectedPeMachine;

        /// <summary>Gets the count of online logical processors initialized by SMP bring-up.</summary>
        internal static uint OnlineCpuCount => ArchHalBackend.OnlineCpuCount;

        /// <summary>Gets the calibrated monotonic cycle counter frequency in Hertz.</summary>
        internal static ulong CycleFrequencyHz => ArchHalBackend.CycleFrequencyHz;

        /// <summary>Gets the cumulative count of completed cross-core TLB shootdown IPI acknowledgements.</summary>
        internal static ulong CompletedTlbIpiAcks => ArchHalBackend.CompletedTlbIpiAcks;

        /// <summary>Gets the cumulative count of hardware IOMMU translation or interrupt-remapping faults observed.</summary>
        internal static ulong TotalIommuHardwareFaults => ArchHalBackend.TotalIommuHardwareFaults;

        /// <summary>Initializes the early boot serial output port.</summary>
        internal static void InitializeEarlySerial() => ArchHalBackend.InitializeEarlySerial();

        /// <summary>Reads the monotonic hardware cycle counter.</summary>
        /// <returns>Current 64-bit monotonic cycle count.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ulong ReadCycleCounter() => ArchHalBackend.ReadCycleCounter();

        /// <summary>Arms the local processor's one-shot deadline timer for <paramref name="deadlineTicks"/>.</summary>
        /// <param name="deadlineTicks">Absolute monotonic cycle deadline.</param>
        internal static void ArmOneShotDeadline(ulong deadlineTicks) => ArchHalBackend.ArmOneShotDeadline(deadlineTicks);

        /// <summary>Disarms the local processor's one-shot timer.</summary>
        internal static void DisarmTimer() => ArchHalBackend.DisarmTimer();

        /// <summary>Sends a reschedule inter-processor interrupt to logical processor <paramref name="targetCpuId"/>.</summary>
        /// <param name="targetCpuId">Zero-based destination logical processor identifier.</param>
        internal static void SendRescheduleIpi(uint targetCpuId) => ArchHalBackend.SendRescheduleIpi(targetCpuId);

        /// <summary>Halts all other online logical processors prior to system reset or fatal halt.</summary>
        internal static void HaltOtherCpus() => ArchHalBackend.HaltOtherCpus();

        /// <summary>Enables maskable interrupts, halts until the next interrupt arrives, and clears interrupts on return.</summary>
        internal static void EnableIrqsAndHaltOnce() => ArchHalBackend.EnableIrqsAndHaltOnce();

        /// <summary>Verifies the baseline 64-bit processor and firmware ACPI floor prior to ExitBootServices.</summary>
        /// <param name="systemTable">UEFI System Table pointer.</param>
        /// <returns>True when mandatory architecture features and firmware tables are present.</returns>
        internal static bool VerifyCpuAndFirmwareFloor(EfiSystemTable* systemTable) => ArchHalBackend.VerifyCpuAndFirmwareFloor(systemTable);

        /// <summary>Builds higher-half W^X kernel page tables, applies PE32+ relocations, and activates virtual memory.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="memMapSize">Valid byte length of <paramref name="memMapBuffer"/>.</param>
        /// <param name="descriptorSize">Stride in bytes between consecutive UEFI memory descriptors.</param>
        /// <param name="appliedRelocs">Receives the count of applied DIR64 relocations.</param>
        /// <returns>True when higher-half activation and W^X auditing succeeded.</returns>
        internal static bool PrepareHigherHalfAndActivate(
            byte* memMapBuffer,
            nuint memMapSize,
            nuint descriptorSize,
            out ulong appliedRelocs)
        {
            return ArchHalBackend.PrepareHigherHalfAndActivate(memMapBuffer, memMapSize, descriptorSize, out appliedRelocs);
        }

        /// <summary>Initializes processor interrupt tables and BSP per-CPU state after higher-half entry.</summary>
        internal static void InitializeInterruptsAndBsp() => ArchHalBackend.InitializeInterruptsAndBsp();

        /// <summary>Brings all secondary logical processors online in permanent higher-half mode.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="memMapSize">Valid byte length of <paramref name="memMapBuffer"/>.</param>
        /// <param name="descriptorSize">Stride in bytes between consecutive UEFI memory descriptors.</param>
        /// <returns>True when all discovered processors are online.</returns>
        internal static bool InitializeSmp(byte* memMapBuffer, nuint memMapSize, nuint descriptorSize) => ArchHalBackend.InitializeSmp(memMapBuffer, memMapSize, descriptorSize);

        /// <summary>Discovers PCIe endpoints and initializes hardware IOMMU default-deny isolation after SMP bring-up.</summary>
        internal static void InitializeIommuAfterSmp() => ArchHalBackend.InitializeIommuAfterSmp();

        /// <summary>Drains any asynchronous hardware IOMMU fault records queued from interrupt context.</summary>
        internal static void DrainPendingIommuFaults() => ArchHalBackend.DrainPendingIommuFaults();

        /// <summary>Writes an ASCII string to the early serial telemetry stream.</summary>
        /// <param name="text">ASCII string to write.</param>
        internal static void SerialWrite(string text) => ArchHalBackend.SerialWrite(text);

        /// <summary>Writes an ASCII line terminated by CRLF to the early serial telemetry stream.</summary>
        /// <param name="text">ASCII string line.</param>
        internal static void SerialWriteLine(string text) => ArchHalBackend.SerialWriteLine(text);

        /// <summary>Writes a 64-bit unsigned integer as 0x-prefixed uppercase hexadecimal to serial output.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteHex(ulong value) => ArchHalBackend.SerialWriteHex(value);

        /// <summary>Writes a 64-bit unsigned integer in base 10 to serial output.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteDec(ulong value) => ArchHalBackend.SerialWriteDec(value);

        /// <summary>Writes a raw ASCII byte buffer directly to serial output.</summary>
        /// <param name="buffer">Pointer to ASCII bytes.</param>
        /// <param name="length">Number of bytes to emit.</param>
        internal static void SerialWriteAsciiBuffer(byte* buffer, int length) => ArchHalBackend.SerialWriteAsciiBuffer(buffer, length);
    }
}
