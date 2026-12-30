using System.Runtime.CompilerServices;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch
{
    /// <summary>Provides the architecture-neutral Ring-0 Hardware Abstraction Layer contract isolating machine-specific boot, clock, console, SMP, IOMMU, and context operations.</summary>
    internal static unsafe class ArchHal
    {
        /// <summary>Gets the expected PE32+ COFF machine identifier for Ring-3 executables on this architecture.</summary>
        internal static ushort ExpectedPeMachine => ArchHalBackend.ExpectedPeMachine;

        /// <summary>Gets the byte length of the Ring-3 trampoline system-call instruction (2 for x86_64 SYSCALL, 4 for ARM64 SVC).</summary>
        internal static ulong TrampolineSyscallInstructionBytes => ArchHalBackend.TrampolineSyscallInstructionBytes;

        /// <summary>Gets the count of DIR64 PE32+ relocations applied during higher-half boot initialization.</summary>
        internal static ulong AppliedBootRelocationCount => ArchHalBackend.AppliedBootRelocationCount;

        /// <summary>Gets the count of logical processors discovered in firmware ACPI tables.</summary>
        internal static uint DiscoveredCpuCount => ArchHalBackend.DiscoveredCpuCount;

        /// <summary>Gets the count of online logical processors initialized by SMP bring-up.</summary>
        internal static uint OnlineCpuCount => ArchHalBackend.OnlineCpuCount;

        /// <summary>Gets the calibrated monotonic cycle counter frequency in Hertz.</summary>
        internal static ulong CycleFrequencyHz => ArchHalBackend.CycleFrequencyHz;

        /// <summary>Gets the cumulative count of completed cross-core TLB shootdown IPI acknowledgements.</summary>
        internal static ulong CompletedTlbIpiAcks => ArchHalBackend.CompletedTlbIpiAcks;

        /// <summary>Gets the cumulative count of hardware IOMMU translation or interrupt-remapping faults observed.</summary>
        internal static ulong TotalIommuHardwareFaults => ArchHalBackend.TotalIommuHardwareFaults;

        /// <summary>Gets whether hardware interrupt remapping is active on the current platform.</summary>
        internal static bool IsInterruptRemapActive => ArchHalBackend.IsInterruptRemapActive;

        /// <summary>Gets whether the early serial telemetry UART is present and initialized.</summary>
        internal static bool SerialIsPresent => ArchHalBackend.SerialIsPresent;

        /// <summary>Initializes the early boot serial output port.</summary>
        internal static void InitializeEarlySerial() => ArchHalBackend.InitializeEarlySerial();

        /// <summary>Discovers firmware ACPI serial console and power-control defaults early prior to boot-set checks.</summary>
        /// <param name="systemTable">Validated UEFI System Table pointer.</param>
        internal static void InitializeEarlyAcpiConsole(EfiSystemTable* systemTable) => ArchHalBackend.InitializeEarlyAcpiConsole(systemTable);

        /// <summary>Returns a pointer to the shared serial telemetry ticket spinlock.</summary>
        /// <returns>Pointer to the serial output <see cref="TicketSpinLock"/>.</returns>
        internal static TicketSpinLock* GetSerialLock() => ArchHalBackend.GetSerialLock();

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

        /// <summary>Enables maskable interrupts on the current processor.</summary>
        internal static void EnableIrqs() => ArchHalBackend.EnableIrqs();

        /// <summary>Enables maskable interrupts, halts until the next interrupt arrives, and clears interrupts on return.</summary>
        internal static void EnableIrqsAndHaltOnce() => ArchHalBackend.EnableIrqsAndHaltOnce();

        /// <summary>Configures architecture-native autonomous hardware idle and frequency scaling on the executing logical processor.</summary>
        internal static void ConfigureCurrentCoreAutonomousIdle() => ArchHalBackend.ConfigureCurrentCoreAutonomousIdle();

        /// <summary>Gets the bitmask of detected CPU hardware crypto and vector instructions for read-only Ring-3 dispatch.</summary>
        internal static ulong CpuCryptoFeatureFlags => ArchHalBackend.CpuCryptoFeatureFlags;

        /// <summary>Gets the bitmask of CPU hardware random number instructions detected on this processor.</summary>
        internal static uint HardwareEntropyFlags => ArchHalBackend.HardwareEntropyFlags;

        /// <summary>Attempts to sample one 64-bit hardware random word using CPU RDRAND/RDSEED (x86_64) or RNDR (ARM64).</summary>
        /// <param name="value">Receives the 64-bit hardware random word on success, or 0 when unavailable.</param>
        /// <returns>True when a verified hardware random word was sampled.</returns>
        internal static bool TryReadHardwareRandom64(out ulong value) => ArchHalBackend.TryReadHardwareRandom64(out value);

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

        /// <summary>Initializes per-core PCID/ASID tag caches and conditional x86_64 KPTI templates once all processors are online.</summary>
        /// <param name="forceKpti">True when boot configuration forces KPTI active on x86_64.</param>
        internal static void InitializeContextIsolationAfterSmp(bool forceKpti) => ArchHalBackend.InitializeContextIsolationAfterSmp(forceKpti);

        /// <summary>Prepares epoch-checked PCID/ASID and optional KPTI dispatch root state for an incoming Ring-3 thread dispatch.</summary>
        /// <param name="cpu">Executing processor's <see cref="CpuLocalData"/> slot.</param>
        /// <param name="taskId">One-based target task identifier.</param>
        /// <param name="taskGen">Target task object generation.</param>
        /// <param name="taskPml4Phys">Physical address of the task's kernel-side root page table.</param>
        /// <param name="mutationEpoch">Task <c>Pml4MutationEpoch</c> captured under TaskLock.</param>
        /// <param name="isPicoTask">True when the incoming task runs with <c>TaskFlags.PicoProcess</c>.</param>
        /// <returns>Encoded CR3 or TTBR0_EL1 word passed to <see cref="CpuNative.DispatchThread"/>.</returns>
        internal static ulong PrepareTaskDispatchCr3(
            CpuLocalData* cpu,
            uint taskId,
            uint taskGen,
            ulong taskPml4Phys,
            ulong mutationEpoch,
            bool isPicoTask = false)
        {
            return ArchHalBackend.PrepareTaskDispatchCr3(cpu, taskId, taskGen, taskPml4Phys, mutationEpoch, isPicoTask);
        }

        /// <summary>Clears active per-CPU PCID/ASID and KPTI dispatch tracking fields upon returning to kernel scheduler context.</summary>
        /// <param name="cpu">Executing processor's <see cref="CpuLocalData"/> slot.</param>
        internal static void ClearTaskDispatchCr3(CpuLocalData* cpu) => ArchHalBackend.ClearTaskDispatchCr3(cpu);

        /// <summary>Returns the encoded kernel root CR3 or TTBR0_EL1 word passed to <see cref="CpuNative.ReturnToCpuScheduler"/>.</summary>
        /// <returns>Encoded kernel root table register word.</returns>
        internal static ulong GetKernelSchedulerCr3() => ArchHalBackend.GetKernelSchedulerCr3();

        /// <summary>Flushes all non-global TLB translations on the executing processor and invalidates its cached context tags.</summary>
        internal static void FlushTlbLocalAll() => ArchHalBackend.FlushTlbLocalAll();

        /// <summary>Reports whether a synchronous local range shootdown leaves the executing CPU's cached context tag coherent for both kernel and user translations.</summary>
        /// <returns>True when local context-tag preservation after a range shootdown is architecturally exact.</returns>
        internal static bool CanPreserveLocalContextTagAfterRangeShootdown() => ArchHalBackend.CanPreserveLocalContextTagAfterRangeShootdown();

        /// <summary>Discovers PCIe endpoints and initializes hardware IOMMU default-deny isolation after SMP bring-up.</summary>
        internal static void InitializeIommuAfterSmp() => ArchHalBackend.InitializeIommuAfterSmp();

        /// <summary>Drains any asynchronous hardware IOMMU fault records queued from interrupt context.</summary>
        internal static void DrainPendingIommuFaults() => ArchHalBackend.DrainPendingIommuFaults();

        /// <summary>Flushes a modified IOMMU translation table cache line when hardware page-walk coherency is absent.</summary>
        /// <param name="virtAddr">Virtual address inside the modified table entry.</param>
        /// <param name="coherent">True when hardware IOMMU page walks snoop CPU caches.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void FlushIommuTableCacheLine(ulong virtAddr, bool coherent) => ArchHalBackend.FlushIommuTableCacheLine(virtAddr, coherent);

        /// <summary>Updates hardware IOMMU context or stream entry for <paramref name="bdf"/> and completes synchronous invalidation.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <param name="slptRootPhys">4 KB physical root address of the device translation table, or 0 when clearing.</param>
        /// <param name="agawCode">Address-width code (1 for 39-bit 3-level, 2 for 48-bit 4-level).</param>
        /// <param name="present">True to install the active domain translation, or false to clear to default-deny.</param>
        /// <returns>True once hardware confirmed completion of context and IOTLB invalidation.</returns>
        internal static bool IommuSyncDomain(
            byte unitIndex,
            ushort bdf,
            ushort domainId,
            ulong slptRootPhys,
            byte agawCode,
            bool present)
        {
            return ArchHalBackend.IommuSyncDomain(unitIndex, bdf, domainId, slptRootPhys, agawCode, present);
        }

        /// <summary>Executes a synchronous hardware IOTLB invalidation for <paramref name="domainId"/> on <paramref name="unitIndex"/>.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <returns>True once hardware confirmed IOTLB invalidation completion.</returns>
        internal static bool IommuSyncIotlb(byte unitIndex, ushort domainId) => ArchHalBackend.IommuSyncIotlb(unitIndex, domainId);

        /// <summary>Executes a page-selective or domain-selective synchronous IOTLB invalidation for a DMA mapping update.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <param name="iova">4 KB-aligned starting I/O virtual address.</param>
        /// <param name="pageCount">Number of contiguous 4 KB pages affected.</param>
        /// <param name="wasPresent">True when removing or replacing an existing mapping, or false for a newly mapped range.</param>
        /// <returns>True once hardware confirmed completion or no flush was required.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool IommuSyncIotlbRange(byte unitIndex, ushort domainId, ulong iova, uint pageCount, bool wasPresent)
        {
            return ArchHalBackend.IommuSyncIotlbRange(unitIndex, domainId, iova, pageCount, wasPresent);
        }

        /// <summary>Programs an interrupt-remapping or ITS LPI entry and updates the hardware PCIe MSI-X table entry.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="irteIndex">Zero-based interrupt slot index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="cpuVector">Target CPU interrupt vector or slot identifier.</param>
        /// <param name="msixEntryPhys">Physical address of the 16-byte PCIe MSI-X table entry.</param>
        /// <param name="enable">True to enable remapped delivery, or false to mask and clear the entry.</param>
        /// <returns>True once hardware confirmed completion.</returns>
        internal static bool IommuProgramIrteAndMsix(
            byte unitIndex,
            uint irteIndex,
            ushort bdf,
            byte cpuVector,
            ulong msixEntryPhys,
            bool enable)
        {
            return ArchHalBackend.IommuProgramIrteAndMsix(unitIndex, irteIndex, bdf, cpuVector, msixEntryPhys, enable);
        }

        /// <summary>Issues a hardware platform reset and halts.</summary>
        internal static void HardwareReset() => ArchHalBackend.HardwareReset();

        /// <summary>Halts all other online processors and exits the hypervisor/VM, reboots on bare metal when configured, or halts forever.</summary>
        /// <param name="exitCode">Diagnostic exit code.</param>
        /// <param name="rebootOnHalt">True to trigger a hardware reset on bare metal.</param>
        internal static void HaltOrPlatformExit(byte exitCode, bool rebootOnHalt) => ArchHalBackend.HaltOrPlatformExit(exitCode, rebootOnHalt);

        /// <summary>Initializes a newly allocated 4 KB per-thread extended floating-point/SIMD state buffer.</summary>
        /// <param name="stateVirt">Higher-half virtual address of the zeroed 4 KB state page.</param>
        internal static void InitializeThreadExtendedState(byte* stateVirt) => ArchHalBackend.InitializeThreadExtendedState(stateVirt);

        /// <summary>Computes the ABI-aligned initial Ring-3 stack pointer from a page-aligned stack top.</summary>
        /// <param name="stackTop">Exclusive upper virtual address of the allocated thread stack.</param>
        /// <returns>Initial Ring-3 stack pointer satisfying the target calling convention.</returns>
        internal static ulong ComputeInitialUserStackPointer(ulong stackTop) => ArchHalBackend.ComputeInitialUserStackPointer(stackTop);

        /// <summary>Initializes a new user thread's entry <see cref="TrapFrame"/> context.</summary>
        /// <param name="context">Target thread context structure.</param>
        /// <param name="entryRip">Initial Ring-3 instruction pointer.</param>
        /// <param name="initialRsp">Initial Ring-3 stack pointer.</param>
        /// <param name="arg0">First entry argument.</param>
        /// <param name="arg1">Second entry argument.</param>
        /// <param name="argR14">Auxiliary bootstrap argument.</param>
        internal static void InitializeThreadUserContext(
            TrapFrame* context,
            ulong entryRip,
            ulong initialRsp,
            ulong arg0,
            ulong arg1,
            ulong argR14)
        {
            ArchHalBackend.InitializeThreadUserContext(context, entryRip, initialRsp, arg0, arg1, argR14);
        }

        /// <summary>Writes the return status and signaled index into a waking blocked thread's resume context.</summary>
        /// <param name="context">Target blocked thread context structure.</param>
        /// <param name="status">Wait completion status.</param>
        /// <param name="signaledIndex">Signaled handle index on success.</param>
        internal static void SetThreadWakeupResult(TrapFrame* context, KernelStatus status, ulong signaledIndex)
        {
            ArchHalBackend.SetThreadWakeupResult(context, status, signaledIndex);
        }

        /// <summary>Populates a thread's resume <see cref="TrapFrame"/> from a Ring-3 <see cref="SyscallFrame"/> prior to yielding or blocking.</summary>
        /// <param name="context">Target thread context structure.</param>
        /// <param name="frame">Active syscall register frame.</param>
        /// <param name="returnStatus">Default status stored in the primary return register when resumed.</param>
        internal static void PopulateSyscallResumeContext(TrapFrame* context, SyscallFrame* frame, KernelStatus returnStatus)
        {
            ArchHalBackend.PopulateSyscallResumeContext(context, frame, returnStatus);
        }

        /// <summary>Saves extended floating-point/SIMD and TLS register state into <paramref name="thread"/>.</summary>
        /// <param name="thread">Target thread control block.</param>
        /// <param name="savedVolatileSimd">Optional pointer to volatile SIMD registers saved on kernel entry.</param>
        internal static void SaveThreadExtendedState(ThreadControlBlock* thread, byte* savedVolatileSimd)
        {
            ArchHalBackend.SaveThreadExtendedState(thread, savedVolatileSimd);
        }

        /// <summary>Restores extended floating-point/SIMD and TLS register state from <paramref name="thread"/> prior to Ring-3 dispatch.</summary>
        /// <param name="thread">Target thread control block.</param>
        internal static void RestoreThreadExtendedState(ThreadControlBlock* thread)
        {
            ArchHalBackend.RestoreThreadExtendedState(thread);
        }

        /// <summary>Attempts architecture-specific Ring-3 exception emulation (such as FSGSBASE on baseline x86-64-v1).</summary>
        /// <param name="task">Active user task.</param>
        /// <param name="thread">Active user thread.</param>
        /// <param name="frame">Mutable Ring-3 trap frame.</param>
        /// <returns>True when the exception was emulated in place and execution may resume.</returns>
        internal static bool TryHandleArchUserException(TaskControlBlock* task, ThreadControlBlock* thread, TrapFrame* frame)
        {
            return ArchHalBackend.TryHandleArchUserException(task, thread, frame);
        }

        /// <summary>Extracts normalized Ring-3 fault metadata from an architectural <see cref="TrapFrame"/>.</summary>
        /// <param name="frame">Captured Ring-3 exception frame.</param>
        /// <param name="faultKind">Receives the normalized fault kind (14 for page/translation aborts).</param>
        /// <param name="extraCode">Receives the hardware error code or exception syndrome.</param>
        /// <param name="faultRip">Receives the faulting instruction pointer.</param>
        /// <param name="faultAddress">Receives the faulting virtual address for memory aborts, or 0.</param>
        internal static void ExtractUserFaultInfo(
            TrapFrame* frame,
            out uint faultKind,
            out uint extraCode,
            out ulong faultRip,
            out ulong faultAddress)
        {
            ArchHalBackend.ExtractUserFaultInfo(frame, out faultKind, out extraCode, out faultRip, out faultAddress);
        }

        /// <summary>Converts an architectural <see cref="TrapFrame"/> into the portable 176-byte <see cref="FrozenRegisterState"/>.</summary>
        /// <param name="frame">Captured architectural trap frame.</param>
        /// <param name="dst">Destination portable register snapshot.</param>
        internal static void PopulateFrozenSnapshotRegisters(TrapFrame* frame, FrozenRegisterState* dst)
        {
            ArchHalBackend.PopulateFrozenSnapshotRegisters(frame, dst);
        }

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

        /// <summary>Attempts a non-blocking single-byte read from the active platform UART.</summary>
        /// <param name="value">Receives the dequeued UART byte on success, or 0 otherwise.</param>
        /// <returns>True when a byte was available and read.</returns>
        internal static bool TryReadSerialByte(out byte value) => ArchHalBackend.TryReadSerialByte(out value);

        /// <summary>Writes a single byte directly to serial output while the caller holds the serial lock.</summary>
        /// <param name="value">Byte to emit.</param>
        internal static void SerialWriteByteUnlocked(byte value) => ArchHalBackend.SerialWriteByteUnlocked(value);

        /// <summary>Writes an ASCII string directly to serial output while the caller holds the serial lock.</summary>
        /// <param name="text">ASCII string to emit.</param>
        internal static void SerialWriteUnlocked(string text) => ArchHalBackend.SerialWriteUnlocked(text);

        /// <summary>Writes an ASCII line terminated by CRLF directly to serial output while the caller holds the serial lock.</summary>
        /// <param name="text">ASCII string line to emit.</param>
        internal static void SerialWriteLineUnlocked(string text) => ArchHalBackend.SerialWriteLineUnlocked(text);

        /// <summary>Writes a 64-bit unsigned integer in base 10 directly to serial output while the caller holds the serial lock.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteDecUnlocked(ulong value) => ArchHalBackend.SerialWriteDecUnlocked(value);

        /// <summary>Writes a 64-bit unsigned integer in uppercase hexadecimal directly to serial output while the caller holds the serial lock.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteHexUnlocked(ulong value) => ArchHalBackend.SerialWriteHexUnlocked(value);
    }
}
