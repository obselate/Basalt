using System.Runtime.CompilerServices;
using Basalt.Kernel.Arch.Arm64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch
{
    /// <summary>Implements <see cref="ArchHal"/> for 64-bit ARMv8.0-A+ processors (UEFI, ACPI MADT/GTDT/IORT, VMSAv8-64, GICv3/ITS, PSCI, and SMMUv3).</summary>
    internal static unsafe class ArchHalBackend
    {
        /// <summary>PSCI 0.2+ SYSTEM_OFF function identifier.</summary>
        private const ulong PsciSystemOff = 0x8400_0008UL;

        /// <summary>PSCI 0.2+ SYSTEM_RESET function identifier.</summary>
        private const ulong PsciSystemReset = 0x8400_0009UL;

        /// <summary>Gets the COFF machine code for ARM64 PE32+ executables (0xAA64).</summary>
        internal static ushort ExpectedPeMachine => PageTables.ExpectedPeMachine;

        /// <summary>Gets the byte length of the ARM64 SVC #0 instruction inside the Ring-3 trampoline (4 bytes).</summary>
        internal static ulong TrampolineSyscallInstructionBytes => 4UL;

        /// <summary>Gets the count of applied DIR64 boot relocations.</summary>
        internal static ulong AppliedBootRelocationCount => Arm64PageTablesBootInit.AppliedRelocationCount;

        /// <summary>Gets the count of logical processors discovered in ACPI MADT.</summary>
        internal static uint DiscoveredCpuCount => Arm64Acpi.DiscoveredCpuCount;

        /// <summary>Gets the count of online logical ARM64 processors.</summary>
        internal static uint OnlineCpuCount => CpuLocal.OnlineCpuCount > 0u ? CpuLocal.OnlineCpuCount : 1u;

        /// <summary>Gets the calibrated ARM Generic Timer frequency in Hertz.</summary>
        internal static ulong CycleFrequencyHz => GicV3.CounterHz != 0UL ? GicV3.CounterHz : 62_500_000UL;

        /// <summary>Gets the cumulative count of completed cross-core TLB invalidation acknowledgements.</summary>
        internal static ulong CompletedTlbIpiAcks => TlbShootdown.CompletedIpiAcks;

        /// <summary>Gets the cumulative count of SMMUv3 hardware translation faults observed.</summary>
        internal static ulong TotalIommuHardwareFaults => SmmuV3Hardware.TotalHardwareFaults;

        /// <summary>Gets whether GICv3 ITS interrupt remapping is active.</summary>
        internal static bool IsInterruptRemapActive => GicV3.ItsActive;

        /// <summary>Gets whether the PL011 serial UART is present or buffering early output prior to SPCR discovery.</summary>
        internal static bool SerialIsPresent => SerialPl011.IsAcceptingOutput;

        /// <summary>Initializes the PL011 UART for early boot telemetry.</summary>
        internal static void InitializeEarlySerial() => SerialPl011.Initialize();

        /// <summary>Probes ACPI SPCR and FADT early prior to boot-set checks so PL011 telemetry and PSCI conduit are ready.</summary>
        /// <param name="systemTable">Validated UEFI System Table pointer.</param>
        internal static void InitializeEarlyAcpiConsole(EfiSystemTable* systemTable)
        {
            ulong rsdp = Arm64CpuFloor.FindValidAcpiRsdp(systemTable);
            if (rsdp != 0UL)
            {
                Arm64Acpi.ParseSpcrEarly(rsdp);
            }
        }

        /// <summary>Returns a pointer to <see cref="SerialPl011.SerialLock"/>.</summary>
        /// <returns>Pointer to the PL011 serial ticket spinlock.</returns>
        internal static TicketSpinLock* GetSerialLock() => (TicketSpinLock*)Unsafe.AsPointer(ref SerialPl011.SerialLock);

        /// <summary>Reads the monotonic 64-bit ARM Generic Timer physical counter CNTPCT_EL0.</summary>
        /// <returns>Current 64-bit counter tick value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ulong ReadCycleCounter() => CpuNative.Rdtsc();

        /// <summary>Arms the ARM Generic Timer EL1 physical comparator for <paramref name="deadlineTicks"/>.</summary>
        /// <param name="deadlineTicks">Absolute CNTPCT_EL0 deadline.</param>
        internal static void ArmOneShotDeadline(ulong deadlineTicks) => GicV3.ArmOneShotDeadline(deadlineTicks);

        /// <summary>Disarms and masks the local ARM Generic Timer comparator.</summary>
        internal static void DisarmTimer() => GicV3.DisarmTimer();

        /// <summary>Sends a GICv3 Reschedule SGI to logical processor <paramref name="targetCpuId"/>.</summary>
        /// <param name="targetCpuId">Zero-based destination logical processor identifier.</param>
        internal static void SendRescheduleIpi(uint targetCpuId)
        {
            CpuLocalData* target = CpuLocal.GetCpuSlot(targetCpuId);
            if (target != null)
            {
                GicV3.SendSgi(target->MpidrAffinity, GicV3.SgiReschedule);
            }
        }

        /// <summary>Halts all secondary ARM64 logical processors via GICv3 SGI broadcast.</summary>
        internal static void HaltOtherCpus() => GicV3.HaltOtherCpus();

        /// <summary>Unmasks IRQ on the current ARM64 processor.</summary>
        internal static void EnableIrqs() => CpuNative.EnableIrqs();

        /// <summary>Unmasks IRQ, waits for one interrupt via WFI, and re-masks IRQ before returning.</summary>
        internal static void EnableIrqsAndHaltOnce() => CpuNative.EnableIrqsAndHaltOnce();

        /// <summary>Relies on ARMv8.0-A autonomous hardware idle via tickless WFI once the local Generic Timer is disarmed.</summary>
        internal static void ConfigureCurrentCoreAutonomousIdle()
        {
        }

        /// <summary>Gets the bitmask of detected ARM64 CPU hardware crypto instructions for read-only Ring-3 dispatch.</summary>
        internal static ulong CpuCryptoFeatureFlags
        {
            get
            {
                ulong flags = 0UL;
                if (Arm64CpuFloor.HasAes)
                {
                    flags |= BasaltBootPlatformExt.CpuFeatArm64Aes;
                }
                if (Arm64CpuFloor.HasPmull)
                {
                    flags |= BasaltBootPlatformExt.CpuFeatArm64Pmull;
                }
                if (Arm64CpuFloor.HasSha2)
                {
                    flags |= BasaltBootPlatformExt.CpuFeatArm64Sha2;
                }
                if (Arm64CpuFloor.HasSha512)
                {
                    flags |= BasaltBootPlatformExt.CpuFeatArm64Sha512;
                }
                if (Arm64CpuFloor.HasSha3)
                {
                    flags |= BasaltBootPlatformExt.CpuFeatArm64Sha3;
                }
                return flags;
            }
        }

        /// <summary>Gets the bitmask of detected ARM64 CPU hardware RNG instructions (FEAT_RNG RNDR).</summary>
        internal static uint HardwareEntropyFlags => Arm64CpuFloor.HasRndr ? UefiEntropyAndTime.EntropySourceCpuRng : 0u;

        /// <summary>Attempts to sample one 64-bit hardware random word via ARMv8.5-RNG RNDR when FEAT_RNG is present.</summary>
        /// <param name="value">Receives the sampled 64-bit word on success, or 0 otherwise.</param>
        /// <returns>True when RNDR succeeded.</returns>
        internal static bool TryReadHardwareRandom64(out ulong value)
        {
            ulong sampled = 0UL;
            if (Arm64CpuFloor.HasRndr && CpuNative.TryRndr64(&sampled) != 0u)
            {
                value = sampled;
                return true;
            }
            value = 0UL;
            return false;
        }

        /// <summary>Verifies the baseline ARMv8.0-A 4 KB granule floor and ACPI RSDP.</summary>
        /// <param name="systemTable">UEFI System Table pointer.</param>
        /// <returns>True when mandatory ARM64 features and ACPI RSDP are valid.</returns>
        internal static bool VerifyCpuAndFirmwareFloor(EfiSystemTable* systemTable)
        {
            return Arm64CpuFloor.VerifyArm64Floor() && Arm64CpuFloor.VerifyAcpiRsdp(systemTable);
        }

        /// <summary>Constructs higher-half W^X VMSAv8-64 tables, drops EL2 to EL1h if required, and activates virtual memory.</summary>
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
            return Arm64PageTablesBootInit.PrepareHigherHalfAndActivate(memMapBuffer, memMapSize, descriptorSize, out appliedRelocs);
        }

        /// <summary>Installs VBAR_EL1 and initializes BSP TPIDR_EL1 per-CPU state.</summary>
        internal static void InitializeInterruptsAndBsp()
        {
            CpuNative.LoadVbarEl1();
            CpuLocal.InitializeBsp();
            Telemetry.Begin("early_boot", "cpu_local", "pass");
            Telemetry.FieldHex("tpidr_el1", CpuNative.ReadTpidrEl1());
            Telemetry.FieldDec("frames", CpuLocal.AllocatedFrameCount);
            Telemetry.End();
        }

        /// <summary>Parses ACPI MADT/GTDT/FADT and brings all discovered ARM64 secondary CPUs online via PSCI.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="memMapSize">Valid byte length of <paramref name="memMapBuffer"/>.</param>
        /// <param name="descriptorSize">Byte stride of each UEFI memory descriptor.</param>
        /// <returns>True when all discovered processors are online.</returns>
        internal static bool InitializeSmp(byte* memMapBuffer, nuint memMapSize, nuint descriptorSize)
        {
            return Arm64SmpBoot.InitializeSmp(memMapBuffer, memMapSize, descriptorSize);
        }

        /// <summary>Initializes per-core ARM64 ASID context-tag caches once all secondary CPUs are online.</summary>
        /// <param name="forceKpti">Unused on ARM64 because hardware split TTBR0_EL1/TTBR1_EL1 already provides EL0/EL1 isolation.</param>
        internal static void InitializeContextIsolationAfterSmp(bool forceKpti)
        {
            _ = forceKpti;
            ContextTagCache.Reset(OnlineCpuCount);

            Telemetry.Begin("smp", "context_isolation", "pass");
            Telemetry.FieldDec("asid16", Arm64CpuFloor.Has16BitAsid ? 1UL : 0UL);
            Telemetry.FieldDec("kpti", 0UL);
            Telemetry.FieldDec("tag_slots", (ulong)ContextTagCache.SlotsPerCore);
            Telemetry.End();
        }

        /// <summary>Prepares an epoch-checked ARM64 ASID-tagged TTBR0_EL1 value prior to EL0 thread dispatch.</summary>
        /// <param name="cpu">Executing processor's <see cref="CpuLocalData"/> slot.</param>
        /// <param name="taskId">One-based target task identifier.</param>
        /// <param name="taskGen">Target task object generation.</param>
        /// <param name="taskPml4Phys">Physical address of the task's EL0 root translation table.</param>
        /// <param name="mutationEpoch">Task <c>Pml4MutationEpoch</c> captured under TaskLock.</param>
        /// <param name="isPicoTask">Unused on ARM64.</param>
        /// <returns>ASID-tagged TTBR0_EL1 value passed to <see cref="CpuNative.DispatchThread"/>.</returns>
        internal static ulong PrepareTaskDispatchCr3(
            CpuLocalData* cpu,
            uint taskId,
            uint taskGen,
            ulong taskPml4Phys,
            ulong mutationEpoch,
            bool isPicoTask = false)
        {
            _ = isPicoTask;
            bool hit = ContextTagCache.PrepareDispatch(cpu->CpuId, taskId, taskGen, taskPml4Phys, mutationEpoch, out ushort asid);
            ulong asidShifted = ((ulong)asid) << 48;
            if (!hit)
            {
                CpuNative.TlbiAsidLocal(asidShifted);
            }
            return (taskPml4Phys & PageTables.AddrMask) | asidShifted;
        }

        /// <summary>No-op hook on ARM64 because TTBR0_EL1 ASID state does not require separate per-CPU KPTI CR3 slots.</summary>
        /// <param name="cpu">Executing processor's <see cref="CpuLocalData"/> slot.</param>
        internal static void ClearTaskDispatchCr3(CpuLocalData* cpu)
        {
            _ = cpu;
        }

        /// <summary>Returns the kernel root TTBR0_EL1 value (ASID 0) used when unwinding to the EL1 scheduler.</summary>
        /// <returns>Kernel root translation table physical address with ASID 0.</returns>
        internal static ulong GetKernelSchedulerCr3()
        {
            return PageTables.Pml4Physical & PageTables.AddrMask;
        }

        /// <summary>Broadcasts a full Inner-Shareable TLB invalidation and invalidates cached ASIDs on the executing processor.</summary>
        internal static void FlushTlbLocalAll()
        {
            CpuNative.TlbiAllIs();
            if (CpuLocal.IsInitialized)
            {
                ContextTagCache.InvalidateAllForCpu(CpuLocal.Current()->CpuId);
            }
        }

        /// <summary>Reports whether a synchronous local range shootdown leaves the executing CPU's cached ASID slot coherent.</summary>
        /// <returns>Always true on ARM64 because TLBI VAALE1IS invalidates all ASIDs across the Inner Shareable domain.</returns>
        internal static bool CanPreserveLocalContextTagAfterRangeShootdown() => true;

        /// <summary>Discovers PCIe endpoints, initializes GICv3 ITS and SMMUv3 hardware units, and installs default-deny STEs.</summary>
        internal static void InitializeIommuAfterSmp() => SmmuV3Hardware.InitializeAfterSmp();

        /// <summary>Drains pending SMMUv3 Event Queue faults queued from interrupt context.</summary>
        internal static void DrainPendingIommuFaults() => SmmuV3Hardware.DrainPendingFaults();

        /// <summary>Cleans and invalidates a modified IOMMU table cache line to Point of Coherency when page walks are non-coherent.</summary>
        /// <param name="virtAddr">Virtual address inside the modified table entry.</param>
        /// <param name="coherent">True when hardware SMMU page walks snoop CPU caches.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void FlushIommuTableCacheLine(ulong virtAddr, bool coherent)
        {
            if (!coherent)
            {
                CpuNative.CleanInvalidateCacheLine(virtAddr);
            }
        }

        /// <summary>Synchronizes an SMMUv3 STE/CD entry and flushes STE/TLB synchronously.</summary>
        /// <param name="unitIndex">Owning SMMUv3 unit index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="domainId">Non-zero ASID/domain identifier.</param>
        /// <param name="slptRootPhys">4 KB physical root address of the VMSAv8-64 table, or 0 when clearing.</param>
        /// <param name="agawCode">Address-width code.</param>
        /// <param name="present">True to install the active domain translation, or false to revert to RMRR or default-deny.</param>
        /// <returns>True once hardware confirmed completion.</returns>
        internal static bool IommuSyncDomain(byte unitIndex, ushort bdf, ushort domainId, ulong slptRootPhys, byte agawCode, bool present)
        {
            return SmmuV3Hardware.SyncDeviceContextAndFlush(unitIndex, bdf, domainId, slptRootPhys, agawCode, present);
        }

        /// <summary>Flushes SMMUv3 TLB entries for <paramref name="domainId"/> on <paramref name="unitIndex"/>.</summary>
        /// <param name="unitIndex">Owning SMMUv3 unit index.</param>
        /// <param name="domainId">Non-zero ASID/domain identifier.</param>
        /// <returns>True once hardware confirmed completion.</returns>
        internal static bool IommuSyncIotlb(byte unitIndex, ushort domainId)
        {
            return SmmuV3Hardware.FlushIotlbSynchronous(unitIndex, domainId);
        }

        /// <summary>Flushes a page-selective or ASID-selective SMMUv3 TLB range on <paramref name="unitIndex"/>.</summary>
        /// <param name="unitIndex">Owning SMMUv3 unit index.</param>
        /// <param name="domainId">Non-zero ASID/domain identifier.</param>
        /// <param name="iova">4 KB-aligned starting IOVA.</param>
        /// <param name="pageCount">Number of contiguous 4 KB pages affected.</param>
        /// <param name="wasPresent">True when replacing or unmapping existing pages.</param>
        /// <returns>True once hardware confirmed completion.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool IommuSyncIotlbRange(byte unitIndex, ushort domainId, ulong iova, uint pageCount, bool wasPresent)
        {
            return SmmuV3Hardware.FlushIotlbRangeSynchronous(unitIndex, domainId, iova, pageCount, wasPresent);
        }

        /// <summary>Programs a GICv3 ITS LPI mapping and updates the PCIe MSI-X table entry.</summary>
        /// <param name="unitIndex">Owning SMMUv3 unit index.</param>
        /// <param name="irteIndex">Zero-based interrupt slot index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="cpuVector">Target Basalt device vector byte.</param>
        /// <param name="msixEntryPhys">Physical address of the 16-byte PCIe MSI-X table entry.</param>
        /// <param name="enable">True to bind and unmask, or false to mask and discard.</param>
        /// <returns>True once ITS synchronization completed.</returns>
        internal static bool IommuProgramIrteAndMsix(byte unitIndex, uint irteIndex, ushort bdf, byte cpuVector, ulong msixEntryPhys, bool enable)
        {
            return SmmuV3Hardware.ProgramIrteAndMsix(unitIndex, irteIndex, bdf, cpuVector, msixEntryPhys, enable);
        }

        /// <summary>Issues a hardware platform reset via PSCI SYSTEM_RESET and halts.</summary>
        internal static void HardwareReset()
        {
            uint useHvc = Arm64Acpi.PsciUseHvc ? 1u : 0u;
            CpuNative.PsciCall(useHvc, PsciSystemReset, 0UL, 0UL, 0UL);
            CpuNative.HaltLoop();
        }

        /// <summary>Halts all secondary ARM64 processors and invokes PSCI SYSTEM_RESET or SYSTEM_OFF cleanly without semihosting traps.</summary>
        /// <param name="exitCode">Diagnostic exit code (emitted over serial telemetry prior to poweroff).</param>
        /// <param name="rebootOnHalt">True to issue PSCI SYSTEM_RESET instead of SYSTEM_OFF.</param>
        internal static void HaltOrPlatformExit(byte exitCode, bool rebootOnHalt)
        {
            GicV3.HaltOtherCpus();
            uint useHvc = Arm64Acpi.PsciUseHvc ? 1u : 0u;
            if (rebootOnHalt)
            {
                GicV3.DelayMicroseconds(2_000_000UL);
                CpuNative.PsciCall(useHvc, PsciSystemReset, 0UL, 0UL, 0UL);
                CpuNative.HaltLoop();
            }
            SerialPl011.WriteUnlocked("[BASALT-EXIT] code=");
            SerialPl011.WriteHexUnlocked(exitCode);
            SerialPl011.WriteLineUnlocked("");
            CpuNative.PsciCall(useHvc, PsciSystemOff, 0UL, 0UL, 0UL);
            CpuNative.HaltLoop();
        }

        /// <summary>Initializes an ARM64 FP/SIMD state page (zeroed Q0..Q31, default FPCR=0 and FPSR=0).</summary>
        /// <param name="stateVirt">Higher-half virtual address of the zeroed 4 KB state page.</param>
        internal static void InitializeThreadExtendedState(byte* stateVirt)
        {
            _ = stateVirt;
        }

        /// <summary>Returns the 16-byte-aligned AAPCS64 initial Ring-3 stack pointer.</summary>
        /// <param name="stackTop">Page-aligned upper boundary of the thread stack.</param>
        /// <returns>16-byte-aligned SP_EL0 for entry into EL0.</returns>
        internal static ulong ComputeInitialUserStackPointer(ulong stackTop) => stackTop & ~0xFUL;

        /// <summary>Initializes an ARM64 user thread's <see cref="TrapFrame"/> context for ERET to EL0t.</summary>
        /// <param name="context">Target thread context.</param>
        /// <param name="entryRip">Initial EL0 PC (ELR_EL1).</param>
        /// <param name="initialRsp">Initial 16-byte-aligned SP_EL0.</param>
        /// <param name="arg0">First argument passed in X0.</param>
        /// <param name="arg1">Second argument passed in X1.</param>
        /// <param name="argR14">Auxiliary bootstrap argument passed in X22.</param>
        internal static void InitializeThreadUserContext(
            TrapFrame* context,
            ulong entryRip,
            ulong initialRsp,
            ulong arg0,
            ulong arg1,
            ulong argR14)
        {
            context->Elr = entryRip;
            context->SpEl0 = initialRsp & ~0xFUL;
            context->Spsr = 0UL;
            context->X0 = arg0;
            context->X1 = arg1;
            context->X22 = argR14;
        }

        /// <summary>Stores WaitSetWait wakeup status and signaled index in X0 and X1.</summary>
        /// <param name="context">Target waking thread context.</param>
        /// <param name="status">Wait completion status.</param>
        /// <param name="signaledIndex">Signaled handle index on success.</param>
        internal static void SetThreadWakeupResult(TrapFrame* context, KernelStatus status, ulong signaledIndex)
        {
            context->X0 = (ulong)(long)status;
            context->X1 = (long)status < 0L ? 0UL : signaledIndex;
        }

        /// <summary>Populates an ARM64 thread's resume <see cref="TrapFrame"/> from a <see cref="SyscallFrame"/> preserving all callee-saved registers X18..X30.</summary>
        /// <param name="context">Target thread context.</param>
        /// <param name="frame">Active syscall register frame.</param>
        /// <param name="returnStatus">Default status stored in X0 when resumed.</param>
        internal static void PopulateSyscallResumeContext(TrapFrame* context, SyscallFrame* frame, KernelStatus returnStatus)
        {
            ulong* extra = (ulong*)frame->SavedXmm0To5;
            *context = default;
            context->X0 = (ulong)(long)returnStatus;
            context->X1 = (long)returnStatus < 0L ? 0UL : frame->OutValue0;
            context->X2 = (long)returnStatus < 0L ? 0UL : frame->OutValue1;
            context->X18 = extra[0];
            context->X19 = frame->Rbx;
            context->X20 = frame->R12;
            context->X21 = frame->R13;
            context->X22 = frame->R14;
            context->X23 = frame->R15;
            context->X24 = extra[1];
            context->X25 = extra[2];
            context->X26 = extra[3];
            context->X27 = extra[4];
            context->X28 = extra[5];
            context->X29 = frame->Rbp;
            context->X30 = frame->Padding;
            context->SpEl0 = frame->UserRsp;
            context->Elr = frame->UserRip;
            context->Spsr = frame->UserRflags & 0xF000_0000UL;
        }

        /// <summary>Saves ARM64 FP/SIMD registers Q0..Q31, FPCR, FPSR, TPIDR_EL0, and TPIDRRO_EL0 into <paramref name="thread"/>.</summary>
        /// <param name="thread">Target thread control block.</param>
        /// <param name="savedVolatileSimd">Optional pointer to either the 528-byte stack FP/SIMD snapshot or <c>SyscallFrame.SavedXmm0To5</c> containing an indirect snapshot pointer.</param>
        internal static void SaveThreadExtendedState(ThreadControlBlock* thread, byte* savedVolatileSimd)
        {
            ulong* area = (ulong*)PhysicalAllocator.PhysToVirt(thread->XsaveAreaPhys);
            if (savedVolatileSimd != null)
            {
                ulong* src = (ulong*)savedVolatileSimd;
                if (src[7] == 0x51A0_F951_4D44_0001UL && src[6] != 0UL)
                {
                    src = (ulong*)src[6];
                }
                for (int i = 0; i < 66; i++)
                {
                    area[i] = src[i];
                }
            }
            else
            {
                CpuNative.SaveFpSimd(area);
            }
            ulong fsBase = CpuNative.ReadTpidrEl0();
            ulong gsBase = CpuNative.ReadTpidrRoEl0();
            thread->UserFsBase = fsBase;
            thread->UserGsBase = gsBase;
            if (CpuLocal.IsInitialized)
            {
                CpuLocalData* cpu = CpuLocal.Current();
                cpu->CachedUserFsBase = fsBase;
                cpu->CachedUserGsBase = gsBase;
                cpu->UserTlsCacheValid = 1;
            }
        }

        /// <summary>Restores ARM64 FP/SIMD registers Q0..Q31, FPCR, FPSR, TPIDR_EL0, and TPIDRRO_EL0 from <paramref name="thread"/>.</summary>
        /// <param name="thread">Target thread control block.</param>
        internal static void RestoreThreadExtendedState(ThreadControlBlock* thread)
        {
            ulong wantFs = thread->UserFsBase;
            ulong wantGs = thread->UserGsBase;
            if (CpuLocal.IsInitialized)
            {
                CpuLocalData* cpu = CpuLocal.Current();
                bool valid = cpu->UserTlsCacheValid != 0;
                if (!valid || cpu->CachedUserFsBase != wantFs)
                {
                    CpuNative.WriteTpidrEl0(wantFs);
                    cpu->CachedUserFsBase = wantFs;
                }
                if (!valid || cpu->CachedUserGsBase != wantGs)
                {
                    CpuNative.WriteTpidrRoEl0(wantGs);
                    cpu->CachedUserGsBase = wantGs;
                }
                cpu->UserTlsCacheValid = 1;
            }
            else
            {
                CpuNative.WriteTpidrEl0(wantFs);
                CpuNative.WriteTpidrRoEl0(wantGs);
            }
            void* area = (void*)PhysicalAllocator.PhysToVirt(thread->XsaveAreaPhys);
            CpuNative.RestoreFpSimd(area);
        }

        /// <summary>Returns false on ARM64 because no baseline EL0 instruction emulation is required.</summary>
        /// <param name="task">Active user task.</param>
        /// <param name="thread">Active user thread.</param>
        /// <param name="frame">Captured EL0 trap frame.</param>
        /// <returns>Always false on ARM64.</returns>
        internal static bool TryHandleArchUserException(TaskControlBlock* task, ThreadControlBlock* thread, TrapFrame* frame)
        {
            _ = task;
            _ = thread;
            _ = frame;
            return false;
        }

        /// <summary>Extracts normalized fault kind, ESR_EL1 syndrome, ELR_EL1, and FAR_EL1 from an ARM64 <see cref="TrapFrame"/>.</summary>
        /// <param name="frame">Captured EL0 exception frame.</param>
        /// <param name="faultKind">Receives the normalized fault kind (14 for instruction/data aborts).</param>
        /// <param name="extraCode">Receives the lower 32 bits of ESR_EL1.</param>
        /// <param name="faultRip">Receives ELR_EL1.</param>
        /// <param name="faultAddress">Receives FAR_EL1 for instruction/data aborts, or 0.</param>
        internal static void ExtractUserFaultInfo(
            TrapFrame* frame,
            out uint faultKind,
            out uint extraCode,
            out ulong faultRip,
            out ulong faultAddress)
        {
            faultKind = (uint)frame->Vector;
            extraCode = (uint)(frame->Esr & 0xFFFF_FFFFUL);
            faultRip = frame->Elr;
            faultAddress = frame->Vector == 14UL ? frame->Far : 0UL;
        }

        /// <summary>Projects an ARM64 <see cref="TrapFrame"/> into the portable 176-byte <see cref="FrozenRegisterState"/>.</summary>
        /// <param name="frame">Source ARM64 trap frame.</param>
        /// <param name="dst">Destination 176-byte portable snapshot register block.</param>
        internal static void PopulateFrozenSnapshotRegisters(TrapFrame* frame, FrozenRegisterState* dst)
        {
            dst->Rax = frame->X0;
            dst->Rcx = frame->X30;
            dst->Rdx = frame->X1;
            dst->Rbx = frame->X19;
            dst->Rbp = frame->X29;
            dst->Rsi = frame->X2;
            dst->Rdi = frame->X3;
            dst->R8 = frame->X4;
            dst->R9 = frame->X5;
            dst->R10 = frame->X6;
            dst->R11 = frame->X7;
            dst->R12 = frame->X20;
            dst->R13 = frame->X21;
            dst->R14 = frame->X22;
            dst->R15 = frame->X23;
            dst->Vector = frame->Vector;
            dst->ErrorCode = frame->Esr;
            dst->Rip = frame->Elr;
            dst->Cs = 0UL;
            dst->Rflags = frame->Spsr;
            dst->Rsp = frame->SpEl0;
            dst->Ss = 0UL;
        }

        /// <summary>Writes an ASCII string to PL011 serial output.</summary>
        /// <param name="text">ASCII string to emit.</param>
        internal static void SerialWrite(string text) => SerialPl011.Write(text);

        /// <summary>Writes an ASCII line terminated by CRLF to PL011 serial output.</summary>
        /// <param name="text">ASCII string line.</param>
        internal static void SerialWriteLine(string text) => SerialPl011.WriteLine(text);

        /// <summary>Writes a 64-bit unsigned integer as 0x-prefixed hexadecimal to PL011.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteHex(ulong value) => SerialPl011.WriteHex(value);

        /// <summary>Writes a 64-bit unsigned integer in base 10 to PL011.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteDec(ulong value) => SerialPl011.WriteDec(value);

        /// <summary>Writes a raw ASCII byte buffer directly to PL011.</summary>
        /// <param name="buffer">Pointer to ASCII bytes.</param>
        /// <param name="length">Number of bytes to emit.</param>
        internal static void SerialWriteAsciiBuffer(byte* buffer, int length) => SerialPl011.WriteAsciiBuffer(buffer, length);

        /// <summary>Attempts a non-blocking single-byte read from PL011.</summary>
        /// <param name="value">Receives the dequeued byte on success, or 0 otherwise.</param>
        /// <returns>True when a byte was read from PL011.</returns>
        internal static bool TryReadSerialByte(out byte value) => SerialPl011.TryReadByte(out value);

        /// <summary>Writes a single byte directly to PL011 while the caller holds the serial lock.</summary>
        /// <param name="value">Byte to emit.</param>
        internal static void SerialWriteByteUnlocked(byte value) => SerialPl011.WriteByteUnlocked(value);

        /// <summary>Writes an ASCII string directly to PL011 while the caller holds the serial lock.</summary>
        /// <param name="text">ASCII string to emit.</param>
        internal static void SerialWriteUnlocked(string text) => SerialPl011.WriteUnlocked(text);

        /// <summary>Writes an ASCII line terminated by CRLF directly to PL011 while the caller holds the serial lock.</summary>
        /// <param name="text">ASCII string line to emit.</param>
        internal static void SerialWriteLineUnlocked(string text) => SerialPl011.WriteLineUnlocked(text);

        /// <summary>Writes a 64-bit unsigned integer in base 10 directly to PL011 while the caller holds the serial lock.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteDecUnlocked(ulong value) => SerialPl011.WriteDecUnlocked(value);

        /// <summary>Writes a 64-bit unsigned integer in uppercase hexadecimal directly to PL011 while the caller holds the serial lock.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteHexUnlocked(ulong value) => SerialPl011.WriteHexUnlocked(value);
    }
}
