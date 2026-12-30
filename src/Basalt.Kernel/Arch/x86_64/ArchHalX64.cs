using System.Runtime.CompilerServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch
{
    /// <summary>Implements <see cref="ArchHal"/> for 64-bit x86_64 processors (UEFI, ACPI MADT/X2APIC, PML4, and VT-d/AMD-Vi).</summary>
    internal static unsafe class ArchHalBackend
    {
        /// <summary>Gets the COFF machine code for x86_64 PE32+ executables (0x8664).</summary>
        internal static ushort ExpectedPeMachine => PageTables.ExpectedPeMachine;

        /// <summary>Gets the byte length of the x86_64 SYSCALL instruction inside the Ring-3 trampoline (2 bytes).</summary>
        internal static ulong TrampolineSyscallInstructionBytes => 2UL;

        /// <summary>Gets the count of applied DIR64 boot relocations.</summary>
        internal static ulong AppliedBootRelocationCount => PageTablesBootInit.AppliedRelocationCount;

        /// <summary>Gets the count of logical processors discovered in ACPI MADT.</summary>
        internal static uint DiscoveredCpuCount => AcpiMadt.DiscoveredCpuCount;

        /// <summary>Gets the count of online logical x86_64 processors.</summary>
        internal static uint OnlineCpuCount => CpuLocal.OnlineCpuCount > 0u ? CpuLocal.OnlineCpuCount : 1u;

        /// <summary>Gets the calibrated TSC frequency in Hertz.</summary>
        internal static ulong CycleFrequencyHz => LocalApic.TscHz != 0UL ? LocalApic.TscHz : 2_000_000_000UL;

        /// <summary>Gets the cumulative count of completed cross-core TLB shootdown IPI acknowledgements.</summary>
        internal static ulong CompletedTlbIpiAcks => TlbShootdown.CompletedIpiAcks;

        /// <summary>Gets the cumulative count of VT-d or AMD-Vi hardware faults observed.</summary>
        internal static ulong TotalIommuHardwareFaults => IommuHardware.TotalHardwareFaults;

        /// <summary>Gets whether hardware interrupt remapping is active.</summary>
        internal static bool IsInterruptRemapActive => IommuDomainStore.IsHardwareActive;

        /// <summary>Gets whether COM1 serial output is present.</summary>
        internal static bool SerialIsPresent => SerialCom1.IsPresent;

        /// <summary>Initializes COM1 serial telemetry output.</summary>
        internal static void InitializeEarlySerial() => SerialCom1.Initialize();

        /// <summary>No-op on x86_64 because early serial telemetry uses COM1 initialized at entry.</summary>
        /// <param name="systemTable">Validated UEFI System Table pointer.</param>
        internal static void InitializeEarlyAcpiConsole(EfiSystemTable* systemTable)
        {
            _ = systemTable;
        }

        /// <summary>Returns a pointer to <see cref="SerialCom1.SerialLock"/>.</summary>
        /// <returns>Pointer to the COM1 serial ticket spinlock.</returns>
        internal static TicketSpinLock* GetSerialLock() => (TicketSpinLock*)Unsafe.AsPointer(ref SerialCom1.SerialLock);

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

        /// <summary>Enables maskable x86_64 interrupts by setting RFLAGS.IF.</summary>
        internal static void EnableIrqs() => CpuNative.RestoreIrqs(0x202UL);

        /// <summary>Enables interrupts, halts for one interrupt, and disables interrupts.</summary>
        internal static void EnableIrqsAndHaltOnce() => CpuNative.EnableIrqsAndHaltOnce();

        /// <summary>Enables bare-metal x86_64 Hardware P-States (HWP) on the current logical processor with strict EPP capability gating.</summary>
        internal static void ConfigureCurrentCoreAutonomousIdle()
        {
            if (!HwpPowerPolicy.ShouldConfigureBareMetalHwp(CpuIdFloor.HasHwp, CpuIdFloor.IsHypervisorPresent))
            {
                return;
            }
            CpuNative.WriteMsr(HwpPowerPolicy.MsrPmEnable, 1UL);
            ulong capabilities = CpuNative.ReadMsr(HwpPowerPolicy.MsrHwpCapabilities);
            ulong existingRequest = CpuNative.ReadMsr(HwpPowerPolicy.MsrHwpRequest);
            ulong updatedRequest = HwpPowerPolicy.ComputeAutonomousHwpRequest(existingRequest, capabilities, CpuIdFloor.HasHwpEpp);
            CpuNative.WriteMsr(HwpPowerPolicy.MsrHwpRequest, updatedRequest);
        }

        /// <summary>Gets the bitmask of detected x86_64 CPU hardware crypto and vector instructions for read-only Ring-3 dispatch.</summary>
        internal static ulong CpuCryptoFeatureFlags
        {
            get
            {
                ulong flags = 0UL;
                if (CpuIdFloor.HasAesNi)
                {
                    flags |= BasaltBootPlatformExt.CpuFeatX64AesNi;
                }
                if (CpuIdFloor.HasPclmul)
                {
                    flags |= BasaltBootPlatformExt.CpuFeatX64Pclmul;
                }
                if (CpuIdFloor.HasAvx2)
                {
                    flags |= BasaltBootPlatformExt.CpuFeatX64Avx2;
                }
                if (CpuIdFloor.HasBmi2)
                {
                    flags |= BasaltBootPlatformExt.CpuFeatX64Bmi2;
                }
                if (CpuIdFloor.HasAdx)
                {
                    flags |= BasaltBootPlatformExt.CpuFeatX64Adx;
                }
                if (CpuIdFloor.HasShaNi)
                {
                    flags |= BasaltBootPlatformExt.CpuFeatX64ShaNi;
                }
                return flags;
            }
        }

        /// <summary>Gets the bitmask of detected x86_64 CPU hardware RNG instructions (RDRAND and RDSEED).</summary>
        internal static uint HardwareEntropyFlags
        {
            get
            {
                uint flags = 0u;
                if (CpuIdFloor.HasRdRand)
                {
                    flags |= UefiEntropyAndTime.EntropySourceCpuRng;
                }
                if (CpuIdFloor.HasRdSeed)
                {
                    flags |= UefiEntropyAndTime.EntropySourceCpuRdSeed;
                }
                return flags;
            }
        }

        /// <summary>Attempts to sample one 64-bit hardware random word via RDSEED (preferred) or RDRAND on x86_64.</summary>
        /// <param name="value">Receives the sampled 64-bit word on success, or 0 otherwise.</param>
        /// <returns>True when a hardware random word was produced.</returns>
        internal static bool TryReadHardwareRandom64(out ulong value)
        {
            ulong sampled = 0UL;
            if (CpuIdFloor.HasRdSeed && CpuNative.TryRdSeed64(&sampled) != 0u)
            {
                value = sampled;
                return true;
            }
            if (CpuIdFloor.HasRdRand && CpuNative.TryRdRand64(&sampled) != 0u)
            {
                value = sampled;
                return true;
            }
            value = 0UL;
            return false;
        }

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

        /// <summary>Initializes per-core PCID tag caches and builds the minimal higher-half KPTI template when required by CPUID RDCL_NO or boot options.</summary>
        /// <param name="forceKpti">True when boot configuration forces KPTI active on Meltdown-immune x86_64 processors.</param>
        internal static void InitializeContextIsolationAfterSmp(bool forceKpti)
        {
            uint online = OnlineCpuCount;
            ContextTagCache.Reset(online);

            bool enableKpti = CpuIdFloor.NeedsKpti || forceKpti;
            if (enableKpti)
            {
                if (!PageTables.InitializeKptiTemplate())
                {
                    KernelPlatform.Panic("KPTI template PML4 allocation failed");
                    return;
                }
                ulong kptiTextStart = CpuNative.GetKptiTextStart();
                ulong kptiTextEnd = CpuNative.GetKptiTextEnd();
                ulong rxFlags = PageTables.PtePresent | PageTables.PteGlobal;
                ulong roNxFlags = PageTables.PtePresent | PageTables.PteGlobal | PageTables.PteNx;
                ulong rwNxFlags = PageTables.PtePresent | PageTables.PteWrite | PageTables.PteGlobal | PageTables.PteNx;

                bool ok = kptiTextEnd > kptiTextStart &&
                          PageTables.MapKptiHigherHalfRange4K(kptiTextStart, kptiTextEnd - kptiTextStart, rxFlags) &&
                          PageTables.MapKptiPage4K(PageTables.HigherHalfBase + DescriptorTables.IdtPhys, DescriptorTables.IdtPhys, roNxFlags) &&
                          PageTables.MapKptiPage4K(PageTables.HigherHalfBase + CpuLocal.BspMetaPhys, CpuLocal.BspMetaPhys, rwNxFlags);

                if (ok)
                {
                    PageTables.SetKernelRangeGlobal4K(kptiTextStart, kptiTextEnd - kptiTextStart);
                    PageTables.SetKernelPageGlobal4K(PageTables.HigherHalfBase + DescriptorTables.IdtPhys);
                    PageTables.SetKernelPageGlobal4K(PageTables.HigherHalfBase + CpuLocal.BspMetaPhys);
                }

                if (ok && CpuLocal.ApCpusPhys != 0UL)
                {
                    ok = PageTables.MapKptiHigherHalfRange4K(PageTables.HigherHalfBase + CpuLocal.ApCpusPhys, CpuLocal.ApCpusBytes, rwNxFlags) &&
                         PageTables.MapKptiHigherHalfRange4K(PageTables.HigherHalfBase + CpuLocal.ApGdtsPhys, CpuLocal.ApGdtsBytes, rwNxFlags) &&
                         PageTables.MapKptiHigherHalfRange4K(PageTables.HigherHalfBase + CpuLocal.ApTssesPhys, CpuLocal.ApTssesBytes, rwNxFlags);
                    if (ok)
                    {
                        PageTables.SetKernelRangeGlobal4K(PageTables.HigherHalfBase + CpuLocal.ApCpusPhys, CpuLocal.ApCpusBytes);
                        PageTables.SetKernelRangeGlobal4K(PageTables.HigherHalfBase + CpuLocal.ApGdtsPhys, CpuLocal.ApGdtsBytes);
                        PageTables.SetKernelRangeGlobal4K(PageTables.HigherHalfBase + CpuLocal.ApTssesPhys, CpuLocal.ApTssesBytes);
                    }
                }

                for (uint c = 0u; ok && c < online; c++)
                {
                    CpuLocalData* slot = CpuLocal.GetCpuSlot(c);
                    if (slot == null)
                    {
                        ok = false;
                        break;
                    }
                    ulong rsp0Page = (slot->KernelRsp0 - 1UL) & ~(PageTables.Page4K - 1UL);
                    ulong ist1Page = slot->Ist1Top & ~(PageTables.Page4K - 1UL);
                    ulong ist2Page = slot->Ist2Top & ~(PageTables.Page4K - 1UL);
                    ok = PageTables.MapKptiPage4K(rsp0Page, rsp0Page - PageTables.HigherHalfBase, rwNxFlags) &&
                         PageTables.MapKptiPage4K(ist1Page, ist1Page - PageTables.HigherHalfBase, rwNxFlags) &&
                         PageTables.MapKptiPage4K(ist2Page, ist2Page - PageTables.HigherHalfBase, rwNxFlags);
                    if (ok)
                    {
                        PageTables.SetKernelPageGlobal4K(rsp0Page);
                        PageTables.SetKernelPageGlobal4K(ist1Page);
                        PageTables.SetKernelPageGlobal4K(ist2Page);
                    }
                }

                if (!ok || PageTables.AuditKptiTemplate() != 0UL)
                {
                    KernelPlatform.Panic("KPTI minimal template construction or isolation audit failed");
                    return;
                }
            }
            else
            {
                PageTables.EnableGlobalOnKernelHigherHalf();
            }
            CpuNative.WriteCr3(CpuNative.ReadCr3());

            Telemetry.Begin("smp", "context_isolation", "pass");
            Telemetry.FieldDec("pcid", CpuIdFloor.HasPcid ? 1UL : 0UL);
            Telemetry.FieldDec("invpcid", CpuIdFloor.HasInvpcid ? 1UL : 0UL);
            Telemetry.FieldDec("rdcl_no", CpuIdFloor.HasRdclNo ? 1UL : 0UL);
            Telemetry.FieldDec("kpti", PageTables.KptiEnabled ? 1UL : 0UL);
            Telemetry.FieldDec("tag_slots", (ulong)ContextTagCache.SlotsPerCore);
            Telemetry.End();
        }

        /// <summary>Prepares epoch-checked PCID and optional KPTI CR3 state on <paramref name="cpu"/> prior to Ring-3 thread dispatch.</summary>
        /// <param name="cpu">Executing processor's <see cref="CpuLocalData"/> slot.</param>
        /// <param name="taskId">One-based target task identifier.</param>
        /// <param name="taskGen">Target task object generation.</param>
        /// <param name="taskPml4Phys">Physical address of the task's kernel-side PML4 root.</param>
        /// <param name="mutationEpoch">Task <c>Pml4MutationEpoch</c> captured under TaskLock.</param>
        /// <param name="isPicoTask">True when the incoming task runs with <c>TaskFlags.PicoProcess</c>.</param>
        /// <returns>Encoded CR3 value passed to <see cref="CpuNative.DispatchThread"/>.</returns>
        internal static ulong PrepareTaskDispatchCr3(
            CpuLocalData* cpu,
            uint taskId,
            uint taskGen,
            ulong taskPml4Phys,
            ulong mutationEpoch,
            bool isPicoTask = false)
        {
            byte nextPico = isPicoTask ? (byte)1 : (byte)0;
            if (CpuIdFloor.HasIbpb &&
                cpu->LastTaskId != 0u &&
                (cpu->LastTaskId != taskId || cpu->LastTaskGen != taskGen) &&
                (cpu->LastTaskWasPico != 0 || nextPico != 0))
            {
                CpuNative.WriteMsr(CpuIdFloor.MsrPredCmd, 1UL);
            }
            cpu->LastTaskId = taskId;
            cpu->LastTaskGen = taskGen;
            cpu->LastTaskWasPico = nextPico;

            bool hit = ContextTagCache.PrepareDispatch(cpu->CpuId, taskId, taskGen, taskPml4Phys, mutationEpoch, out ushort tag);
            if (!CpuIdFloor.HasPcid)
            {
                cpu->ActivePcid = 0;
                cpu->ActiveUserPcid = 0;
                if (PageTables.KptiEnabled)
                {
                    ulong userRoot = PageTables.GetTaskUserPml4Physical(taskPml4Phys);
                    cpu->KptiKernelCr3 = taskPml4Phys;
                    cpu->KptiUserCr3 = userRoot;
                    return userRoot;
                }
                cpu->KptiKernelCr3 = 0UL;
                cpu->KptiUserCr3 = 0UL;
                return taskPml4Phys;
            }

            ushort kPcid = tag;
            ulong noFlush = hit ? ContextTagCache.X64Cr3NoFlushBit : 0UL;
            if (PageTables.KptiEnabled)
            {
                ushort uPcid = ContextTagCache.ComputeKptiUserPcid(kPcid);
                ulong userRoot = PageTables.GetTaskUserPml4Physical(taskPml4Phys);
                if (!hit)
                {
                    if (CpuIdFloor.HasInvpcid)
                    {
                        CpuNative.Invpcid(1UL, kPcid, 0UL);
                    }
                    else
                    {
                        CpuNative.WriteCr3(taskPml4Phys | kPcid);
                    }
                }
                cpu->ActivePcid = kPcid;
                cpu->ActiveUserPcid = uPcid;
                cpu->KptiKernelCr3 = taskPml4Phys | kPcid | ContextTagCache.X64Cr3NoFlushBit;
                cpu->KptiUserCr3 = userRoot | uPcid | ContextTagCache.X64Cr3NoFlushBit;
                return userRoot | uPcid | noFlush;
            }

            cpu->ActivePcid = kPcid;
            cpu->ActiveUserPcid = 0;
            cpu->KptiKernelCr3 = 0UL;
            cpu->KptiUserCr3 = 0UL;
            return taskPml4Phys | kPcid | noFlush;
        }

        /// <summary>Clears active PCID and KPTI CR3 tracking fields on <paramref name="cpu"/> upon returning to kernel scheduler context.</summary>
        /// <param name="cpu">Executing processor's <see cref="CpuLocalData"/> slot.</param>
        internal static void ClearTaskDispatchCr3(CpuLocalData* cpu)
        {
            cpu->KptiKernelCr3 = 0UL;
            cpu->KptiUserCr3 = 0UL;
            cpu->ActivePcid = 0;
            cpu->ActiveUserPcid = 0;
        }

        /// <summary>Returns the root kernel CR3 value used when unwinding back into the Ring-0 scheduler loop.</summary>
        /// <returns>Kernel PML4 physical address tagged with PCID 0 and CR3_NOFLUSH when PCID is enabled.</returns>
        internal static ulong GetKernelSchedulerCr3()
        {
            return CpuIdFloor.HasPcid
                ? (PageTables.Pml4Physical | ContextTagCache.X64Cr3NoFlushBit)
                : PageTables.Pml4Physical;
        }

        /// <summary>Flushes all non-global TLB contexts on the executing x86_64 processor.</summary>
        internal static void FlushTlbLocalAll()
        {
            if (CpuIdFloor.HasInvpcid)
            {
                CpuNative.Invpcid(2UL, 0UL, 0UL);
            }
            else
            {
                CpuNative.WriteCr3(CpuNative.ReadCr3());
            }
            if (CpuLocal.IsInitialized)
            {
                ContextTagCache.InvalidateAllForCpu(CpuLocal.Current()->CpuId);
            }
        }

        /// <summary>Reports whether a synchronous local range shootdown leaves the executing CPU's cached PCID slot coherent for both kernel and user translations.</summary>
        /// <returns>True when INVPCID is present or KPTI is inactive.</returns>
        internal static bool CanPreserveLocalContextTagAfterRangeShootdown()
        {
            return CpuIdFloor.HasInvpcid || !PageTables.KptiEnabled;
        }

        /// <summary>Discovers PCIe endpoints and initializes VT-d or AMD-Vi hardware IOMMUs.</summary>
        internal static void InitializeIommuAfterSmp() => IommuHardware.InitializeAfterSmp();

        /// <summary>Drains pending VT-d or AMD-Vi fault records queued from interrupt context.</summary>
        internal static void DrainPendingIommuFaults() => IommuHardware.DrainPendingFaults();

        /// <summary>Flushes a modified IOMMU translation table cache line using CLFLUSHOPT or CLFLUSH when page walks are non-coherent.</summary>
        /// <param name="virtAddr">Virtual address inside the modified table entry.</param>
        /// <param name="coherent">True when hardware IOMMU page walks snoop CPU caches.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void FlushIommuTableCacheLine(ulong virtAddr, bool coherent)
        {
            if (!coherent)
            {
                if (CpuIdFloor.HasClflushOpt)
                {
                    CpuNative.Clflush(virtAddr);
                }
                else
                {
                    CpuNative.ClflushLegacy(virtAddr);
                }
            }
        }

        /// <summary>Synchronizes a VT-d context or AMD-Vi device-table entry and flushes IOTLB synchronously.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <param name="slptRootPhys">4 KB physical root address of the SLPT, or 0 when clearing.</param>
        /// <param name="agawCode">VT-d address-width code.</param>
        /// <param name="present">True to install the active domain translation, or false to clear to default-deny.</param>
        /// <returns>True once hardware confirmed completion.</returns>
        internal static bool IommuSyncDomain(byte unitIndex, ushort bdf, ushort domainId, ulong slptRootPhys, byte agawCode, bool present)
        {
            return IommuHardware.SyncDeviceContextAndFlush(unitIndex, bdf, domainId, slptRootPhys, agawCode, present);
        }

        /// <summary>Flushes hardware IOTLB for <paramref name="domainId"/> on <paramref name="unitIndex"/>.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <returns>True once hardware confirmed completion.</returns>
        internal static bool IommuSyncIotlb(byte unitIndex, ushort domainId)
        {
            return IommuHardware.FlushIotlbSynchronous(unitIndex, domainId);
        }

        /// <summary>Flushes a page-selective or domain-selective IOTLB range on <paramref name="unitIndex"/>.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <param name="iova">4 KB-aligned starting IOVA.</param>
        /// <param name="pageCount">Number of contiguous 4 KB pages affected.</param>
        /// <param name="wasPresent">True when replacing or unmapping an existing entry.</param>
        /// <returns>True once hardware confirmed completion.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool IommuSyncIotlbRange(byte unitIndex, ushort domainId, ulong iova, uint pageCount, bool wasPresent)
        {
            return IommuHardware.FlushIotlbRangeSynchronous(unitIndex, domainId, iova, pageCount, wasPresent);
        }

        /// <summary>Programs a VT-d or AMD-Vi interrupt-remapping entry and updates the hardware PCIe MSI-X table entry.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="irteIndex">Zero-based IRTE slot index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="cpuVector">Target CPU IDT interrupt vector.</param>
        /// <param name="msixEntryPhys">Physical address of the 16-byte PCIe MSI-X table entry.</param>
        /// <param name="enable">True to enable remapped delivery, or false to mask and clear the IRTE.</param>
        /// <returns>True once hardware confirmed completion.</returns>
        internal static bool IommuProgramIrteAndMsix(byte unitIndex, uint irteIndex, ushort bdf, byte cpuVector, ulong msixEntryPhys, bool enable)
        {
            return IommuHardware.ProgramIrteAndMsix(unitIndex, irteIndex, bdf, cpuVector, msixEntryPhys, enable);
        }

        /// <summary>Issues a hardware platform reset via ACPI FADT RESET_REG and PCI port 0x0CF9, then halts.</summary>
        internal static void HardwareReset()
        {
            if (AcpiMadt.ResetRegSupported && AcpiMadt.ResetRegAddr != 0UL)
            {
                if (AcpiMadt.ResetRegSpace == 1 && AcpiMadt.ResetRegAddr <= 0xFFFFUL)
                {
                    CpuNative.OutByte((ushort)AcpiMadt.ResetRegAddr, AcpiMadt.ResetValue);
                }
                else if (AcpiMadt.ResetRegSpace == 0 && AcpiMadt.ResetRegAddr < PciConfig.MaxDirectMapMmioPhys)
                {
                    PageTables.MapKernelMmio4K(AcpiMadt.ResetRegAddr);
                    KernelPlatform.FlushTlbGlobal();
                    KernelPlatform.WriteMmioU8(AcpiMadt.ResetRegAddr, AcpiMadt.ResetValue);
                }
            }
            CpuNative.OutByte(0x0CF9, 0x06);
            CpuNative.HaltLoop();
        }

        /// <summary>Attempts a hardware ACPI S5 soft power-off using parsed FADT PM1a/PM1b or HW-Reduced SLEEP_CONTROL_REG registers.</summary>
        private static void TryExecuteAcpiS5SoftOff()
        {
            AcpiS5Config cfg = AcpiFadtS5.Current;
            if (!cfg.Valid)
            {
                return;
            }
            if (cfg.HwReduced)
            {
                byte slpCtl = (byte)(((cfg.SlpTypA & 0x07u) << 2) | (1u << 5));
                if (cfg.SleepControlSpace == 1 && cfg.SleepControlAddr <= 0xFFFFUL)
                {
                    CpuNative.OutByte((ushort)cfg.SleepControlAddr, slpCtl);
                }
                else if (cfg.SleepControlSpace == 0 && cfg.SleepControlAddr != 0UL && cfg.SleepControlAddr < PciConfig.MaxDirectMapMmioPhys)
                {
                    PageTables.MapKernelMmio4K(cfg.SleepControlAddr);
                    KernelPlatform.FlushTlbGlobal();
                    KernelPlatform.WriteMmioU8(cfg.SleepControlAddr, slpCtl);
                }
                return;
            }
            if (cfg.Pm1aCntPort != 0)
            {
                ushort valA = (ushort)(((uint)(cfg.SlpTypA & 0x07u) << 10) | (1u << 13));
                CpuNative.OutWord(cfg.Pm1aCntPort, valA);
            }
            if (cfg.Pm1bCntPort != 0)
            {
                ushort valB = (ushort)(((uint)(cfg.SlpTypB & 0x07u) << 10) | (1u << 13));
                CpuNative.OutWord(cfg.Pm1bCntPort, valB);
            }
        }

        /// <summary>Halts all other online x86_64 processors and exits QEMU via isa-debug-exit, reboots when requested, powers off via ACPI S5 on clean halt, or halts forever.</summary>
        /// <param name="exitCode">Exit code written to QEMU isa-debug-exit port 0xF4 when under a hypervisor (0x10 for clean pass halt).</param>
        /// <param name="rebootOnHalt">True to trigger a hardware reset on bare metal.</param>
        internal static void HaltOrPlatformExit(byte exitCode, bool rebootOnHalt)
        {
            LocalApic.HaltOtherCpus();
            if (CpuIdFloor.IsHypervisorPresent)
            {
                CpuNative.OutByte(0xF4, exitCode);
            }
            if (rebootOnHalt)
            {
                if (!CpuIdFloor.IsHypervisorPresent && LocalApic.TscHz != 0UL)
                {
                    LocalApic.DelayMicroseconds(2_000_000UL);
                }
                HardwareReset();
            }
            if (exitCode == 0x10)
            {
                TryExecuteAcpiS5SoftOff();
            }
            CpuNative.HaltLoop();
        }

        /// <summary>Initializes an x86_64 FXSAVE/XSAVE state buffer with default FCW and MXCSR masks.</summary>
        /// <param name="stateVirt">Higher-half virtual address of the zeroed 4 KB state page.</param>
        internal static void InitializeThreadExtendedState(byte* stateVirt)
        {
            *(ushort*)(stateVirt + 0x00) = 0x037F;
            *(uint*)(stateVirt + 0x18) = 0x1F80u;
            if (CpuIdFloor.HasXsave)
            {
                *(ulong*)(stateVirt + 0x200) = 0x03UL;
            }
        }

        /// <summary>Computes the SysV/Windows x86_64 initial Ring-3 RSP (16-byte aligned minus 8-byte return slot).</summary>
        /// <param name="stackTop">Page-aligned upper boundary of the thread stack.</param>
        /// <returns>Initial RSP for entry into Ring 3.</returns>
        internal static ulong ComputeInitialUserStackPointer(ulong stackTop) => stackTop - 8UL;

        /// <summary>Initializes an x86_64 user thread's <see cref="TrapFrame"/> context.</summary>
        /// <param name="context">Target thread context.</param>
        /// <param name="entryRip">Initial Ring-3 RIP.</param>
        /// <param name="initialRsp">Initial Ring-3 RSP.</param>
        /// <param name="arg0">Initial RDI value.</param>
        /// <param name="arg1">Initial RSI value.</param>
        /// <param name="argR14">Initial R14 value.</param>
        internal static void InitializeThreadUserContext(
            TrapFrame* context,
            ulong entryRip,
            ulong initialRsp,
            ulong arg0,
            ulong arg1,
            ulong argR14)
        {
            context->Rip = entryRip;
            context->Cs = (ulong)(DescriptorTables.UserCodeSelector | 3);
            context->Rflags = ThreadManager.InitialUserRflags;
            context->Rsp = initialRsp;
            context->Ss = (ulong)(DescriptorTables.UserDataSelector | 3);
            context->Rdi = arg0;
            context->Rsi = arg1;
            context->R14 = argR14;
        }

        /// <summary>Stores WaitSetWait wakeup status and signaled index in RAX and RDX.</summary>
        /// <param name="context">Target waking thread context.</param>
        /// <param name="status">Wait completion status.</param>
        /// <param name="signaledIndex">Signaled handle index on success.</param>
        internal static void SetThreadWakeupResult(TrapFrame* context, KernelStatus status, ulong signaledIndex)
        {
            context->Rax = (ulong)(long)status;
            context->Rdx = (long)status < 0L ? 0UL : signaledIndex;
        }

        /// <summary>Populates an x86_64 thread's resume <see cref="TrapFrame"/> from a <see cref="SyscallFrame"/>.</summary>
        /// <param name="context">Target thread context.</param>
        /// <param name="frame">Active syscall register frame.</param>
        /// <param name="returnStatus">Default status stored in RAX when resumed.</param>
        internal static void PopulateSyscallResumeContext(TrapFrame* context, SyscallFrame* frame, KernelStatus returnStatus)
        {
            ulong restoredRflags = (frame->UserRflags & PicoTrap.SanitizedRflagsMask) | ThreadManager.InitialUserRflags;
            context->Rax = (ulong)(long)returnStatus;
            context->Rcx = frame->UserRip;
            context->Rdx = (long)returnStatus < 0L ? 0UL : frame->OutValue0;
            context->Rbx = frame->Rbx;
            context->Rbp = frame->Rbp;
            context->Rsi = frame->Arg1;
            context->Rdi = frame->Arg0;
            context->R8 = (long)returnStatus < 0L ? 0UL : frame->OutValue1;
            context->R9 = 0;
            context->R10 = 0;
            context->R11 = restoredRflags;
            context->R12 = frame->R12;
            context->R13 = frame->R13;
            context->R14 = frame->R14;
            context->R15 = frame->R15;
            context->Rip = frame->UserRip;
            context->Cs = (ulong)(DescriptorTables.UserCodeSelector | 3);
            context->Rflags = restoredRflags;
            context->Rsp = frame->UserRsp;
            context->Ss = (ulong)(DescriptorTables.UserDataSelector | 3);
        }

        /// <summary>Saves x87/SSE/AVX and FS/GS bases into <paramref name="thread"/>.</summary>
        /// <param name="thread">Target thread control block.</param>
        /// <param name="savedVolatileSimd">Optional pointer to 96 bytes holding saved caller XMM0..XMM5 lanes.</param>
        internal static void SaveThreadExtendedState(ThreadControlBlock* thread, byte* savedVolatileSimd)
        {
            void* area = (void*)PhysicalAllocator.PhysToVirt(thread->XsaveAreaPhys);
            if (CpuIdFloor.HasXsave)
            {
                if (CpuIdFloor.HasXsaveOpt)
                {
                    CpuNative.XsaveOptWithXmm(area, savedVolatileSimd);
                }
                else
                {
                    CpuNative.XsaveWithXmm(area, savedVolatileSimd);
                }
            }
            else
            {
                CpuNative.FxsaveWithXmm(area, savedVolatileSimd);
            }
            ulong fsBase = CpuIdFloor.HasFsgsbase
                ? CpuNative.ReadFsBase()
                : CpuNative.ReadMsr(CpuLocal.MsrFsBase);
            ulong gsBase = CpuNative.ReadMsr(CpuLocal.MsrKernelGsBase);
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

        /// <summary>Restores x87/SSE/AVX and FS/GS bases from <paramref name="thread"/>.</summary>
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
                    if (CpuIdFloor.HasFsgsbase)
                    {
                        CpuNative.WriteFsBase(wantFs);
                    }
                    else
                    {
                        CpuNative.WriteMsr(CpuLocal.MsrFsBase, wantFs);
                    }
                    cpu->CachedUserFsBase = wantFs;
                }
                if (!valid || cpu->CachedUserGsBase != wantGs)
                {
                    CpuNative.WriteMsr(CpuLocal.MsrKernelGsBase, wantGs);
                    cpu->CachedUserGsBase = wantGs;
                }
                cpu->UserTlsCacheValid = 1;
            }
            else
            {
                if (CpuIdFloor.HasFsgsbase)
                {
                    CpuNative.WriteFsBase(wantFs);
                }
                else
                {
                    CpuNative.WriteMsr(CpuLocal.MsrFsBase, wantFs);
                }
                CpuNative.WriteMsr(CpuLocal.MsrKernelGsBase, wantGs);
            }
            void* area = (void*)PhysicalAllocator.PhysToVirt(thread->XsaveAreaPhys);
            if (CpuIdFloor.HasXsave)
            {
                CpuNative.Xrstor(area);
            }
            else
            {
                CpuNative.Fxrstor(area);
            }
        }

        /// <summary>Emulates unprivileged Ring-3 RDFSBASE/RDGSBASE/WRFSBASE/WRGSBASE on baseline x86-64-v1 CPUs without CR4.FSGSBASE.</summary>
        /// <param name="task">Active user task.</param>
        /// <param name="thread">Active user thread.</param>
        /// <param name="frame">Mutable Ring-3 trap frame.</param>
        /// <returns>True when a valid FSGSBASE instruction was emulated and RIP was advanced.</returns>
        internal static bool TryHandleArchUserException(TaskControlBlock* task, ThreadControlBlock* thread, TrapFrame* frame)
        {
            if (frame->Vector != 6UL || CpuIdFloor.HasFsgsbase)
            {
                return false;
            }
            ulong rip = frame->Rip;
            if (rip < PageTables.UserVirtMin || rip >= VmoStore.UserMapMax - 5UL)
            {
                return false;
            }

            byte* code = stackalloc byte[5];
            bool fetched = false;
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                if (task->Pml4Physical != 0UL)
                {
                    fetched = true;
                    for (uint i = 0; i < 5u; i++)
                    {
                        ulong addr = rip + i;
                        if (!PageTables.TryLookupUserPte(task->Pml4Physical, addr, out ulong pte) ||
                            !PageTables.IsLeafUserExecutable(pte))
                        {
                            fetched = false;
                            break;
                        }
                        ulong phys = (pte & PageTables.AddrMask) + (addr & (PageTables.Page4K - 1UL));
                        code[i] = *(byte*)PhysicalAllocator.PhysToVirt(phys);
                    }
                }
                IrqSpinLock.Release(vlk, vTok);
            }
            if (!fetched || code[0] != 0xF3)
            {
                return false;
            }

            int idx = 1;
            bool rexW = false;
            bool rexB = false;
            if ((code[idx] & 0xF0) == 0x40)
            {
                rexW = (code[idx] & 0x08) != 0;
                rexB = (code[idx] & 0x01) != 0;
                idx++;
            }
            if (code[idx] != 0x0F || code[idx + 1] != 0xAE)
            {
                return false;
            }
            byte modrm = code[idx + 2];
            if ((modrm & 0xC0) != 0xC0)
            {
                return false;
            }
            uint regOp = (uint)((modrm >> 3) & 7);
            if (regOp > 3u)
            {
                return false;
            }
            int rm = (modrm & 7) | (rexB ? 8 : 0);
            ulong instrLen = (ulong)(idx + 3);

            if (regOp == 0u)
            {
                ulong val = CpuNative.ReadMsr(CpuLocal.MsrFsBase);
                SetTrapFrameGpr(frame, rm, rexW ? val : (uint)val);
                frame->Rip = rip + instrLen;
                return true;
            }
            if (regOp == 1u)
            {
                ulong val = CpuNative.ReadMsr(CpuLocal.MsrKernelGsBase);
                SetTrapFrameGpr(frame, rm, rexW ? val : (uint)val);
                frame->Rip = rip + instrLen;
                return true;
            }

            ulong writeVal = GetTrapFrameGpr(frame, rm);
            if (!rexW)
            {
                writeVal = (uint)writeVal;
            }
            if (((long)(writeVal << 16) >> 16) != (long)writeVal)
            {
                return false;
            }
            if (regOp == 2u)
            {
                CpuNative.WriteMsr(CpuLocal.MsrFsBase, writeVal);
                thread->UserFsBase = writeVal;
                if (CpuLocal.IsInitialized)
                {
                    CpuLocal.Current()->CachedUserFsBase = writeVal;
                }
            }
            else
            {
                CpuNative.WriteMsr(CpuLocal.MsrKernelGsBase, writeVal);
                thread->UserGsBase = writeVal;
                if (CpuLocal.IsInitialized)
                {
                    CpuLocal.Current()->CachedUserGsBase = writeVal;
                }
            }
            frame->Rip = rip + instrLen;
            return true;
        }

        /// <summary>Extracts normalized fault vector, error code, RIP, and CR2 address from an x86_64 <see cref="TrapFrame"/>.</summary>
        /// <param name="frame">Captured Ring-3 exception frame.</param>
        /// <param name="faultKind">Receives the x86_64 exception vector.</param>
        /// <param name="extraCode">Receives the x86_64 hardware error code.</param>
        /// <param name="faultRip">Receives the faulting RIP.</param>
        /// <param name="faultAddress">Receives CR2 when vector is 14 (#PF), or 0.</param>
        internal static void ExtractUserFaultInfo(
            TrapFrame* frame,
            out uint faultKind,
            out uint extraCode,
            out ulong faultRip,
            out ulong faultAddress)
        {
            faultKind = (uint)frame->Vector;
            extraCode = (uint)frame->ErrorCode;
            faultRip = frame->Rip;
            faultAddress = frame->Vector == 14UL ? CpuNative.ReadCr2() : 0UL;
        }

        /// <summary>Copies the 22-qword x86_64 <see cref="TrapFrame"/> directly into <see cref="FrozenRegisterState"/>.</summary>
        /// <param name="frame">Source x86_64 trap frame.</param>
        /// <param name="dst">Destination 176-byte portable snapshot register block.</param>
        internal static void PopulateFrozenSnapshotRegisters(TrapFrame* frame, FrozenRegisterState* dst)
        {
            dst->Rax = frame->Rax;
            dst->Rcx = frame->Rcx;
            dst->Rdx = frame->Rdx;
            dst->Rbx = frame->Rbx;
            dst->Rbp = frame->Rbp;
            dst->Rsi = frame->Rsi;
            dst->Rdi = frame->Rdi;
            dst->R8 = frame->R8;
            dst->R9 = frame->R9;
            dst->R10 = frame->R10;
            dst->R11 = frame->R11;
            dst->R12 = frame->R12;
            dst->R13 = frame->R13;
            dst->R14 = frame->R14;
            dst->R15 = frame->R15;
            dst->Vector = frame->Vector;
            dst->ErrorCode = frame->ErrorCode;
            dst->Rip = frame->Rip;
            dst->Cs = frame->Cs;
            dst->Rflags = frame->Rflags;
            dst->Rsp = frame->Rsp;
            dst->Ss = frame->Ss;
        }

        /// <summary>Reads one x86_64 GPR slot (0..15) from <paramref name="frame"/>.</summary>
        /// <param name="frame">Target Ring-3 interrupt frame.</param>
        /// <param name="regIndex">Architectural x86_64 register encoding (0=RAX .. 15=R15).</param>
        /// <returns>64-bit register value.</returns>
        private static ulong GetTrapFrameGpr(TrapFrame* frame, int regIndex)
        {
            return regIndex switch
            {
                0 => frame->Rax,
                1 => frame->Rcx,
                2 => frame->Rdx,
                3 => frame->Rbx,
                4 => frame->Rsp,
                5 => frame->Rbp,
                6 => frame->Rsi,
                7 => frame->Rdi,
                8 => frame->R8,
                9 => frame->R9,
                10 => frame->R10,
                11 => frame->R11,
                12 => frame->R12,
                13 => frame->R13,
                14 => frame->R14,
                _ => frame->R15
            };
        }

        /// <summary>Writes one x86_64 GPR slot (0..15) in <paramref name="frame"/>.</summary>
        /// <param name="frame">Target Ring-3 interrupt frame.</param>
        /// <param name="regIndex">Architectural x86_64 register encoding (0=RAX .. 15=R15).</param>
        /// <param name="value">64-bit value to store.</param>
        private static void SetTrapFrameGpr(TrapFrame* frame, int regIndex, ulong value)
        {
            switch (regIndex)
            {
                case 0: frame->Rax = value; break;
                case 1: frame->Rcx = value; break;
                case 2: frame->Rdx = value; break;
                case 3: frame->Rbx = value; break;
                case 4: frame->Rsp = value; break;
                case 5: frame->Rbp = value; break;
                case 6: frame->Rsi = value; break;
                case 7: frame->Rdi = value; break;
                case 8: frame->R8 = value; break;
                case 9: frame->R9 = value; break;
                case 10: frame->R10 = value; break;
                case 11: frame->R11 = value; break;
                case 12: frame->R12 = value; break;
                case 13: frame->R13 = value; break;
                case 14: frame->R14 = value; break;
                default: frame->R15 = value; break;
            }
        }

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

        /// <summary>Attempts a non-blocking single-byte read from COM1.</summary>
        /// <param name="value">Receives the dequeued byte on success, or 0 otherwise.</param>
        /// <returns>True when a byte was read from COM1.</returns>
        internal static bool TryReadSerialByte(out byte value) => SerialCom1.TryReadByte(out value);

        /// <summary>Writes a single byte directly to COM1 while the caller holds the serial lock.</summary>
        /// <param name="value">Byte to emit.</param>
        internal static void SerialWriteByteUnlocked(byte value) => SerialCom1.WriteByteUnlocked(value);

        /// <summary>Writes an ASCII string directly to COM1 while the caller holds the serial lock.</summary>
        /// <param name="text">ASCII string to emit.</param>
        internal static void SerialWriteUnlocked(string text) => SerialCom1.WriteUnlocked(text);

        /// <summary>Writes an ASCII line terminated by CRLF directly to COM1 while the caller holds the serial lock.</summary>
        /// <param name="text">ASCII string line to emit.</param>
        internal static void SerialWriteLineUnlocked(string text) => SerialCom1.WriteLineUnlocked(text);

        /// <summary>Writes a 64-bit unsigned integer in base 10 directly to COM1 while the caller holds the serial lock.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteDecUnlocked(ulong value) => SerialCom1.WriteDecUnlocked(value);

        /// <summary>Writes a 64-bit unsigned integer in uppercase hexadecimal directly to COM1 while the caller holds the serial lock.</summary>
        /// <param name="value">64-bit value to format.</param>
        internal static void SerialWriteHexUnlocked(ulong value) => SerialCom1.WriteHexUnlocked(value);
    }
}
