using System.Runtime.InteropServices;
using Basalt.Kernel.Io;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Arch.Arm64
{
    /// <summary>Dispatches ARM64 EL1/EL0 synchronous exceptions and GICv3 IRQs (Generic Timer, SGIs, SMMUv3 SPI, and ITS LPIs).</summary>
    internal static unsafe class Arm64TrapDispatcher
    {
        /// <summary>Cumulative count of unexpected or spurious external interrupts observed.</summary>
        internal static ulong ExternalInterruptCount;

        /// <summary>Handles non-SVC synchronous exceptions from EL0 and fatal synchronous traps from EL1.</summary>
        /// <param name="frame">Pointer to the 304-byte <see cref="TrapFrame"/> pushed by boot_trap_arm64.S.</param>
        /// <param name="savedFpSimd">Pointer to the 528-byte Q0..Q31+FPCR+FPSR state saved on entry.</param>
        [UnmanagedCallersOnly(EntryPoint = "BasaltArm64SyncHandler")]
        internal static void SyncHandler(TrapFrame* frame, byte* savedFpSimd)
        {
            bool fromEl0 = (frame->Spsr & 0xFUL) == 0UL;
            uint ec = (uint)((frame->Esr >> 26) & 0x3FUL);

            if (fromEl0)
            {
                frame->Vector = NormalizeEl0FaultKind(ec);
                ThreadManager.HandleRing3Exception(frame, savedFpSimd);
                return;
            }

            ArchHal.HaltOtherCpus();
            SerialPl011.WriteUnlocked("[FATAL-ARM64-SYNC] ec=");
            SerialPl011.WriteHexUnlocked(ec);
            SerialPl011.WriteUnlocked(" esr=");
            SerialPl011.WriteHexUnlocked(frame->Esr);
            SerialPl011.WriteUnlocked(" elr=");
            SerialPl011.WriteHexUnlocked(frame->Elr);
            SerialPl011.WriteUnlocked(" far=");
            SerialPl011.WriteHexUnlocked(frame->Far);
            SerialPl011.WriteLineUnlocked("");
            GopConsole.FillBanner(0x00CC2222u, 32);
            GopConsole.RenderBootFailureSummary("ARM64_EL1_FAULT", frame->Esr, frame->Elr);
            KernelPlatform.HaltOrQemuExit(0x21);
        }

        /// <summary>Handles all GICv3 Group-1 interrupts from EL0 and EL1 (Generic Timer PPI, Reschedule/Halt SGIs, SMMUv3 SPI, and ITS LPIs).</summary>
        /// <param name="frame">Pointer to the 304-byte <see cref="TrapFrame"/> pushed by boot_trap_arm64.S.</param>
        /// <param name="savedFpSimd">Pointer to the 528-byte Q0..Q31+FPCR+FPSR state saved on entry.</param>
        [UnmanagedCallersOnly(EntryPoint = "BasaltArm64IrqHandler")]
        internal static void IrqHandler(TrapFrame* frame, byte* savedFpSimd)
        {
            uint intId = CpuNative.ReadIccIar1() & 0x00FF_FFFFu;
            if (intId >= 1020u && intId < GicV3.LpiBaseIntId)
            {
                ExternalInterruptCount++;
                return;
            }

            bool fromEl0 = (frame->Spsr & 0xFUL) == 0UL;

            if (intId == GicV3.SgiHalt)
            {
                CpuNative.WriteIccEoir1(intId);
                CpuNative.HaltLoop();
                return;
            }

            if (intId == Arm64Acpi.El1PhysTimerGsiv)
            {
                GicV3.ForceDisarmTimer();
                Scheduler.OnTimerInterrupt(fromEl0);
                CpuNative.WriteIccEoir1(intId);
                if (fromEl0)
                {
                    ThreadManager.PreemptFromInterrupt(frame, savedFpSimd);
                }
                else if (CpuLocal.IsInitialized && CpuLocal.Current()->CurrentThread != 0UL)
                {
                    CpuLocal.Current()->ReschedPending = 1;
                }
                return;
            }

            if (intId == GicV3.SgiReschedule)
            {
                if (CpuLocal.IsInitialized)
                {
                    CpuLocal.Current()->RescheduleIpiCount++;
                }
                CpuNative.WriteIccEoir1(intId);
                if (fromEl0)
                {
                    if (Scheduler.OnRescheduleInterruptInRing3())
                    {
                        ThreadManager.PreemptFromInterrupt(frame, savedFpSimd);
                    }
                }
                else if (CpuLocal.IsInitialized &&
                    CpuLocal.Current()->CurrentThread != 0UL &&
                    Scheduler.OnRescheduleInterruptInRing3())
                {
                    CpuLocal.Current()->ReschedPending = 1;
                }
                return;
            }

            if (SmmuV3Hardware.PrimaryEventGsiv != 0u && intId == SmmuV3Hardware.PrimaryEventGsiv)
            {
                SmmuV3Hardware.HandleEventIrq();
                CpuNative.WriteIccEoir1(intId);
                if (CpuLocal.IsInitialized && CpuLocal.OnlineCpuCount > 1u)
                {
                    uint localCpu = CpuLocal.Current()->CpuId;
                    uint online = CpuLocal.OnlineCpuCount;
                    for (uint c = 0; c < online; c++)
                    {
                        if (c != localCpu)
                        {
                            ArchHal.SendRescheduleIpi(c);
                        }
                    }
                }
                if (fromEl0)
                {
                    ThreadManager.PreemptFromInterrupt(frame, savedFpSimd);
                }
                else if (CpuLocal.IsInitialized && CpuLocal.Current()->CurrentThread != 0UL)
                {
                    CpuLocal.Current()->ReschedPending = 1;
                }
                return;
            }

            if (intId >= GicV3.LpiBaseIntId && intId < (GicV3.LpiBaseIntId + GicV3.MaxLpiSlots))
            {
                byte cpuVec = GicV3.LookupVectorForLpi(intId);
                if (cpuVec != 0)
                {
                    IommuDomainStore.SignalDeviceVectorFromIsr(cpuVec, CpuNative.Rdtsc());
                }
                CpuNative.WriteIccEoir1(intId);
                if (fromEl0)
                {
                    if (Scheduler.OnRescheduleInterruptInRing3())
                    {
                        ThreadManager.PreemptFromInterrupt(frame, savedFpSimd);
                    }
                }
                else if (CpuLocal.IsInitialized &&
                    CpuLocal.Current()->CurrentThread != 0UL &&
                    Scheduler.OnRescheduleInterruptInRing3())
                {
                    CpuLocal.Current()->ReschedPending = 1;
                }
                return;
            }

            ExternalInterruptCount++;
            CpuNative.WriteIccEoir1(intId);
        }

        /// <summary>Normalizes an ARM64 ESR_EL1 Exception Class from EL0 into Basalt's cross-architecture fault kind contract.</summary>
        /// <param name="ec">6-bit ESR_EL1.EC exception class.</param>
        /// <returns>Normalized fault kind (14 for instruction/data aborts, 6 for illegal/unknown instruction, 13 for alignment/other).</returns>
        private static ulong NormalizeEl0FaultKind(uint ec)
        {
            if (ec == 0x20u || ec == 0x24u)
            {
                return 14UL;
            }
            if (ec == 0x00u || ec == 0x0Eu || ec == 0x3Cu)
            {
                return 6UL;
            }
            return 13UL;
        }
    }
}
