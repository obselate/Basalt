using System.Runtime.InteropServices;
using Basalt.Kernel.Io;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Dispatches hardware exceptions, Local APIC timer interrupts, and SMP IPIs from IDT stubs.</summary>
    internal static unsafe class TrapDispatcher
    {
        /// <summary>Total count of spurious or unclassified external interrupt vectors (&gt;= 32) safely ignored.</summary>
        internal static ulong ExternalInterruptCount;

        /// <summary>Total count of hardware Non-Maskable Interrupts (vector 2) safely acknowledged via IRETQ.</summary>
        internal static ulong NmiCount;

        /// <summary>Native entry point invoked by the common IDT stub in boot_trap.S.</summary>
        /// <param name="frame">Pointer to the saved <see cref="TrapFrame"/> on the interrupt stack.</param>
        /// <param name="savedXmm0To5">Pointer to 96 bytes holding caller XMM0..XMM5 lanes saved on ISR entry.</param>
        [UnmanagedCallersOnly(EntryPoint = "BasaltTrapDispatch")]
        internal static void Dispatch(TrapFrame* frame, byte* savedXmm0To5)
        {
            if (frame->Vector == LocalApic.VectorHaltCpu)
            {
                LocalApic.SendEoi();
                CpuNative.HaltLoop();
                return;
            }

            if (frame->Vector == LocalApic.VectorTlbShootdown)
            {
                TlbShootdown.HandleIpi();
                LocalApic.SendEoi();
                return;
            }

            if (frame->Vector == LocalApic.VectorTimer)
            {
                if (CpuLocal.IsInitialized)
                {
                    CpuLocal.Current()->ArmedTimerDeadline = 0UL;
                }
                bool fromRing3 = (frame->Cs & 3UL) == 3UL;
                Scheduler.OnTimerInterrupt(fromRing3);
                LocalApic.SendEoi();
                if (fromRing3)
                {
                    ThreadManager.PreemptFromInterrupt(frame, savedXmm0To5);
                }
                else if (CpuLocal.IsInitialized && CpuLocal.Current()->CurrentThread != 0UL)
                {
                    CpuLocal.Current()->ReschedPending = 1;
                }
                return;
            }

            if (frame->Vector == LocalApic.VectorReschedule)
            {
                if (CpuLocal.IsInitialized)
                {
                    CpuLocal.Current()->RescheduleIpiCount++;
                }
                LocalApic.SendEoi();
                if ((frame->Cs & 3UL) == 3UL)
                {
                    if (Scheduler.OnRescheduleInterruptInRing3())
                    {
                        ThreadManager.PreemptFromInterrupt(frame, savedXmm0To5);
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

            if (frame->Vector == LocalApic.VectorIommuFault)
            {
                IommuHardware.HandleFaultInterrupt();
                LocalApic.SendEoi();
                if (CpuLocal.IsInitialized && CpuLocal.OnlineCpuCount > 1u)
                {
                    uint localCpu = CpuLocal.Current()->CpuId;
                    uint online = CpuLocal.OnlineCpuCount;
                    for (uint c = 0; c < online; c++)
                    {
                        if (c != localCpu)
                        {
                            LocalApic.SendIpi(CpuLocal.GetCpuSlot(c)->ApicId, LocalApic.VectorReschedule);
                        }
                    }
                }
                if ((frame->Cs & 3UL) == 3UL)
                {
                    ThreadManager.PreemptFromInterrupt(frame, savedXmm0To5);
                }
                return;
            }

            if (frame->Vector >= IommuDomainStore.VectorDeviceIrqBase &&
                frame->Vector < (ulong)(IommuDomainStore.VectorDeviceIrqBase + IommuDomainStore.DeviceIrqVectorCount))
            {
                IommuDomainStore.SignalDeviceVectorFromIsr((byte)frame->Vector, CpuNative.Rdtsc());
                LocalApic.SendEoi();
                if ((frame->Cs & 3UL) == 3UL)
                {
                    if (Scheduler.OnRescheduleInterruptInRing3())
                    {
                        ThreadManager.PreemptFromInterrupt(frame, savedXmm0To5);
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

            if (frame->Vector == 2UL)
            {
                NmiCount++;
                return;
            }

            if (frame->Vector == LocalApic.VectorSpurious)
            {
                ExternalInterruptCount++;
                return;
            }

            if (frame->Vector >= 32UL)
            {
                ExternalInterruptCount++;
                LocalApic.SendEoi();
                return;
            }

            if ((frame->Cs & 3UL) == 3UL)
            {
                ThreadManager.HandleRing3Exception(frame, savedXmm0To5);
                return;
            }

            LocalApic.HaltOtherCpus();
            SerialCom1.WriteUnlocked("[PANIC] Unhandled trap vec=");
            SerialCom1.WriteDecUnlocked(frame->Vector);
            SerialCom1.WriteUnlocked(" err=");
            SerialCom1.WriteHexUnlocked(frame->ErrorCode);
            SerialCom1.WriteUnlocked(" rip=");
            SerialCom1.WriteHexUnlocked(frame->Rip);
            SerialCom1.WriteUnlocked(" cr2=");
            SerialCom1.WriteHexUnlocked(CpuNative.ReadCr2());
            SerialCom1.WriteLineUnlocked("");
            GopConsole.FillBanner(0x00CC2222u, 32);
            GopConsole.RenderBootFailureSummary("KERNEL_TRAP", frame->Vector, frame->Rip);
            Platform.KernelPlatform.HaltOrQemuExit(0x21);
        }
    }
}
