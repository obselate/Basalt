using System.Runtime.InteropServices;
using Basalt.Kernel.Io;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Represents the saved general-purpose register and CPU interrupt frame layout pushed by boot_trap.S.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct TrapFrame
    {
        /// <summary>Saved RAX register.</summary>
        internal ulong Rax;

        /// <summary>Saved RCX register.</summary>
        internal ulong Rcx;

        /// <summary>Saved RDX register.</summary>
        internal ulong Rdx;

        /// <summary>Saved RBX register.</summary>
        internal ulong Rbx;

        /// <summary>Saved RBP register.</summary>
        internal ulong Rbp;

        /// <summary>Saved RSI register.</summary>
        internal ulong Rsi;

        /// <summary>Saved RDI register.</summary>
        internal ulong Rdi;

        /// <summary>Saved R8 register.</summary>
        internal ulong R8;

        /// <summary>Saved R9 register.</summary>
        internal ulong R9;

        /// <summary>Saved R10 register.</summary>
        internal ulong R10;

        /// <summary>Saved R11 register.</summary>
        internal ulong R11;

        /// <summary>Saved R12 register.</summary>
        internal ulong R12;

        /// <summary>Saved R13 register.</summary>
        internal ulong R13;

        /// <summary>Saved R14 register.</summary>
        internal ulong R14;

        /// <summary>Saved R15 register.</summary>
        internal ulong R15;

        /// <summary>Hardware interrupt or exception vector number (0..255).</summary>
        internal ulong Vector;

        /// <summary>CPU-pushed hardware error code, or 0 for exceptions without an error code.</summary>
        internal ulong ErrorCode;

        /// <summary>Faulting or interrupted instruction pointer.</summary>
        internal ulong Rip;

        /// <summary>Code segment selector at the time of the trap.</summary>
        internal ulong Cs;

        /// <summary>RFLAGS register saved by the CPU.</summary>
        internal ulong Rflags;

        /// <summary>Stack pointer saved by the CPU.</summary>
        internal ulong Rsp;

        /// <summary>Stack segment selector saved by the CPU.</summary>
        internal ulong Ss;
    }

    /// <summary>Dispatches hardware exceptions, Local APIC timer interrupts, and SMP IPIs from IDT stubs.</summary>
    internal static unsafe class TrapDispatcher
    {
        /// <summary>Armed exception vector expected by a Ring-0 boot self-test, or 0 when disarmed.</summary>
        internal static ulong ExpectedTestVector;

        /// <summary>Recovery RIP installed into the trap frame when an armed self-test exception arrives.</summary>
        internal static ulong TestResumeRip;

        /// <summary>True once the armed self-test fault has been intercepted.</summary>
        internal static bool TestFaultCaptured;

        /// <summary>Vector number captured during the most recent self-test fault.</summary>
        internal static ulong CapturedVector;

        /// <summary>Hardware error code captured during the most recent self-test fault.</summary>
        internal static ulong CapturedErrorCode;

        /// <summary>CR2 linear address captured when the self-test fault was a #PF (vector 14).</summary>
        internal static ulong CapturedCr2;

        /// <summary>Total count of spurious or unclassified external interrupt vectors (&gt;= 32) safely ignored.</summary>
        internal static ulong ExternalInterruptCount;

        /// <summary>Arms a one-shot Ring-0 self-test fault trap that redirects execution to <paramref name="resumeRip"/>.</summary>
        /// <param name="expectedVector">Expected x86_64 exception vector number.</param>
        /// <param name="resumeRip">Instruction pointer to resume at after capturing fault telemetry.</param>
        internal static void ArmSelfTest(ulong expectedVector, ulong resumeRip)
        {
            ExpectedTestVector = expectedVector;
            TestResumeRip = resumeRip;
            TestFaultCaptured = false;
            CapturedVector = 0;
            CapturedErrorCode = 0;
            CapturedCr2 = 0;
        }

        /// <summary>Native entry point invoked by the common IDT stub in boot_trap.S.</summary>
        /// <param name="frame">Pointer to the saved <see cref="TrapFrame"/> on the interrupt stack.</param>
        /// <param name="savedXmm0To5">Pointer to 96 bytes holding caller XMM0..XMM5 lanes saved on ISR entry.</param>
        [UnmanagedCallersOnly(EntryPoint = "BasaltTrapDispatch")]
        internal static void Dispatch(TrapFrame* frame, byte* savedXmm0To5)
        {
            if (frame->Vector == LocalApic.VectorTlbShootdown)
            {
                TlbShootdown.HandleIpi();
                LocalApic.SendEoi();
                return;
            }

            if (frame->Vector == LocalApic.VectorTimer)
            {
                bool fromRing3 = (frame->Cs & 3UL) == 3UL;
                Scheduler.OnTimerInterrupt(fromRing3);
                LocalApic.SendEoi();
                if (fromRing3)
                {
                    ThreadManager.PreemptFromInterrupt(frame, savedXmm0To5);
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
                if ((frame->Cs & 3UL) == 3UL && Scheduler.OnRescheduleInterruptInRing3())
                {
                    ThreadManager.PreemptFromInterrupt(frame, savedXmm0To5);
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
                frame->Vector < (ulong)(IommuDomainStore.VectorDeviceIrqBase + IommuDomainStore.MaxIrqEvents))
            {
                uint irqEventId = (uint)(frame->Vector - IommuDomainStore.VectorDeviceIrqBase) + 1u;
                IommuDomainStore.SignalIrqEventFromIsr(irqEventId, CpuNative.Rdtsc());
                LocalApic.SendEoi();
                if ((frame->Cs & 3UL) == 3UL && Scheduler.OnRescheduleInterruptInRing3())
                {
                    ThreadManager.PreemptFromInterrupt(frame, savedXmm0To5);
                }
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
                return;
            }

            if ((frame->Cs & 3UL) == 3UL)
            {
                ThreadManager.HandleRing3Exception(frame, savedXmm0To5);
                return;
            }

            if (ExpectedTestVector != 0 && frame->Vector == ExpectedTestVector)
            {
                TestFaultCaptured = true;
                CapturedVector = frame->Vector;
                CapturedErrorCode = frame->ErrorCode;
                CapturedCr2 = frame->Vector == 14 ? CpuNative.ReadCr2() : 0;
                ExpectedTestVector = 0;
                frame->Rip = TestResumeRip;
                return;
            }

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
            CpuNative.QemuExit(0x21);
        }
    }
}
