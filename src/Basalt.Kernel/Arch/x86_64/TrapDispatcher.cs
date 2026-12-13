using System.Runtime.InteropServices;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Arch.X86_64
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct TrapFrame
    {
        internal ulong Rax;
        internal ulong Rcx;
        internal ulong Rdx;
        internal ulong Rbx;
        internal ulong Rbp;
        internal ulong Rsi;
        internal ulong Rdi;
        internal ulong R8;
        internal ulong R9;
        internal ulong R10;
        internal ulong R11;
        internal ulong R12;
        internal ulong R13;
        internal ulong R14;
        internal ulong R15;
        internal ulong Vector;
        internal ulong ErrorCode;
        internal ulong Rip;
        internal ulong Cs;
        internal ulong Rflags;
        internal ulong Rsp;
        internal ulong Ss;
    }

    internal static unsafe class TrapDispatcher
    {
        internal static ulong ExpectedTestVector;
        internal static ulong TestResumeRip;
        internal static bool TestFaultCaptured;
        internal static ulong CapturedVector;
        internal static ulong CapturedErrorCode;
        internal static ulong CapturedCr2;

        internal static void ArmSelfTest(ulong expectedVector, ulong resumeRip)
        {
            ExpectedTestVector = expectedVector;
            TestResumeRip = resumeRip;
            TestFaultCaptured = false;
            CapturedVector = 0;
            CapturedErrorCode = 0;
            CapturedCr2 = 0;
        }

        [UnmanagedCallersOnly(EntryPoint = "BasaltTrapDispatch")]
        internal static void Dispatch(TrapFrame* frame)
        {
            if ((frame->Cs & 3UL) == 3UL)
            {
                TaskManager.HandleRing3Fault(frame);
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

            SerialCom1.Write("[PANIC] Unhandled trap vec=");
            SerialCom1.WriteDec(frame->Vector);
            SerialCom1.Write(" err=");
            SerialCom1.WriteHex(frame->ErrorCode);
            SerialCom1.Write(" rip=");
            SerialCom1.WriteHex(frame->Rip);
            SerialCom1.Write(" cr2=");
            SerialCom1.WriteHex(CpuNative.ReadCr2());
            SerialCom1.WriteLine("");
            GopConsole.FillBanner(0x00CC2222u, 32);
            CpuNative.QemuExit(0x21);
        }
    }
}
