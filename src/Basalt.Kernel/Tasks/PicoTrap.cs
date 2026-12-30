using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Represents the register frame populated by the SYSCALL entry stub in boot_trap.S.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct SyscallFrame
    {
        /// <summary>Capability syscall number passed in RAX.</summary>
        internal ulong CallId;

        /// <summary>Syscall argument 0 passed in RDI.</summary>
        internal ulong Arg0;

        /// <summary>Syscall argument 1 passed in RSI.</summary>
        internal ulong Arg1;

        /// <summary>Syscall argument 2 passed in RDX.</summary>
        internal ulong Arg2;

        /// <summary>Syscall argument 3 passed in R10.</summary>
        internal ulong Arg3;

        /// <summary>Syscall argument 4 passed in R8.</summary>
        internal ulong Arg4;

        /// <summary>Syscall argument 5 passed in R9.</summary>
        internal ulong Arg5;

        /// <summary>User return RIP captured in RCX by SYSCALL.</summary>
        internal ulong UserRip;

        /// <summary>User RFLAGS captured in R11 by SYSCALL.</summary>
        internal ulong UserRflags;

        /// <summary>User stack pointer captured prior to switching to the kernel syscall stack.</summary>
        internal ulong UserRsp;

        /// <summary>Saved Ring-3 RBX register.</summary>
        internal ulong Rbx;

        /// <summary>Saved Ring-3 RBP register.</summary>
        internal ulong Rbp;

        /// <summary>Saved Ring-3 R12 register.</summary>
        internal ulong R12;

        /// <summary>Saved Ring-3 R13 register.</summary>
        internal ulong R13;

        /// <summary>Saved Ring-3 R14 register.</summary>
        internal ulong R14;

        /// <summary>Saved Ring-3 R15 register.</summary>
        internal ulong R15;

        /// <summary>Signed <see cref="KernelStatus"/> value returned to Ring 3 in RAX.</summary>
        internal long ReturnStatus;

        /// <summary>First output payload value returned to Ring 3 in RDX.</summary>
        internal ulong OutValue0;

        /// <summary>Second output payload value returned to Ring 3 in R8.</summary>
        internal ulong OutValue1;

        /// <summary>16-byte stack alignment padding.</summary>
        internal ulong Padding;

        /// <summary>Caller XMM0..XMM5 low 128-bit lanes preserved across Ring-0 SYSCALL execution.</summary>
        internal fixed byte SavedXmm0To5[96];
    }

    /// <summary>Represents the 160-byte Ring-3 VMO-mapped trap frame written by Ring 0 on every reflected Pico-process SYSCALL.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct PicoTrapFrame
    {
        /// <summary>Guest RAX value (foreign syscall number on trap entry, return value on resume).</summary>
        internal ulong Rax;

        /// <summary>Guest RDX register value.</summary>
        internal ulong Rdx;

        /// <summary>Guest RCX value captured by hardware SYSCALL (equals return RIP).</summary>
        internal ulong Rcx;

        /// <summary>Guest RBX register value.</summary>
        internal ulong Rbx;

        /// <summary>Guest RBP register value.</summary>
        internal ulong Rbp;

        /// <summary>Guest RSI register value.</summary>
        internal ulong Rsi;

        /// <summary>Guest RDI register value.</summary>
        internal ulong Rdi;

        /// <summary>Guest R8 register value.</summary>
        internal ulong R8;

        /// <summary>Guest R9 register value.</summary>
        internal ulong R9;

        /// <summary>Guest R10 register value.</summary>
        internal ulong R10;

        /// <summary>Sanitized guest R11 register value (RFLAGS captured by hardware SYSCALL).</summary>
        internal ulong R11;

        /// <summary>Guest R12 register value.</summary>
        internal ulong R12;

        /// <summary>Guest R13 register value.</summary>
        internal ulong R13;

        /// <summary>Guest R14 register value.</summary>
        internal ulong R14;

        /// <summary>Guest R15 register value.</summary>
        internal ulong R15;

        /// <summary>Guest instruction pointer immediately following the trapped SYSCALL instruction.</summary>
        internal ulong GuestRip;

        /// <summary>Guest stack pointer captured at SYSCALL entry before switching to <see cref="HandlerRsp"/>.</summary>
        internal ulong GuestRsp;

        /// <summary>Sanitized guest RFLAGS preserved for user-space restoration.</summary>
        internal ulong GuestRflags;

        /// <summary>16-byte-aligned Ring-3 handler stack pointer loaded into RSP when reflecting a trap, or 0 to use guest RSP.</summary>
        internal ulong HandlerRsp;

        /// <summary>Re-entrancy guard set to 1 by Ring 0 during reflection and cleared to 0 by the handler before resuming the guest.</summary>
        internal uint ActiveFlag;

        /// <summary>Monotonically incremented count of guest SYSCALL traps reflected through this frame.</summary>
        internal uint TrapCount;
    }

    /// <summary>Represents the 304-byte Ring-3 VMO-mapped frame populated by Ring 0 on a reflected synchronous Pico-process exception.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct PicoFaultFrame
    {
        /// <summary>Saved guest general-purpose registers (x86_64 indices 0..14, ARM64 X0..X30).</summary>
        internal fixed ulong Regs[31];

        /// <summary>Faulting guest instruction pointer (x86_64 RIP, ARM64 ELR_EL1).</summary>
        internal ulong GuestRip;

        /// <summary>Faulting guest stack pointer (x86_64 RSP, ARM64 SP_EL0).</summary>
        internal ulong GuestRsp;

        /// <summary>Sanitized guest flags (x86_64 RFLAGS, ARM64 NZCV).</summary>
        internal ulong GuestFlags;

        /// <summary>Faulting linear address (x86_64 CR2 on #PF, ARM64 FAR_EL1 on abort or alignment fault).</summary>
        internal ulong FaultAddress;

        /// <summary>Optional 16-byte-aligned Ring-3 fault handler stack pointer, or 0 to reuse guest stack.</summary>
        internal ulong HandlerRsp;

        /// <summary>Normalized synchronous exception vector (0, 3, 6, 13, or 14).</summary>
        internal uint FaultVector;

        /// <summary>Architecture error code or low 32 bits of ESR_EL1.</summary>
        internal uint ErrorCode;

        /// <summary>Re-entrancy guard set to 1 by Ring 0 and cleared by the Ring-3 fault handler before resume.</summary>
        internal uint ActiveFlag;

        /// <summary>Monotonically incremented count of reflected synchronous exceptions.</summary>
        internal uint FaultCount;
    }

    /// <summary>Validates Call 11 PicoTrapRegister requests and performs SMAP-clean Ring-0 to Ring-3 Pico-process SYSCALL and exception reflection.</summary>
    internal static unsafe class PicoTrap
    {
        /// <summary>Safe Ring-3 RFLAGS bits preserved across SYSCALL and SYSRETQ (CF, PF, AF, ZF, SF, DF, OF, AC, ID).</summary>
        internal const ulong SanitizedRflagsMask = 0x0024_0CD5UL;

        /// <summary>Baseline Ring-3 RFLAGS enabling hardware interrupts (IF=1, reserved bit 1 set, DF=0).</summary>
        internal const ulong InitialUserRflags = 0x0000_0202UL;

        /// <summary>Fault mask bit enabling divide-error (#DE, vector 0) reflection.</summary>
        internal const ulong FaultMaskDivideError = 1UL << 0;

        /// <summary>Fault mask bit enabling breakpoint (#BP, vector 3 or ARM64 BRK) reflection.</summary>
        internal const ulong FaultMaskBreakpoint = 1UL << 3;

        /// <summary>Fault mask bit enabling invalid-opcode (#UD, vector 6 or ARM64 undefined instruction) reflection.</summary>
        internal const ulong FaultMaskInvalidOpcode = 1UL << 6;

        /// <summary>Fault mask bit enabling general-protection (#GP, vector 13 or ARM64 alignment) reflection.</summary>
        internal const ulong FaultMaskGeneralProtection = 1UL << 13;

        /// <summary>Fault mask bit enabling page-fault (#PF, vector 14 or ARM64 abort) reflection.</summary>
        internal const ulong FaultMaskPageFault = 1UL << 14;

        /// <summary>Combined bitmask of all synchronous Pico exceptions permitted on Call 11.</summary>
        internal const ulong ValidFaultMask =
            FaultMaskDivideError |
            FaultMaskBreakpoint |
            FaultMaskInvalidOpcode |
            FaultMaskGeneralProtection |
            FaultMaskPageFault;

        /// <summary>Validates a thread's Call 11 (PicoTrapRegister) handler entry point and trap-frame VMO address.</summary>
        /// <param name="taskFlags">Calling task flags requiring <see cref="TaskFlags.PicoProcess"/>.</param>
        /// <param name="taskPml4Phys">Physical address of the calling task PML4.</param>
        /// <param name="trapHandlerRip">User-executable Ring-3 trap handler instruction pointer.</param>
        /// <param name="trapFrameVaddr">8-byte-aligned single-page user-writable virtual address of <see cref="PicoTrapFrame"/>.</param>
        /// <returns><see cref="KernelStatus.Ok"/> when valid, <see cref="KernelStatus.AccessDenied"/> for non-Pico tasks, or <see cref="KernelStatus.InvalidArgument"/>.</returns>
        internal static KernelStatus ValidateRegistration(
            TaskFlags taskFlags,
            ulong taskPml4Phys,
            ulong trapHandlerRip,
            ulong trapFrameVaddr)
        {
            return ValidateRegistrationAndResolve(taskFlags, taskPml4Phys, trapHandlerRip, trapFrameVaddr, out _);
        }

        /// <summary>Validates a Call 11 registration and resolves the physical address of <see cref="PicoTrapFrame"/> for immediate epoch caching.</summary>
        /// <param name="taskFlags">Calling task flags requiring <see cref="TaskFlags.PicoProcess"/>.</param>
        /// <param name="taskPml4Phys">Physical address of the calling task PML4.</param>
        /// <param name="trapHandlerRip">User-executable Ring-3 trap handler instruction pointer.</param>
        /// <param name="trapFrameVaddr">8-byte-aligned single-page user-writable virtual address of <see cref="PicoTrapFrame"/>.</param>
        /// <param name="outFramePhys">Receives the validated physical address of <paramref name="trapFrameVaddr"/> on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> when valid, <see cref="KernelStatus.AccessDenied"/> for non-Pico tasks, or <see cref="KernelStatus.InvalidArgument"/>.</returns>
        internal static KernelStatus ValidateRegistrationAndResolve(
            TaskFlags taskFlags,
            ulong taskPml4Phys,
            ulong trapHandlerRip,
            ulong trapFrameVaddr,
            out ulong outFramePhys)
        {
            outFramePhys = 0UL;
            if ((taskFlags & TaskFlags.PicoProcess) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (taskPml4Phys == 0)
            {
                return KernelStatus.InvalidArgument;
            }
            if (trapHandlerRip < PageTables.UserVirtMin || trapHandlerRip >= VmoStore.UserMapMax)
            {
                return KernelStatus.InvalidArgument;
            }
            if (!PageTables.IsUserExecutableAddress(taskPml4Phys, trapHandlerRip))
            {
                return KernelStatus.InvalidArgument;
            }

            ulong frameSize = (ulong)sizeof(PicoTrapFrame);
            if ((trapFrameVaddr & 7UL) != 0UL ||
                trapFrameVaddr < PageTables.UserVirtMin ||
                trapFrameVaddr > VmoStore.UserMapMax - frameSize)
            {
                return KernelStatus.InvalidArgument;
            }
            if (((trapFrameVaddr & (PageTables.Page4K - 1UL)) + frameSize) > PageTables.Page4K)
            {
                return KernelStatus.InvalidArgument;
            }
            if (!PageTables.TryLookupUserPte(taskPml4Phys, trapFrameVaddr, out ulong leafPte) ||
                !PageTables.IsLeafUserWritableData(leafPte))
            {
                return KernelStatus.InvalidArgument;
            }
            outFramePhys = (leafPte & PageTables.AddrMask) + (trapFrameVaddr & (PageTables.Page4K - 1UL));
            return KernelStatus.Ok;
        }

        /// <summary>Reflects a Pico-process SYSCALL using integer-only epoch-cache hit validation without touching vector registers while holding VmoLock.</summary>
        /// <param name="taskFlags">Calling task flags.</param>
        /// <param name="taskPml4Phys">Physical address of the calling task PML4.</param>
        /// <param name="currentTaskEpoch">Current per-task <see cref="TaskControlBlock.Pml4MutationEpoch"/> read under VmoLock.</param>
        /// <param name="trapHandlerRip">Registered Ring-3 trap handler RIP.</param>
        /// <param name="trapFrameVaddr">Registered Ring-3 <see cref="PicoTrapFrame"/> virtual address.</param>
        /// <param name="frame">Active kernel <see cref="SyscallFrame"/> redirected to the handler on hit.</param>
        /// <param name="cachedEpoch">Per-thread cached <see cref="TaskControlBlock.Pml4MutationEpoch"/>.</param>
        /// <param name="cachedFramePhys">Per-thread cached physical address of <see cref="PicoTrapFrame"/>.</param>
        /// <param name="cachedStackPage">Per-thread cached verified writable handler stack page index.</param>
        /// <returns>True when reflected cleanly on a cache hit, or false without mutating state when slow fallback is required.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryReflectSyscallFast(
            TaskFlags taskFlags,
            ulong taskPml4Phys,
            ulong currentTaskEpoch,
            ulong trapHandlerRip,
            ulong trapFrameVaddr,
            SyscallFrame* frame,
            ulong cachedEpoch,
            ulong cachedFramePhys,
            ulong cachedStackPage)
        {
            if (frame == null ||
                (taskFlags & TaskFlags.PicoProcess) == 0 ||
                taskPml4Phys == 0 ||
                currentTaskEpoch == 0UL ||
                trapHandlerRip == 0UL ||
                trapFrameVaddr == 0UL ||
                cachedEpoch == 0UL ||
                cachedFramePhys == 0UL ||
                cachedStackPage == 0UL ||
                cachedEpoch != currentTaskEpoch)
            {
                return false;
            }

            PicoTrapFrame* tf = (PicoTrapFrame*)KernelPlatform.PhysToVirt(cachedFramePhys);
            if (tf->ActiveFlag != 0u)
            {
                return false;
            }

            ulong configuredRsp = tf->HandlerRsp;
            ulong candidateRsp = configuredRsp != 0UL ? configuredRsp : frame->UserRsp;
            ulong alignMask = PageTables.PicoStackAlignMask(configuredRsp);
            if ((candidateRsp & alignMask) != 0UL ||
                candidateRsp < PageTables.UserVirtMin + 64UL ||
                candidateRsp >= VmoStore.SystemUserMapMax)
            {
                return false;
            }

            ulong pageTop = (candidateRsp - 8UL) >> 12;
            ulong pageLow = (candidateRsp - 64UL) >> 12;
            if (pageTop != cachedStackPage || pageLow != cachedStackPage)
            {
                return false;
            }

            ulong sanitizedGuestRflags = (frame->UserRflags & SanitizedRflagsMask) | InitialUserRflags;
            tf->Rax = frame->CallId;
            tf->Rdx = frame->Arg2;
            tf->Rcx = frame->UserRip;
            tf->Rbx = frame->Rbx;
            tf->Rbp = frame->Rbp;
            tf->Rsi = frame->Arg1;
            tf->Rdi = frame->Arg0;
            tf->R8 = frame->Arg4;
            tf->R9 = frame->Arg5;
            tf->R10 = frame->Arg3;
            tf->R11 = sanitizedGuestRflags;
            tf->R12 = frame->R12;
            tf->R13 = frame->R13;
            tf->R14 = frame->R14;
            tf->R15 = frame->R15;
            tf->GuestRip = frame->UserRip;
            tf->GuestRsp = frame->UserRsp;
            tf->GuestRflags = sanitizedGuestRflags;
            tf->ActiveFlag = 1u;
            tf->TrapCount++;

            frame->UserRip = trapHandlerRip;
            frame->UserRsp = candidateRsp;
            frame->UserRflags = InitialUserRflags;
            frame->ReturnStatus = (long)trapFrameVaddr;
            frame->OutValue0 = tf->Rax;
            frame->OutValue1 = tf->GuestRip;
            return true;
        }

        /// <summary>Reflects a non-trampoline Pico-process SYSCALL to the thread's registered Ring-3 handler while holding VmoLock.</summary>
        /// <param name="taskFlags">Calling task flags.</param>
        /// <param name="taskPml4Phys">Physical address of the calling task PML4.</param>
        /// <param name="trapHandlerRip">Registered Ring-3 trap handler RIP.</param>
        /// <param name="trapFrameVaddr">Registered Ring-3 <see cref="PicoTrapFrame"/> virtual address.</param>
        /// <param name="frame">Active kernel <see cref="SyscallFrame"/> redirected to the handler on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> when reflected, or a negative status code written into <see cref="SyscallFrame.ReturnStatus"/>.</returns>
        internal static KernelStatus TryReflectSyscall(
            TaskFlags taskFlags,
            ulong taskPml4Phys,
            ulong trapHandlerRip,
            ulong trapFrameVaddr,
            SyscallFrame* frame)
        {
            ulong localEpoch = 0UL;
            ulong localFramePhys = 0UL;
            ulong localStackPage = 0UL;
            return TryReflectSyscallCached(
                taskFlags,
                taskPml4Phys,
                currentTaskEpoch: 1UL,
                trapHandlerRip,
                trapFrameVaddr,
                frame,
                ref localEpoch,
                ref localFramePhys,
                ref localStackPage);
        }

        /// <summary>Reflects a non-trampoline Pico-process SYSCALL using epoch-validated PTE caching while holding VmoLock.</summary>
        /// <param name="taskFlags">Calling task flags.</param>
        /// <param name="taskPml4Phys">Physical address of the calling task PML4.</param>
        /// <param name="currentTaskEpoch">Current per-task <see cref="TaskControlBlock.Pml4MutationEpoch"/> read under VmoLock.</param>
        /// <param name="trapHandlerRip">Registered Ring-3 trap handler RIP.</param>
        /// <param name="trapFrameVaddr">Registered Ring-3 <see cref="PicoTrapFrame"/> virtual address.</param>
        /// <param name="frame">Active kernel <see cref="SyscallFrame"/> redirected to the handler on success.</param>
        /// <param name="cachedEpoch">Per-thread cached <see cref="TaskControlBlock.Pml4MutationEpoch"/>.</param>
        /// <param name="cachedFramePhys">Per-thread cached physical address of <see cref="PicoTrapFrame"/>.</param>
        /// <param name="cachedStackPage">Per-thread cached verified writable handler stack page index.</param>
        /// <returns><see cref="KernelStatus.Ok"/> when reflected, or a negative status code written into <see cref="SyscallFrame.ReturnStatus"/>.</returns>
        internal static KernelStatus TryReflectSyscallCached(
            TaskFlags taskFlags,
            ulong taskPml4Phys,
            ulong currentTaskEpoch,
            ulong trapHandlerRip,
            ulong trapFrameVaddr,
            SyscallFrame* frame,
            ref ulong cachedEpoch,
            ref ulong cachedFramePhys,
            ref ulong cachedStackPage)
        {
            if (frame == null)
            {
                return KernelStatus.InvalidArgument;
            }
            if ((taskFlags & TaskFlags.PicoProcess) == 0 ||
                taskPml4Phys == 0 ||
                trapHandlerRip == 0UL ||
                trapFrameVaddr == 0UL)
            {
                frame->ReturnStatus = (long)KernelStatus.InvalidSyscallOrigin;
                return KernelStatus.InvalidSyscallOrigin;
            }

            ulong currentEpoch = currentTaskEpoch != 0UL ? currentTaskEpoch : 1UL;
            ulong framePhys;
            bool cacheHit = cachedEpoch != 0UL && cachedEpoch == currentEpoch && cachedFramePhys != 0UL;
            if (cacheHit)
            {
                framePhys = cachedFramePhys;
            }
            else
            {
                ulong frameSize = (ulong)sizeof(PicoTrapFrame);
                if (trapHandlerRip < PageTables.UserVirtMin ||
                    trapHandlerRip >= VmoStore.UserMapMax ||
                    !PageTables.IsUserExecutableAddress(taskPml4Phys, trapHandlerRip))
                {
                    cachedEpoch = 0UL;
                    frame->ReturnStatus = (long)KernelStatus.Revoked;
                    return KernelStatus.Revoked;
                }

                if ((trapFrameVaddr & 7UL) != 0UL ||
                    trapFrameVaddr < PageTables.UserVirtMin ||
                    trapFrameVaddr > VmoStore.UserMapMax - frameSize ||
                    ((trapFrameVaddr & (PageTables.Page4K - 1UL)) + frameSize) > PageTables.Page4K ||
                    !PageTables.TryLookupUserPte(taskPml4Phys, trapFrameVaddr, out ulong leafPte) ||
                    !PageTables.IsLeafUserWritableData(leafPte))
                {
                    cachedEpoch = 0UL;
                    frame->ReturnStatus = (long)KernelStatus.Revoked;
                    return KernelStatus.Revoked;
                }

                framePhys = (leafPte & PageTables.AddrMask) + (trapFrameVaddr & (PageTables.Page4K - 1UL));
            }

            PicoTrapFrame* tf = (PicoTrapFrame*)KernelPlatform.PhysToVirt(framePhys);
            if (tf->ActiveFlag != 0u)
            {
                frame->ReturnStatus = (long)KernelStatus.InvalidSyscallOrigin;
                return KernelStatus.InvalidSyscallOrigin;
            }

            ulong configuredRsp = tf->HandlerRsp;
            ulong candidateRsp = configuredRsp != 0UL ? configuredRsp : frame->UserRsp;
            ulong alignMask = PageTables.PicoStackAlignMask(configuredRsp);
            if ((candidateRsp & alignMask) != 0UL ||
                candidateRsp < PageTables.UserVirtMin + 64UL ||
                candidateRsp >= VmoStore.SystemUserMapMax)
            {
                frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                return KernelStatus.InvalidArgument;
            }

            ulong pageTop = (candidateRsp - 8UL) >> 12;
            ulong pageLow = (candidateRsp - 64UL) >> 12;
            if (!(cacheHit && pageTop == cachedStackPage && pageLow == cachedStackPage))
            {
                if (!PageTables.IsUserWritableAddress(taskPml4Phys, candidateRsp - 8UL) ||
                    (pageLow != pageTop && !PageTables.IsUserWritableAddress(taskPml4Phys, candidateRsp - 64UL)))
                {
                    frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    return KernelStatus.InvalidArgument;
                }
                cachedFramePhys = framePhys;
                cachedStackPage = pageTop == pageLow ? pageTop : 0UL;
                cachedEpoch = currentEpoch;
            }

            ulong sanitizedGuestRflags = (frame->UserRflags & SanitizedRflagsMask) | InitialUserRflags;
            tf->Rax = frame->CallId;
            tf->Rdx = frame->Arg2;
            tf->Rcx = frame->UserRip;
            tf->Rbx = frame->Rbx;
            tf->Rbp = frame->Rbp;
            tf->Rsi = frame->Arg1;
            tf->Rdi = frame->Arg0;
            tf->R8 = frame->Arg4;
            tf->R9 = frame->Arg5;
            tf->R10 = frame->Arg3;
            tf->R11 = sanitizedGuestRflags;
            tf->R12 = frame->R12;
            tf->R13 = frame->R13;
            tf->R14 = frame->R14;
            tf->R15 = frame->R15;
            tf->GuestRip = frame->UserRip;
            tf->GuestRsp = frame->UserRsp;
            tf->GuestRflags = sanitizedGuestRflags;
            tf->ActiveFlag = 1u;
            tf->TrapCount++;

            frame->UserRip = trapHandlerRip;
            frame->UserRsp = candidateRsp;
            frame->UserRflags = InitialUserRflags;
            frame->ReturnStatus = (long)trapFrameVaddr;
            frame->OutValue0 = tf->Rax;
            frame->OutValue1 = tf->GuestRip;
            return KernelStatus.Ok;
        }

        /// <summary>Validates optional Call 11 synchronous exception reflection handler, frame address, and mask arguments.</summary>
        /// <param name="taskFlags">Calling task flags requiring <see cref="TaskFlags.PicoProcess"/>.</param>
        /// <param name="taskPml4Phys">Physical address of the calling task PML4.</param>
        /// <param name="trapFrameVaddr">Validated syscall <see cref="PicoTrapFrame"/> virtual address used for non-overlap checking.</param>
        /// <param name="faultHandlerRip">Optional Ring-3 executable fault handler RIP, or 0 to disable.</param>
        /// <param name="faultFrameVaddr">Optional single-page user-writable <see cref="PicoFaultFrame"/> virtual address, or 0 to disable.</param>
        /// <param name="faultMask">Bitmask of reflectable faults matching <see cref="ValidFaultMask"/>, or 0 to disable.</param>
        /// <param name="reservedArg5">Reserved Call 11 argument 5 (must be 0).</param>
        /// <returns><see cref="KernelStatus.Ok"/> when valid, or an explicit negative error code.</returns>
        internal static KernelStatus ValidateFaultRegistration(
            TaskFlags taskFlags,
            ulong taskPml4Phys,
            ulong trapFrameVaddr,
            ulong faultHandlerRip,
            ulong faultFrameVaddr,
            ulong faultMask,
            ulong reservedArg5)
        {
            if (reservedArg5 != 0UL)
            {
                return KernelStatus.InvalidArgument;
            }
            if ((taskFlags & TaskFlags.PicoProcess) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (faultHandlerRip == 0UL && faultFrameVaddr == 0UL && faultMask == 0UL)
            {
                return KernelStatus.Ok;
            }
            if (faultHandlerRip == 0UL ||
                faultFrameVaddr == 0UL ||
                faultMask == 0UL ||
                (faultMask & ~ValidFaultMask) != 0UL)
            {
                return KernelStatus.InvalidArgument;
            }
            if (taskPml4Phys == 0UL ||
                faultHandlerRip < PageTables.UserVirtMin ||
                faultHandlerRip >= VmoStore.UserMapMax ||
                !PageTables.IsUserExecutableAddress(taskPml4Phys, faultHandlerRip))
            {
                return KernelStatus.InvalidArgument;
            }

            ulong faultSize = (ulong)sizeof(PicoFaultFrame);
            if ((faultFrameVaddr & 7UL) != 0UL ||
                faultFrameVaddr < PageTables.UserVirtMin ||
                faultFrameVaddr > VmoStore.UserMapMax - faultSize ||
                ((faultFrameVaddr & (PageTables.Page4K - 1UL)) + faultSize) > PageTables.Page4K ||
                !PageTables.TryLookupUserPte(taskPml4Phys, faultFrameVaddr, out ulong leafPte) ||
                !PageTables.IsLeafUserWritableData(leafPte))
            {
                return KernelStatus.InvalidArgument;
            }

            ulong trapEnd = trapFrameVaddr + (ulong)sizeof(PicoTrapFrame);
            ulong faultEnd = faultFrameVaddr + faultSize;
            if (trapFrameVaddr != 0UL && faultFrameVaddr < trapEnd && trapFrameVaddr < faultEnd)
            {
                return KernelStatus.InvalidArgument;
            }
            return KernelStatus.Ok;
        }

        /// <summary>Attempts to reflect a masked synchronous Ring-3 exception into the registered Pico fault handler without acquiring spinlocks.</summary>
        /// <param name="task">Active Pico-process task control block.</param>
        /// <param name="faultHandlerRip">Registered Ring-3 executable fault handler RIP.</param>
        /// <param name="faultFrameVaddr">Registered Ring-3 writable <see cref="PicoFaultFrame"/> virtual address.</param>
        /// <param name="faultMask">Subscribed fault mask.</param>
        /// <param name="rawFaultAddr">Raw hardware fault address (CR2 on x86_64 #PF, FAR_EL1 on ARM64).</param>
        /// <param name="frame">Mutable hardware <see cref="TrapFrame"/> redirected to the handler when returning true.</param>
        /// <returns>True when redirected cleanly to the Ring-3 handler, or false to fall through to task freeze or termination.</returns>
        internal static bool TryReflectException(
            TaskControlBlock* task,
            ulong faultHandlerRip,
            ulong faultFrameVaddr,
            ulong faultMask,
            ulong rawFaultAddr,
            TrapFrame* frame)
        {
            if (task == null ||
                frame == null ||
                (task->Flags & TaskFlags.PicoProcess) == 0 ||
                faultHandlerRip == 0UL ||
                faultFrameVaddr == 0UL ||
                faultMask == 0UL)
            {
                return false;
            }
            if (!PageTables.TryExtractPicoReflectableFault(
                frame,
                faultMask,
                rawFaultAddr,
                out uint faultVec,
                out uint errCode,
                out ulong faultAddr,
                out ulong guestRip,
                out ulong guestRsp,
                out ulong guestFlags))
            {
                return false;
            }

            ulong faultSize = (ulong)sizeof(PicoFaultFrame);
            if (faultHandlerRip < PageTables.UserVirtMin ||
                faultHandlerRip >= VmoStore.UserMapMax ||
                (faultFrameVaddr & 7UL) != 0UL ||
                faultFrameVaddr < PageTables.UserVirtMin ||
                faultFrameVaddr > VmoStore.UserMapMax - faultSize ||
                ((faultFrameVaddr & (PageTables.Page4K - 1UL)) + faultSize) > PageTables.Page4K)
            {
                return false;
            }

            KernelPlatform.AtomicFetchAddU32(&task->InFlightPicoReflect, 1u);
            bool reflected = false;
            ulong pml4 = task->Pml4Physical;
            if (task->State < TaskState.Frozen &&
                pml4 != 0UL &&
                PageTables.IsUserExecutableAddress(pml4, faultHandlerRip) &&
                PageTables.TryLookupUserPte(pml4, faultFrameVaddr, out ulong leafPte) &&
                PageTables.IsLeafUserWritableData(leafPte))
            {
                ulong framePhys = (leafPte & PageTables.AddrMask) + (faultFrameVaddr & (PageTables.Page4K - 1UL));
                PicoFaultFrame* ff = (PicoFaultFrame*)KernelPlatform.PhysToVirt(framePhys);
                if (ff->ActiveFlag == 0u)
                {
                    ulong configuredRsp = ff->HandlerRsp;
                    ulong candidateRsp = configuredRsp != 0UL ? configuredRsp : guestRsp;
                    ulong alignMask = PageTables.PicoStackAlignMask(configuredRsp);
                    if ((candidateRsp & alignMask) == 0UL &&
                        candidateRsp >= PageTables.UserVirtMin + 64UL &&
                        candidateRsp < VmoStore.SystemUserMapMax &&
                        PageTables.IsUserWritableAddress(pml4, candidateRsp - 8UL) &&
                        (((candidateRsp - 64UL) >> 12) == ((candidateRsp - 8UL) >> 12) ||
                         PageTables.IsUserWritableAddress(pml4, candidateRsp - 64UL)))
                    {
                        ff->GuestRip = guestRip;
                        ff->GuestRsp = guestRsp;
                        ff->GuestFlags = guestFlags;
                        ff->FaultAddress = faultAddr;
                        ff->FaultVector = faultVec;
                        ff->ErrorCode = errCode;
                        ff->ActiveFlag = 1u;
                        ff->FaultCount++;
                        PageTables.SaveAndRedirectPicoFaultFrame(frame, ff->Regs, faultHandlerRip, candidateRsp, faultFrameVaddr, faultVec, faultAddr);
                        reflected = true;
                    }
                }
            }
            KernelPlatform.AtomicFetchAddU32(&task->InFlightPicoReflect, 0xFFFF_FFFFu);
            return reflected;
        }
    }
}
