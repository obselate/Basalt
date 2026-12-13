using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Represents the scheduling lifecycle state of a kernel-managed Ring-3 thread.</summary>
    internal enum ThreadState : uint
    {
        /// <summary>Slot is unused and available for allocation.</summary>
        Free = 0,

        /// <summary>Thread is ready to be dispatched to Ring 3 on any processor.</summary>
        Ready = 1,

        /// <summary>Thread is currently executing in Ring 3 on a processor.</summary>
        Running = 2,

        /// <summary>Thread faulted in a FreezeOnFault task and is preserved for inspection.</summary>
        Frozen = 3,

        /// <summary>Thread terminated and awaits teardown.</summary>
        Exited = 4
    }

    /// <summary>Identifies how a Ring-3 thread dispatch returned control to the kernel scheduler.</summary>
    internal enum ThreadRunOutcome : int
    {
        /// <summary>Thread voluntarily yielded via Call 8 (ThreadYield).</summary>
        Yielded = 0,

        /// <summary>Thread triggered a Ring-3 CPU exception and its task was killed and reclaimed.</summary>
        KilledOnFault = 1,

        /// <summary>Thread triggered a Ring-3 CPU exception with FreezeOnFault set and was suspended.</summary>
        FrozenOnFault = 2,

        /// <summary>Thread was preempted asynchronously by a Local APIC timer or reschedule interrupt.</summary>
        Preempted = 3
    }

    /// <summary>Stores full preemptive TrapFrame, XSAVEOPT buffer address, and guard-paged user stack metadata for one thread.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct ThreadControlBlock
    {
        /// <summary>One-based thread identifier (0 when free).</summary>
        internal uint ThreadId;

        /// <summary>One-based identifier of the owning <see cref="TaskControlBlock"/>.</summary>
        internal uint OwnerTaskId;

        /// <summary>Current execution state of the thread.</summary>
        internal ThreadState State;

        /// <summary>When non-zero, a voluntary Call 8 yield parks the thread in Exited state instead of re-enqueuing.</summary>
        internal uint ParkOnYield;

        /// <summary>Physical address of this thread's 4 KiB 64-byte-aligned XSAVE/XSAVEOPT state buffer.</summary>
        internal ulong XsaveAreaPhys;

        /// <summary>Capability handle of the 16 KiB stack VMO mapped for this thread.</summary>
        internal ulong StackVmoHandle;

        /// <summary>Virtual address of the permanently unmapped 4 KiB lower stack-overflow guard page.</summary>
        internal ulong StackGuardBottomVirt;

        /// <summary>Virtual base address of the mapped 16 KiB RW+NX user stack.</summary>
        internal ulong StackBaseVirt;

        /// <summary>Exclusive virtual top address of the mapped 16 KiB RW+NX user stack.</summary>
        internal ulong StackTopVirt;

        /// <summary>Full 22-qword saved architectural TrapFrame restored by <c>AsmDispatchThread</c>.</summary>
        internal TrapFrame Context;
    }

    /// <summary>Static storage buffer holding up to 64 <see cref="ThreadControlBlock"/> instances.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct ThreadTableStorage
    {
        /// <summary>Raw byte backing store sized for 64 thread control blocks.</summary>
        internal fixed byte Bytes[64 * 256];
    }

    /// <summary>Manages preemptive Ring-3 threads with IF=1, XSAVEOPT SIMD preservation, guard-paged 16 KiB stacks, and SYSCALL dispatch.</summary>
    internal static unsafe class ThreadManager
    {
        /// <summary>Maximum number of concurrent threads supported in the static kernel table.</summary>
        internal const int MaxThreads = 64;

        /// <summary>Initial Ring-3 RFLAGS value enabling maskable hardware interrupts (IF=1, reserved bit 1 set).</summary>
        internal const ulong InitialUserRflags = 0x202UL;

        /// <summary>Byte size of each thread's mapped user stack VMO (16 KiB, 4 pages).</summary>
        internal const ulong ThreadStackBytes = 16384UL;

        /// <summary>Virtual window base where per-thread guard-paged stacks are placed.</summary>
        internal const ulong StackWindowBase = 0x0000_7FFF_FE00_0000UL;

        /// <summary>Virtual address stride per thread stack slot (64 KiB, including lower and upper unmapped guard pages).</summary>
        internal const ulong StackSlotStride = 0x1_0000UL;

        /// <summary>Static storage backing all thread control blocks.</summary>
        private static ThreadTableStorage _threads;

        /// <summary>Clears all thread control blocks to the free state.</summary>
        internal static void Reset()
        {
            fixed (ThreadTableStorage* storage = &_threads)
            {
                int total = MaxThreads * sizeof(ThreadControlBlock);
                for (int i = 0; i < total; i++)
                {
                    storage->Bytes[i] = 0;
                }
            }
        }

        /// <summary>Returns a pointer to the thread control block at zero-based slot <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based thread slot index (0 to <see cref="MaxThreads"/> - 1).</param>
        /// <returns>Pointer to the <see cref="ThreadControlBlock"/> slot.</returns>
        internal static ThreadControlBlock* GetThreadSlot(int index)
        {
            fixed (ThreadTableStorage* storage = &_threads)
            {
                return ((ThreadControlBlock*)storage->Bytes) + index;
            }
        }

        /// <summary>Looks up an active thread control block by its one-based thread identifier.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <returns>Pointer to the matching <see cref="ThreadControlBlock"/>, or null if invalid or free.</returns>
        internal static ThreadControlBlock* GetThreadById(uint threadId)
        {
            if (threadId == 0 || threadId > MaxThreads)
            {
                return null;
            }
            ThreadControlBlock* th = GetThreadSlot((int)(threadId - 1u));
            return th->ThreadId == threadId && th->State != ThreadState.Free ? th : null;
        }

        /// <summary>Purges every thread belonging to <paramref name="taskId"/> from all per-CPU scheduler runqueues.</summary>
        /// <param name="taskId">One-based owning task identifier.</param>
        internal static void PurgeTaskThreadsFromQueuesLocked(uint taskId)
        {
            for (int i = 0; i < MaxThreads; i++)
            {
                ThreadControlBlock* th = GetThreadSlot(i);
                if (th->State != ThreadState.Free && th->OwnerTaskId == taskId)
                {
                    Basalt.Kernel.Sched.TicklessPolicy.RemoveThreadEverywhere(th->ThreadId);
                }
            }
        }

        /// <summary>Counts all 4 KiB XSAVE physical frames currently owned by live threads while holding TaskLock.</summary>
        /// <returns>Exact number of active thread XSAVE frames.</returns>
        internal static ulong CountActiveXsaveFramesLocked()
        {
            ulong count = 0;
            for (int i = 0; i < MaxThreads; i++)
            {
                ThreadControlBlock* th = GetThreadSlot(i);
                if (th->State != ThreadState.Free && th->XsaveAreaPhys != 0)
                {
                    count++;
                }
            }
            return count;
        }

        /// <summary>Creates a preemptive Ring-3 thread with IF=1, an initialized 4 KiB XSAVE buffer, and a guard-paged 16 KiB stack VMO.</summary>
        /// <param name="task">Owning Ring-3 task.</param>
        /// <param name="entryRip">Initial Ring-3 instruction pointer.</param>
        /// <param name="arg0">Initial RDI register value.</param>
        /// <param name="arg1">Initial RSI register value.</param>
        /// <param name="argR14">Initial R14 register value.</param>
        /// <returns>Pointer to the initialized <see cref="ThreadControlBlock"/>, or null on allocation failure.</returns>
        internal static ThreadControlBlock* CreateThread(
            TaskControlBlock* task,
            ulong entryRip,
            ulong arg0 = 0,
            ulong arg1 = 0,
            ulong argR14 = 0)
        {
            if (task == null || task->State == TaskState.Free || task->State == TaskState.Killed)
            {
                return null;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                ThreadControlBlock* result = CreateThreadLocked(task, entryRip, arg0, arg1, argR14);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return result;
            }
        }

        /// <summary>Allocates a thread slot, XSAVE frame, and guard-paged 16 KiB stack VMO while holding TaskLock and VmoLock.</summary>
        /// <param name="task">Owning Ring-3 task.</param>
        /// <param name="entryRip">Initial Ring-3 instruction pointer.</param>
        /// <param name="arg0">Initial RDI register value.</param>
        /// <param name="arg1">Initial RSI register value.</param>
        /// <param name="argR14">Initial R14 register value.</param>
        /// <returns>Pointer to the initialized <see cref="ThreadControlBlock"/>, or null on failure.</returns>
        private static ThreadControlBlock* CreateThreadLocked(
            TaskControlBlock* task,
            ulong entryRip,
            ulong arg0,
            ulong arg1,
            ulong argR14)
        {
            int slot = -1;
            for (int i = 0; i < MaxThreads; i++)
            {
                if (GetThreadSlot(i)->State == ThreadState.Free)
                {
                    slot = i;
                    break;
                }
            }
            if (slot < 0)
            {
                return null;
            }

            ulong xsavePhys = PhysicalAllocator.AllocZeroFrame4K();
            if (xsavePhys == 0)
            {
                return null;
            }

            byte* xsaveVirt = (byte*)PhysicalAllocator.PhysToVirt(xsavePhys);
            *(ushort*)(xsaveVirt + 0x00) = 0x037F;
            *(uint*)(xsaveVirt + 0x18) = 0x1F80u;
            *(ulong*)(xsaveVirt + 0x200) = 0x03UL;

            KernelStatus vmoStatus = VmoStore.CreateLocked(task, ThreadStackBytes, 0, out ulong stackVmoHandle);
            if (vmoStatus != KernelStatus.Ok)
            {
                PhysicalAllocator.FreeFrame4K(xsavePhys);
                return null;
            }

            ulong guardBottom = StackWindowBase + ((ulong)slot * StackSlotStride);
            ulong stackBase = guardBottom + PageTables.Page4K;
            ulong stackTop = stackBase + ThreadStackBytes;

            KernelStatus mapStatus = VmoStore.MapLocked(
                task,
                0,
                stackVmoHandle,
                stackBase,
                0,
                ThreadStackBytes,
                MapProt.Read | MapProt.Write,
                allowSystemUserRange: true,
                out _);
            if (mapStatus != KernelStatus.Ok)
            {
                PhysicalAllocator.FreeFrame4K(xsavePhys);
                return null;
            }

            ThreadControlBlock* thread = GetThreadSlot(slot);
            *thread = default;
            thread->ThreadId = (uint)(slot + 1);
            thread->OwnerTaskId = task->TaskId;
            thread->State = ThreadState.Ready;
            thread->XsaveAreaPhys = xsavePhys;
            thread->StackVmoHandle = stackVmoHandle;
            thread->StackGuardBottomVirt = guardBottom;
            thread->StackBaseVirt = stackBase;
            thread->StackTopVirt = stackTop;
            thread->Context.Rip = entryRip;
            thread->Context.Cs = (ulong)(DescriptorTables.UserCodeSelector | 3);
            thread->Context.Rflags = InitialUserRflags;
            thread->Context.Rsp = stackTop - 8UL;
            thread->Context.Ss = (ulong)(DescriptorTables.UserDataSelector | 3);
            thread->Context.Rdi = arg0;
            thread->Context.Rsi = arg1;
            thread->Context.R14 = argR14;

            task->ThreadCount++;
            return thread;
        }

        /// <summary>Frees every thread control block and XSAVE buffer owned by <paramref name="taskId"/> while holding TaskLock.</summary>
        /// <param name="taskId">One-based identifier of the task being destroyed.</param>
        internal static void DestroyTaskThreadsLocked(uint taskId)
        {
            for (int i = 0; i < MaxThreads; i++)
            {
                ThreadControlBlock* th = GetThreadSlot(i);
                if (th->State != ThreadState.Free && th->OwnerTaskId == taskId)
                {
                    if (th->XsaveAreaPhys != 0)
                    {
                        PhysicalAllocator.FreeFrame4K(th->XsaveAreaPhys);
                        th->XsaveAreaPhys = 0;
                    }
                    *th = default;
                }
            }
        }

        /// <summary>Saves extended x87, SSE, and AVX register state into <paramref name="thread"/> using XSAVEOPT or XSAVE.</summary>
        /// <param name="thread">Target thread whose XSAVE area receives the hardware state.</param>
        private static void SaveThreadXsave(ThreadControlBlock* thread)
        {
            void* area = (void*)PhysicalAllocator.PhysToVirt(thread->XsaveAreaPhys);
            if (CpuIdFloor.HasXsaveOpt)
            {
                CpuNative.XsaveOpt(area);
            }
            else
            {
                CpuNative.Xsave(area);
            }
        }

        /// <summary>Restores extended x87, SSE, and AVX register state from <paramref name="thread"/> via XRSTOR.</summary>
        /// <param name="thread">Target thread whose XSAVE area is loaded into the processor.</param>
        private static void RestoreThreadXsave(ThreadControlBlock* thread)
        {
            void* area = (void*)PhysicalAllocator.PhysToVirt(thread->XsaveAreaPhys);
            CpuNative.Xrstor(area);
        }

        /// <summary>Dispatches <paramref name="thread"/> into Ring 3 on the current processor until it yields or faults.</summary>
        /// <param name="thread">The ready thread to execute.</param>
        /// <returns>A <see cref="ThreadRunOutcome"/> describing why execution returned to the kernel scheduler.</returns>
        internal static ThreadRunOutcome RunThread(ThreadControlBlock* thread)
        {
            TaskControlBlock* task = TaskManager.GetTaskById(thread->OwnerTaskId);
            if (task == null)
            {
                return ThreadRunOutcome.KilledOnFault;
            }

            CpuLocalData* cpu = CpuLocal.Current();
            ulong cpuBit = 1UL << (int)cpu->CpuId;

            cpu->CurrentThread = (ulong)thread;
            cpu->CurrentTask = (ulong)task;
            cpu->ActiveCr3 = task->Pml4Physical;
            KernelPlatform.AtomicOrU64(&task->ActiveCpuMask, cpuBit);

            task->State = TaskState.Running;
            thread->State = ThreadState.Running;

            RestoreThreadXsave(thread);
            int outcome = CpuNative.DispatchThread(&thread->Context, task->Pml4Physical);

            KernelPlatform.AtomicAndU64(&task->ActiveCpuMask, ~cpuBit);
            cpu->CurrentThread = 0;
            cpu->CurrentTask = 0;
            cpu->ActiveCr3 = PageTables.Pml4Physical;

            return (ThreadRunOutcome)outcome;
        }

        /// <summary>Preempts the currently running Ring-3 thread from a Local APIC timer or reschedule ISR, preserving XSAVEOPT and TrapFrame state.</summary>
        /// <param name="frame">Pointer to the full 22-qword hardware <see cref="TrapFrame"/> pushed by boot_trap.S.</param>
        internal static void PreemptFromInterrupt(TrapFrame* frame)
        {
            CpuLocalData* cpu = CpuLocal.Current();
            ThreadControlBlock* thread = (ThreadControlBlock*)cpu->CurrentThread;
            TaskControlBlock* task = (TaskControlBlock*)cpu->CurrentTask;
            if (thread == null || task == null)
            {
                return;
            }

            SaveThreadXsave(thread);
            thread->Context = *frame;

            ulong cpuBit = 1UL << (int)cpu->CpuId;
            KernelPlatform.AtomicAndU64(&task->ActiveCpuMask, ~cpuBit);
            cpu->CurrentThread = 0;
            cpu->CurrentTask = 0;
            cpu->ActiveCr3 = PageTables.Pml4Physical;
            cpu->PreemptCount++;

            if (task->State == TaskState.Killed)
            {
                thread->State = ThreadState.Exited;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.KilledOnFault, PageTables.Pml4Physical);
                return;
            }
            if (task->State == TaskState.Frozen)
            {
                thread->State = ThreadState.Frozen;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.FrozenOnFault, PageTables.Pml4Physical);
                return;
            }

            thread->State = ThreadState.Ready;
            if (task->ActiveCpuMask == 0 && task->State == TaskState.Running)
            {
                task->State = TaskState.Ready;
            }
            CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Preempted, PageTables.Pml4Physical);
        }

        /// <summary>Handles a synchronous Ring-3 CPU exception (vector &lt; 32) by freezing or killing the faulting task.</summary>
        /// <param name="frame">Pointer to the saved hardware <see cref="TrapFrame"/>.</param>
        internal static void HandleRing3Exception(TrapFrame* frame)
        {
            CpuLocalData* cpu = CpuLocal.Current();
            ThreadControlBlock* thread = (ThreadControlBlock*)cpu->CurrentThread;
            TaskControlBlock* task = (TaskControlBlock*)cpu->CurrentTask;
            if (thread == null || task == null)
            {
                KernelPlatform.Panic("Ring-3 exception with null CpuLocal CurrentThread or CurrentTask");
                return;
            }

            SaveThreadXsave(thread);

            ulong faultAddr = frame->Vector == 14UL ? CpuNative.ReadCr2() : 0UL;
            TaskManager.LastFault = new FaultRecord
            {
                FaultingTask = task->TaskId,
                FaultKind = (uint)frame->Vector,
                ExtraCode = (uint)frame->ErrorCode,
                FaultRip = frame->Rip,
                FaultAddress = faultAddr,
                FrozenStateHandle = 0
            };

            ulong cpuBit = 1UL << (int)cpu->CpuId;
            KernelPlatform.AtomicAndU64(&task->ActiveCpuMask, ~cpuBit);
            cpu->CurrentThread = 0;
            cpu->CurrentTask = 0;
            cpu->ActiveCr3 = PageTables.Pml4Physical;

            if ((task->Flags & TaskFlags.FreezeOnFault) != 0)
            {
                thread->Context = *frame;
                thread->State = ThreadState.Frozen;
                task->State = TaskState.Frozen;
                task->FrozenTrapFrame = *frame;
                ulong token = TaskManager.NextFrozenToken();
                task->FrozenInspectorToken = token;
                TaskManager.LastFault.FrozenStateHandle = token;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.FrozenOnFault, PageTables.Pml4Physical);
                return;
            }

            task->State = TaskState.Killed;
            TaskManager.DestroyTask(task);
            CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.KilledOnFault, PageTables.Pml4Physical);
        }

        /// <summary>Native entry point invoked from boot_trap.S on every Ring-3 SYSCALL instruction.</summary>
        /// <param name="frame">Pointer to the saved <see cref="SyscallFrame"/> on this core's kernel syscall stack.</param>
        [UnmanagedCallersOnly(EntryPoint = "BasaltSyscallDispatch")]
        internal static void SyscallDispatch(SyscallFrame* frame)
        {
            frame->OutValue0 = 0;
            frame->OutValue1 = 0;

            CpuLocalData* cpu = CpuLocal.Current();
            ThreadControlBlock* thread = (ThreadControlBlock*)cpu->CurrentThread;
            TaskControlBlock* caller = (TaskControlBlock*)cpu->CurrentTask;
            if (thread == null || caller == null)
            {
                frame->ReturnStatus = (long)KernelStatus.InvalidHandle;
                return;
            }

            if (frame->UserRip != TaskManager.TrampolineReturnRip)
            {
                frame->ReturnStatus = (long)KernelStatus.InvalidSyscallOrigin;
                return;
            }

            if (frame->UserRip >= PageTables.UserVirtMax || frame->UserRsp >= PageTables.UserVirtMax)
            {
                frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                return;
            }

            if (frame->CallId == 8UL)
            {
                SaveThreadXsave(thread);
                ulong restoredRflags = (frame->UserRflags | InitialUserRflags) & ~0x3000UL;
                thread->Context.Rax = (ulong)(long)KernelStatus.Ok;
                thread->Context.Rcx = frame->UserRip;
                thread->Context.Rdx = 0;
                thread->Context.Rbx = frame->Rbx;
                thread->Context.Rbp = frame->Rbp;
                thread->Context.Rsi = frame->Arg1;
                thread->Context.Rdi = frame->Arg0;
                thread->Context.R8 = 0;
                thread->Context.R9 = frame->Arg5;
                thread->Context.R10 = frame->Arg3;
                thread->Context.R11 = restoredRflags;
                thread->Context.R12 = frame->R12;
                thread->Context.R13 = frame->R13;
                thread->Context.R14 = frame->R14;
                thread->Context.R15 = frame->R15;
                thread->Context.Rip = frame->UserRip;
                thread->Context.Cs = (ulong)(DescriptorTables.UserCodeSelector | 3);
                thread->Context.Rflags = restoredRflags;
                thread->Context.Rsp = frame->UserRsp;
                thread->Context.Ss = (ulong)(DescriptorTables.UserDataSelector | 3);
                thread->State = ThreadState.Ready;
                caller->State = TaskState.Ready;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Yielded, PageTables.Pml4Physical);
                return;
            }

            switch (frame->CallId)
            {
                case 0:
                    frame->ReturnStatus = (long)VmoStore.Create(caller, frame->Arg0, frame->Arg1, out frame->OutValue0);
                    return;

                case 1:
                    frame->ReturnStatus = (long)VmoStore.Map(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        frame->Arg3,
                        frame->Arg4,
                        (MapProt)(uint)frame->Arg5,
                        out frame->OutValue0);
                    return;

                case 2:
                    frame->ReturnStatus = (long)VmoStore.Grant(
                        caller,
                        frame->Arg0,
                        (RightsMask)(byte)frame->Arg1,
                        out frame->OutValue0);
                    return;

                case 3:
                    frame->ReturnStatus = (long)VmoStore.Revoke(caller, frame->Arg0);
                    return;

                default:
                    frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    return;
            }
        }
    }
}
