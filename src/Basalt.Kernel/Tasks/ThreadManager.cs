using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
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

        /// <summary>Thread terminated and awaits handle closure or task teardown.</summary>
        Exited = 4,

        /// <summary>Thread is blocked in WaitSetWait awaiting a channel signal, thread exit, or one-shot deadline.</summary>
        Blocked = 5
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
        Preempted = 3,

        /// <summary>Thread parked in WaitSetWait until signaled or timed out.</summary>
        Blocked = 4,

        /// <summary>Thread exited cleanly via Call 8 with <see cref="ThreadManager.ThreadExitMagic"/>.</summary>
        Exited = 5
    }

    /// <summary>Stores full preemptive TrapFrame, XSAVEOPT buffer address, TLS bases, and guard-paged stack metadata for one thread.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct ThreadControlBlock
    {
        /// <summary>One-based thread identifier (0 when free).</summary>
        internal uint ThreadId;

        /// <summary>One-based identifier of the owning <see cref="TaskControlBlock"/>.</summary>
        internal uint OwnerTaskId;

        /// <summary>Current execution state of the thread.</summary>
        internal ThreadState State;

        /// <summary>Reserved alignment padding.</summary>
        internal uint Reserved0;

        /// <summary>Monotonically incremented generation counter preventing stale Thread handle aliasing across slot reuse.</summary>
        internal uint ObjectGeneration;

        /// <summary>Zero-based internal VMO identifier backing the kernel-allocated 16 KiB stack, or <see cref="ThreadManager.NoStackVmo"/>.</summary>
        internal uint StackVmoId;

        /// <summary>Count of open <see cref="ObjectKind.Thread"/> capability handles currently referencing this thread.</summary>
        internal uint HandleRefCount;

        /// <summary>Explicit 8-byte alignment padding.</summary>
        internal uint Pad;

        /// <summary>Physical address of this thread's 4 KiB 64-byte-aligned XSAVE/XSAVEOPT state buffer.</summary>
        internal ulong XsaveAreaPhys;

        /// <summary>Virtual address of the permanently unmapped 4 KiB lower stack-overflow guard page.</summary>
        internal ulong StackGuardBottomVirt;

        /// <summary>Virtual base address of the mapped 16 KiB RW+NX user stack.</summary>
        internal ulong StackBaseVirt;

        /// <summary>Exclusive virtual top address of the mapped 16 KiB RW+NX user stack.</summary>
        internal ulong StackTopVirt;

        /// <summary>Saved Ring-3 FS segment base register preserved via RDFSBASE and WRFSBASE.</summary>
        internal ulong UserFsBase;

        /// <summary>Saved Ring-3 GS segment base register preserved via IA32_KERNEL_GS_BASE.</summary>
        internal ulong UserGsBase;

        /// <summary>Registered Ring-3 Pico-process trap handler RIP configured via Call 11, or 0 when unregistered.</summary>
        internal ulong PicoTrapHandlerRip;

        /// <summary>Registered Ring-3 <see cref="PicoTrapFrame"/> virtual address configured via Call 11, or 0 when unregistered.</summary>
        internal ulong PicoTrapFrameVaddr;

        /// <summary>Cached <see cref="TaskControlBlock.Pml4MutationEpoch"/> validating <see cref="CachedPicoFramePhys"/> and <see cref="CachedPicoStackPage"/>.</summary>
        internal ulong CachedPicoEpoch;

        /// <summary>Cached physical address of <see cref="PicoTrapFrame"/> validated under <see cref="CachedPicoEpoch"/>.</summary>
        internal ulong CachedPicoFramePhys;

        /// <summary>Cached user-writable 4 KiB page index of the Pico handler stack validated under <see cref="CachedPicoEpoch"/>.</summary>
        internal ulong CachedPicoStackPage;

        /// <summary>Full 22-qword saved architectural TrapFrame restored by <c>AsmDispatchThread</c>.</summary>
        internal TrapFrame Context;
    }

    /// <summary>Manages preemptive Ring-3 threads with IF=1, XSAVE/FXSAVE preservation, guard-paged internal stacks, and thread reaping.</summary>
    internal static unsafe class ThreadManager
    {
        /// <summary>Dynamic boot-proportional power-of-two capacity of concurrent threads.</summary>
        internal static int MaxThreads;

        /// <summary>Sentinel <see cref="ThreadControlBlock.StackVmoId"/> value when no kernel-allocated stack VMO is owned.</summary>
        internal const uint NoStackVmo = 0xFFFF_FFFFu;

        /// <summary>Initial Ring-3 RFLAGS value enabling maskable hardware interrupts (IF=1, reserved bit 1 set).</summary>
        internal const ulong InitialUserRflags = 0x202UL;

        /// <summary>Byte size of each thread's mapped user stack VMO (16 KiB, 4 pages).</summary>
        internal const ulong ThreadStackBytes = 16384UL;

        /// <summary>Virtual window base where per-thread guard-paged stacks are placed (4 GiB - 64 KiB window below the sealed trampoline).</summary>
        internal const ulong StackWindowBase = VmoStore.UserMapMax;

        /// <summary>Virtual address stride per thread stack slot (64 KiB, including lower and upper unmapped guard pages).</summary>
        internal const ulong StackSlotStride = 0x1_0000UL;

        /// <summary>Explicit Call 8 sentinel passed in RDI by Ring-3 thread stubs to terminate the current thread cleanly.</summary>
        internal const ulong ThreadExitMagic = 0xBA5A_1708_E817_0001UL;

        /// <summary>Maximum downward scan depth (64 pages = 256 KiB) to verify an unmapped guard page below caller-supplied stacks.</summary>
        private const uint CallerStackGuardScanPages = 64u;

        /// <summary>Round-robin cursor distributing spawned Ring-3 threads across all online SMP cores.</summary>
        private static uint _nextSpawnCpuCursor;

        /// <summary>Roving cursor locating the next free thread control block slot under TaskLock.</summary>
        private static int _nextFreeThreadSlot;

        /// <summary>Physical base address of the permanently carved <see cref="ThreadControlBlock"/> array.</summary>
        private static ulong _threadsPhys;

        /// <summary>PhysicalAllocator initialization epoch for which <see cref="_threadsPhys"/> was carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Ensures the boot-proportional thread control block table is carved for the active <see cref="PhysicalAllocator.InitEpoch"/>.</summary>
        private static void EnsureInitialized()
        {
            ulong epoch = PhysicalAllocator.InitEpoch;
            if (_allocatedEpoch == epoch && _threadsPhys != 0UL)
            {
                return;
            }
            int cap = PhysicalAllocator.ComputeScaledThreadCapacity();
            ulong bytes = (ulong)(uint)cap * (ulong)sizeof(ThreadControlBlock);
            ulong phys = PhysicalAllocator.CarvePermanentArenaBytes(bytes);
            if (phys == 0UL)
            {
                KernelPlatform.Panic("ThreadControlBlock arena carve failed");
                return;
            }
            _threadsPhys = phys;
            MaxThreads = cap;
            _allocatedEpoch = epoch;
        }

        /// <summary>Clears all thread control blocks to the free state and initializes object generations to 1.</summary>
        internal static void Reset()
        {
            EnsureInitialized();
            ulong* words = (ulong*)PhysicalAllocator.PhysToVirt(_threadsPhys);
            int totalWords = (MaxThreads * sizeof(ThreadControlBlock)) / 8;
            for (int i = 0; i < totalWords; i++)
            {
                words[i] = 0UL;
            }
            for (int i = 0; i < MaxThreads; i++)
            {
                ThreadControlBlock* th = GetThreadSlot(i);
                th->ObjectGeneration = 1u;
                th->StackVmoId = NoStackVmo;
            }
            _nextSpawnCpuCursor = 0;
            _nextFreeThreadSlot = 0;
        }

        /// <summary>Returns a pointer to the thread control block at zero-based slot <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based thread slot index (0 to <see cref="MaxThreads"/> - 1).</param>
        /// <returns>Pointer to the <see cref="ThreadControlBlock"/> slot.</returns>
        internal static ThreadControlBlock* GetThreadSlot(int index)
        {
            return ((ThreadControlBlock*)PhysicalAllocator.PhysToVirt(_threadsPhys)) + index;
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
                    TicklessPolicy.RemoveThreadEverywhere(th->ThreadId);
                }
            }
        }

        /// <summary>Transitions all non-free threads belonging to <paramref name="taskId"/> to Frozen and cancels pending waits while holding TaskLock.</summary>
        /// <param name="taskId">One-based owning task identifier.</param>
        /// <returns>Exact count of threads transitioned to or verified in Frozen state.</returns>
        internal static uint FreezeTaskThreadsLocked(uint taskId)
        {
            uint count = 0;
            for (int i = 0; i < MaxThreads; i++)
            {
                ThreadControlBlock* th = GetThreadSlot(i);
                if (th->State != ThreadState.Free && th->OwnerTaskId == taskId)
                {
                    ChannelStore.CancelThreadWaitLocked(th->ThreadId);
                    th->State = ThreadState.Frozen;
                    count++;
                }
            }
            return count;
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

        /// <summary>Creates a preemptive Ring-3 thread with IF=1, an initialized 4 KiB XSAVE buffer, and a guard-paged internal 16 KiB stack VMO.</summary>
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
            if (task == null ||
                task->State == TaskState.Free ||
                task->State == TaskState.Killed ||
                task->State == TaskState.Stopping ||
                task->State == TaskState.Frozen)
            {
                return null;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                ThreadControlBlock* result = CreateThreadLocked(task, entryRip, 0UL, arg0, arg1, argR14);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return result;
            }
        }

        /// <summary>Allocates a thread slot, XSAVE frame, and optional internal 16 KiB stack VMO while holding TaskLock and VmoLock.</summary>
        /// <param name="task">Owning Ring-3 task.</param>
        /// <param name="entryRip">Initial Ring-3 instruction pointer.</param>
        /// <param name="callerStackRsp">Caller-supplied stack pointer, or 0 to allocate a kernel-managed 16 KiB guard-paged stack VMO.</param>
        /// <param name="arg0">Initial RDI register value.</param>
        /// <param name="arg1">Initial RSI register value.</param>
        /// <param name="argR14">Initial R14 register value.</param>
        /// <returns>Pointer to the initialized <see cref="ThreadControlBlock"/>, or null on failure.</returns>
        private static ThreadControlBlock* CreateThreadLocked(
            TaskControlBlock* task,
            ulong entryRip,
            ulong callerStackRsp,
            ulong arg0,
            ulong arg1,
            ulong argR14)
        {
            int slot = -1;
            int startSlot = _nextFreeThreadSlot;
            for (int step = 0; step < MaxThreads; step++)
            {
                int i = (startSlot + step) & (MaxThreads - 1);
                if (GetThreadSlot(i)->State == ThreadState.Free)
                {
                    slot = i;
                    _nextFreeThreadSlot = (i + 1) & (MaxThreads - 1);
                    break;
                }
            }
            if (slot < 0)
            {
                return null;
            }

            if (task->IsRootTask == 0u && !PhysicalAllocator.HasUnprivilegedHeadroom(callerStackRsp == 0UL ? 8UL : 2UL))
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
            if (CpuIdFloor.HasXsave)
            {
                *(ulong*)(xsaveVirt + 0x200) = 0x03UL;
            }

            uint stackVmoId = NoStackVmo;
            ulong guardBottom = 0;
            ulong stackBase = 0;
            ulong stackTop = 0;
            ulong initialRsp = callerStackRsp;

            if (callerStackRsp == 0UL)
            {
                KernelStatus vmoStatus = VmoStore.CreateInternalLocked(task->TaskId, ThreadStackBytes, out stackVmoId);
                if (vmoStatus != KernelStatus.Ok)
                {
                    PhysicalAllocator.FreeFrame4K(xsavePhys);
                    return null;
                }

                guardBottom = StackWindowBase + ((ulong)slot * StackSlotStride);
                stackBase = guardBottom + PageTables.Page4K;
                stackTop = stackBase + ThreadStackBytes;

                KernelStatus mapStatus = VmoStore.MapInternalByIdLocked(
                    task,
                    stackVmoId,
                    stackBase,
                    0,
                    ThreadStackBytes,
                    MapProt.Read | MapProt.Write,
                    allowSystemUserRange: true,
                    out _);
                if (mapStatus != KernelStatus.Ok)
                {
                    VmoStore.DestroyVmoByIdLocked(stackVmoId);
                    PhysicalAllocator.FreeFrame4K(xsavePhys);
                    return null;
                }
                initialRsp = stackTop - 8UL;
            }

            ThreadControlBlock* thread = GetThreadSlot(slot);
            uint nextGen = thread->ObjectGeneration + 1u;
            if (nextGen == 0u)
            {
                nextGen = 1u;
            }
            *thread = default;
            thread->ThreadId = (uint)(slot + 1);
            thread->OwnerTaskId = task->TaskId;
            thread->State = ThreadState.Ready;
            thread->ObjectGeneration = nextGen;
            thread->StackVmoId = stackVmoId;
            thread->HandleRefCount = 0;
            thread->XsaveAreaPhys = xsavePhys;
            thread->StackGuardBottomVirt = guardBottom;
            thread->StackBaseVirt = stackBase;
            thread->StackTopVirt = stackTop;
            thread->UserFsBase = 0;
            thread->UserGsBase = 0;
            thread->Context.Rip = entryRip;
            thread->Context.Cs = (ulong)(DescriptorTables.UserCodeSelector | 3);
            thread->Context.Rflags = InitialUserRflags;
            thread->Context.Rsp = initialRsp;
            thread->Context.Ss = (ulong)(DescriptorTables.UserDataSelector | 3);
            thread->Context.Rdi = arg0;
            thread->Context.Rsi = arg1;
            thread->Context.R14 = argR14;

            task->ThreadCount++;
            return thread;
        }

        /// <summary>Reaps an exited thread slot whose handle reference count has reached zero while holding TaskLock.</summary>
        /// <param name="thread">Exited thread control block to return to the free pool.</param>
        private static void ReapThreadSlotLocked(ThreadControlBlock* thread)
        {
            TaskControlBlock* owner = TaskManager.GetTaskById(thread->OwnerTaskId);
            if (owner != null && owner->ThreadCount > 0)
            {
                owner->ThreadCount--;
            }
            uint bumpedGen = thread->ObjectGeneration + 1u;
            if (bumpedGen == 0u)
            {
                bumpedGen = 1u;
            }
            *thread = default;
            thread->ObjectGeneration = bumpedGen;
            thread->StackVmoId = NoStackVmo;
        }

        /// <summary>Marks <paramref name="thread"/> Exited, frees XSAVE and stack VMO frames, wakes thread waiters, and reaps immediately when unreferenced.</summary>
        /// <param name="thread">Thread that just unwound cleanly from <see cref="RunThread(ThreadControlBlock*, out uint)"/>.</param>
        /// <param name="expectedGeneration">Captured object generation preventing ABA corruption if destroyed concurrently.</param>
        internal static void FinalizeExitedThread(ThreadControlBlock* thread, uint expectedGeneration)
        {
            if (thread == null)
            {
                return;
            }
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                bool didExit = false;
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                if (thread->State != ThreadState.Free &&
                    (expectedGeneration == 0u || thread->ObjectGeneration == expectedGeneration))
                {
                    uint tid = thread->ThreadId;
                    thread->State = ThreadState.Exited;
                    if (thread->XsaveAreaPhys != 0)
                    {
                        PhysicalAllocator.FreeFrame4K(thread->XsaveAreaPhys);
                        thread->XsaveAreaPhys = 0;
                    }
                    if (thread->StackVmoId != NoStackVmo)
                    {
                        uint vmoId = thread->StackVmoId;
                        thread->StackVmoId = NoStackVmo;
                        VmoStore.DestroyVmoByIdLocked(vmoId);
                    }
                    ChannelStore.CancelThreadWaitLocked(tid);
                    if (thread->HandleRefCount == 0u)
                    {
                        ReapThreadSlotLocked(thread);
                    }
                    didExit = true;
                }

                IrqSpinLock.Release(vlk, vTok);
                if (didExit)
                {
                    ChannelStore.WakeSatisfiedWaitersLocked(CpuNative.Rdtsc());
                }
                IrqSpinLock.Release(tlk, tTok);
            }
        }

        /// <summary>Decrements a thread's handle reference count when a Thread capability handle is closed, reaping exited slots immediately.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <param name="targetGeneration">Expected thread object generation captured by the handle slot.</param>
        internal static void OnThreadHandleClosedLocked(uint threadId, uint targetGeneration)
        {
            ThreadControlBlock* th = GetThreadById(threadId);
            if (th == null || (targetGeneration != 0u && th->ObjectGeneration != targetGeneration))
            {
                return;
            }
            if (th->HandleRefCount > 0u)
            {
                th->HandleRefCount--;
            }
            if (th->HandleRefCount == 0u && th->State == ThreadState.Exited)
            {
                ReapThreadSlotLocked(th);
            }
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
                    ChannelStore.CancelThreadWaitLocked(th->ThreadId);
                    if (th->XsaveAreaPhys != 0)
                    {
                        PhysicalAllocator.FreeFrame4K(th->XsaveAreaPhys);
                        th->XsaveAreaPhys = 0;
                    }
                    uint bumpedGen = th->ObjectGeneration + 1u;
                    if (bumpedGen == 0u)
                    {
                        bumpedGen = 1u;
                    }
                    *th = default;
                    th->ObjectGeneration = bumpedGen;
                    th->StackVmoId = NoStackVmo;
                }
            }
        }

        /// <summary>Verifies that a caller-supplied Ring-3 stack has a writable top page and an unmapped lower guard page within 256 KiB.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="stackRsp">Caller-supplied initial Ring-3 RSP.</param>
        /// <returns>True when the stack is writable and bounded below by an unmapped guard page.</returns>
        private static bool HasValidCallerStackAndGuard(ulong taskPml4Phys, ulong stackRsp)
        {
            ulong topAddr = stackRsp - 8UL;
            if (!PageTables.IsUserWritableAddress(taskPml4Phys, topAddr))
            {
                return false;
            }
            ulong pageAddr = topAddr & ~(PageTables.Page4K - 1UL);
            for (uint i = 1u; i <= CallerStackGuardScanPages; i++)
            {
                if (pageAddr < PageTables.UserVirtMin + PageTables.Page4K)
                {
                    return true;
                }
                pageAddr -= PageTables.Page4K;
                if (!PageTables.TryLookupUserPte(taskPml4Phys, pageAddr, out _))
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Spawns a new preemptive Ring-3 thread in <paramref name="taskHandle"/> (or <paramref name="caller"/> when 0) and schedules it across SMP cores (Call 7).</summary>
        /// <param name="caller">Task invoking ThreadSpawn.</param>
        /// <param name="taskHandle">Target task handle with Manage rights, or 0 for <paramref name="caller"/> itself.</param>
        /// <param name="entryRip">Ring-3 entry instruction pointer mapped executable in the target address space.</param>
        /// <param name="stackRsp">Optional explicit Ring-3 stack pointer, or 0 to use the kernel-allocated guard-paged 16 KiB stack VMO.</param>
        /// <param name="arg0">Initial RDI argument delivered to the spawned thread.</param>
        /// <param name="outThreadHandle">Receives the packed capability handle to the newly spawned thread.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus SpawnUserThread(
            TaskControlBlock* caller,
            ulong taskHandle,
            ulong entryRip,
            ulong stackRsp,
            ulong arg0,
            out ulong outThreadHandle)
        {
            outThreadHandle = 0;
            if (caller == null || entryRip < PageTables.UserVirtMin || entryRip >= VmoStore.UserMapMax)
            {
                return KernelStatus.InvalidArgument;
            }
            if (stackRsp != 0 && ((stackRsp & 7UL) != 0UL || stackRsp < PageTables.UserVirtMin + 64UL || stackRsp >= VmoStore.SystemUserMapMax))
            {
                return KernelStatus.InvalidArgument;
            }

            ThreadControlBlock* spawned = null;
            uint targetCpu = 0;

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                if (!TaskManager.IsTaskAliveLocked(caller))
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidHandle;
                }

                TaskControlBlock* targetTask = caller;
                if (taskHandle != 0)
                {
                    if (!TaskManager.TryResolveHandleLocked(caller, taskHandle, ObjectKind.Task, out CapabilitySlot* tSlot))
                    {
                        IrqSpinLock.Release(vlk, vTok);
                        IrqSpinLock.Release(tlk, tTok);
                        return KernelStatus.InvalidHandle;
                    }
                    if ((tSlot->Rights & RightsMask.Manage) == 0)
                    {
                        IrqSpinLock.Release(vlk, vTok);
                        IrqSpinLock.Release(tlk, tTok);
                        return KernelStatus.AccessDenied;
                    }
                    targetTask = TaskManager.GetTaskById(tSlot->ObjectId);
                    if (!TaskManager.IsTaskAliveLocked(targetTask) ||
                        targetTask->ObjectGeneration != tSlot->TargetGeneration)
                    {
                        IrqSpinLock.Release(vlk, vTok);
                        IrqSpinLock.Release(tlk, tTok);
                        return KernelStatus.InvalidHandle;
                    }
                }

                if (!PageTables.IsUserExecutableAddress(targetTask->Pml4Physical, entryRip))
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidArgument;
                }
                if (stackRsp != 0 && !HasValidCallerStackAndGuard(targetTask->Pml4Physical, stackRsp))
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidArgument;
                }

                spawned = CreateThreadLocked(targetTask, entryRip, stackRsp, arg0, 0, 0);
                if (spawned == null)
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.OutOfMemory;
                }

                if (!TaskManager.TryInsertHandleWithTargetGenLocked(
                    caller,
                    ObjectKind.Thread,
                    RightsMask.AllThread,
                    spawned->ThreadId,
                    spawned->ObjectGeneration,
                    0,
                    incrementThreadRef: true,
                    out outThreadHandle,
                    out _))
                {
                    if (spawned->XsaveAreaPhys != 0)
                    {
                        PhysicalAllocator.FreeFrame4K(spawned->XsaveAreaPhys);
                        spawned->XsaveAreaPhys = 0;
                    }
                    if (spawned->StackVmoId != NoStackVmo)
                    {
                        uint vmoId = spawned->StackVmoId;
                        spawned->StackVmoId = NoStackVmo;
                        VmoStore.DestroyVmoByIdLocked(vmoId);
                    }
                    ReapThreadSlotLocked(spawned);
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.OutOfMemory;
                }

                uint online = CpuLocal.OnlineCpuCount > 0 ? CpuLocal.OnlineCpuCount : 1u;
                targetCpu = _nextSpawnCpuCursor % online;
                _nextSpawnCpuCursor++;

                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }

            Scheduler.SubmitThread(spawned, targetCpu);
            return KernelStatus.Ok;
        }

        /// <summary>Saves extended x87, SSE, AVX, FS_BASE, and GS_BASE state into <paramref name="thread"/> after restoring Ring-3 XMM0..XMM5 lanes.</summary>
        /// <param name="thread">Target thread whose XSAVE/FXSAVE area and TLS bases receive hardware state.</param>
        /// <param name="savedXmm0To5">Optional pointer to 96 bytes holding Ring-3 XMM0..XMM5 lanes saved on kernel entry.</param>
        internal static void SaveThreadExtendedState(ThreadControlBlock* thread, byte* savedXmm0To5)
        {
            void* area = (void*)PhysicalAllocator.PhysToVirt(thread->XsaveAreaPhys);
            if (CpuIdFloor.HasXsave)
            {
                if (CpuIdFloor.HasXsaveOpt)
                {
                    CpuNative.XsaveOptWithXmm(area, savedXmm0To5);
                }
                else
                {
                    CpuNative.XsaveWithXmm(area, savedXmm0To5);
                }
            }
            else
            {
                CpuNative.FxsaveWithXmm(area, savedXmm0To5);
            }
            thread->UserFsBase = CpuIdFloor.HasFsgsbase
                ? CpuNative.ReadFsBase()
                : CpuNative.ReadMsr(CpuLocal.MsrFsBase);
            thread->UserGsBase = CpuNative.ReadMsr(CpuLocal.MsrKernelGsBase);
        }

        /// <summary>Restores extended x87, SSE, AVX, FS_BASE, and GS_BASE state from <paramref name="thread"/> prior to Ring-3 dispatch.</summary>
        /// <param name="thread">Target thread whose XSAVE/FXSAVE area and TLS bases are loaded into the processor.</param>
        private static void RestoreThreadExtendedState(ThreadControlBlock* thread)
        {
            if (CpuIdFloor.HasFsgsbase)
            {
                CpuNative.WriteFsBase(thread->UserFsBase);
            }
            else
            {
                CpuNative.WriteMsr(CpuLocal.MsrFsBase, thread->UserFsBase);
            }
            CpuNative.WriteMsr(CpuLocal.MsrKernelGsBase, thread->UserGsBase);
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

        /// <summary>Dispatches <paramref name="thread"/> into Ring 3 on the current processor with atomic ActiveCpuMask admission and post-CR3 teardown.</summary>
        /// <param name="thread">The ready thread to execute.</param>
        /// <returns>A <see cref="ThreadRunOutcome"/> describing why execution returned to the kernel scheduler.</returns>
        internal static ThreadRunOutcome RunThread(ThreadControlBlock* thread)
        {
            return RunThread(thread, out _);
        }

        /// <summary>Dispatches <paramref name="thread"/> into Ring 3 on the current processor and returns its captured generation counter.</summary>
        /// <param name="thread">The ready thread to execute.</param>
        /// <param name="executedGeneration">Receives the thread's <see cref="ThreadControlBlock.ObjectGeneration"/> captured under TaskLock.</param>
        /// <returns>A <see cref="ThreadRunOutcome"/> describing why execution returned to the kernel scheduler.</returns>
        internal static ThreadRunOutcome RunThread(ThreadControlBlock* thread, out uint executedGeneration)
        {
            executedGeneration = 0u;
            CpuLocalData* cpu = CpuLocal.Current();
            uint cpuId = cpu->CpuId;
            int activeCpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
            TaskControlBlock* task;
            ulong taskCr3;

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (thread == null || thread->State != ThreadState.Ready)
                {
                    IrqSpinLock.Release(tlk, tok);
                    return ThreadRunOutcome.Exited;
                }
                task = TaskManager.GetTaskById(thread->OwnerTaskId);
                if (task == null || (task->State != TaskState.Ready && task->State != TaskState.Running))
                {
                    ThreadRunOutcome rejected = task != null && task->State == TaskState.Frozen
                        ? ThreadRunOutcome.FrozenOnFault
                        : ThreadRunOutcome.KilledOnFault;
                    IrqSpinLock.Release(tlk, tok);
                    return rejected;
                }

                executedGeneration = thread->ObjectGeneration;
                CpuMask.AtomicSet(&task->ActiveCpuMask, cpuId);
                task->State = TaskState.Running;
                thread->State = ThreadState.Running;
                taskCr3 = task->Pml4Physical;
                IrqSpinLock.Release(tlk, tok);
            }

            cpu->CurrentThread = (ulong)thread;
            cpu->CurrentTask = (ulong)task;
            cpu->ActiveCr3 = taskCr3;

            RestoreThreadExtendedState(thread);
            int outcome = CpuNative.DispatchThread(&thread->Context, taskCr3);

            cpu->CurrentThread = 0;
            cpu->CurrentTask = 0;
            cpu->ActiveCr3 = PageTables.Pml4Physical;
            CpuMask.AtomicClear(&task->ActiveCpuMask, cpuId);

            if (task->State == TaskState.Running && CpuMask.IsEmptyFenced(&task->ActiveCpuMask, activeCpuWords))
            {
                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                {
                    SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    if (task->State == TaskState.Running && CpuMask.IsEmptyFenced(&task->ActiveCpuMask, activeCpuWords))
                    {
                        task->State = TaskState.Ready;
                    }
                    IrqSpinLock.Release(tlk, tok);
                }
            }

            return (ThreadRunOutcome)outcome;
        }

        /// <summary>Preempts the currently running Ring-3 thread from a Local APIC timer or reschedule ISR, preserving XSAVEOPT, FS/GS, and TrapFrame state.</summary>
        /// <param name="frame">Pointer to the full 22-qword hardware <see cref="TrapFrame"/> pushed by boot_trap.S.</param>
        /// <param name="savedXmm0To5">Pointer to 96 bytes holding caller XMM0..XMM5 lanes saved on ISR entry.</param>
        internal static void PreemptFromInterrupt(TrapFrame* frame, byte* savedXmm0To5)
        {
            CpuLocalData* cpu = CpuLocal.Current();
            ThreadControlBlock* thread = (ThreadControlBlock*)cpu->CurrentThread;
            TaskControlBlock* task = (TaskControlBlock*)cpu->CurrentTask;
            if (thread == null || task == null)
            {
                return;
            }

            SaveThreadExtendedState(thread, savedXmm0To5);
            thread->Context = *frame;
            cpu->PreemptCount++;

            if (task->State == TaskState.Killed || task->State == TaskState.Stopping)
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
            CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Preempted, PageTables.Pml4Physical);
        }

        /// <summary>Handles a synchronous Ring-3 CPU exception (vector &lt; 32) by switching off the task CR3 and freezing or killing the task safely.</summary>
        /// <param name="frame">Pointer to the saved hardware <see cref="TrapFrame"/>.</param>
        /// <param name="savedXmm0To5">Pointer to 96 bytes holding caller XMM0..XMM5 lanes saved on ISR entry.</param>
        internal static void HandleRing3Exception(TrapFrame* frame, byte* savedXmm0To5)
        {
            CpuLocalData* cpu = CpuLocal.Current();
            ThreadControlBlock* thread = (ThreadControlBlock*)cpu->CurrentThread;
            TaskControlBlock* task = (TaskControlBlock*)cpu->CurrentTask;
            if (thread == null || task == null)
            {
                KernelPlatform.Panic("Ring-3 exception with null CpuLocal CurrentThread or CurrentTask");
                return;
            }

            if (frame->Vector == 6UL && !CpuIdFloor.HasFsgsbase && TryEmulateRing3FsGsBase(task, thread, frame))
            {
                return;
            }

            SaveThreadExtendedState(thread, savedXmm0To5);
            TrapFrame localFrame = *frame;
            thread->Context = localFrame;

            ulong faultAddr = localFrame.Vector == 14UL ? CpuNative.ReadCr2() : 0UL;
            uint faultingThreadId = thread->ThreadId;
            bool freeze = (task->Flags & TaskFlags.FreezeOnFault) != 0;
            uint expectedTaskGen = task->ObjectGeneration;
            FaultRecord localFault = new FaultRecord
            {
                FaultingTask = task->FaultCorrelationId != 0 ? task->FaultCorrelationId : task->TaskId,
                FaultKind = (uint)localFrame.Vector,
                ExtraCode = (uint)localFrame.ErrorCode,
                FaultRip = localFrame.Rip,
                FaultAddress = faultAddr,
                FrozenStateHandle = 0
            };

            CpuNative.WriteCr3(PageTables.Pml4Physical);
            cpu->ActiveCr3 = PageTables.Pml4Physical;
            cpu->CurrentThread = 0;
            cpu->CurrentTask = 0;
            CpuMask.AtomicClear(&task->ActiveCpuMask, cpu->CpuId);

            TaskManager.StopOrFreezeTask(task, expectedTaskGen, freeze, &localFrame, faultingThreadId, in localFault);

            ThreadRunOutcome outcome = freeze ? ThreadRunOutcome.FrozenOnFault : ThreadRunOutcome.KilledOnFault;
            CpuNative.ReturnToCpuScheduler((int)outcome, PageTables.Pml4Physical);
        }

        /// <summary>Emulates unprivileged Ring-3 RDFSBASE, RDGSBASE, WRFSBASE, and WRGSBASE on x86-64-v1 processors lacking CR4.FSGSBASE.</summary>
        /// <param name="task">Active user task owning the faulting instruction page.</param>
        /// <param name="thread">Active user thread whose TLS base cache is updated on write.</param>
        /// <param name="frame">Mutable Ring-3 <see cref="TrapFrame"/> updated in place on successful emulation.</param>
        /// <returns>True when the faulting instruction was a valid FSGSBASE operation and <see cref="TrapFrame.Rip"/> was advanced.</returns>
        private static bool TryEmulateRing3FsGsBase(TaskControlBlock* task, ThreadControlBlock* thread, TrapFrame* frame)
        {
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
                            (pte & PageTables.PteNx) != 0UL)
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
            }
            else
            {
                CpuNative.WriteMsr(CpuLocal.MsrKernelGsBase, writeVal);
                thread->UserGsBase = writeVal;
            }
            frame->Rip = rip + instrLen;
            return true;
        }

        /// <summary>Reads one architectural 64-bit general-purpose register slot (0..15) from <paramref name="frame"/>.</summary>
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

        /// <summary>Writes one architectural 64-bit general-purpose register slot (0..15) in <paramref name="frame"/>.</summary>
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

        /// <summary>Validates and binds a per-thread Pico-process trap handler and VMO trap-frame address (Call 11).</summary>
        /// <param name="caller">Calling Ring-3 task requiring <see cref="TaskFlags.PicoProcess"/>.</param>
        /// <param name="thread">Active thread registering its trap reflection target.</param>
        /// <param name="trapHandlerRip">User-executable Ring-3 trap handler instruction pointer.</param>
        /// <param name="trapFrameVaddr">8-byte-aligned single-page user-writable <see cref="PicoTrapFrame"/> virtual address.</param>
        /// <param name="extraArg2">Reserved argument 2 (must be zero).</param>
        /// <param name="extraArg3">Reserved argument 3 (must be zero).</param>
        /// <param name="extraArg4">Reserved argument 4 (must be zero).</param>
        /// <param name="extraArg5">Reserved argument 5 (must be zero).</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus RegisterPicoTrap(
            TaskControlBlock* caller,
            ThreadControlBlock* thread,
            ulong trapHandlerRip,
            ulong trapFrameVaddr,
            ulong extraArg2,
            ulong extraArg3,
            ulong extraArg4,
            ulong extraArg5)
        {
            if (caller == null || thread == null ||
                extraArg2 != 0UL || extraArg3 != 0UL || extraArg4 != 0UL || extraArg5 != 0UL)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                KernelStatus status;
                if (!TaskManager.IsTaskAliveLocked(caller) ||
                    thread->OwnerTaskId != caller->TaskId)
                {
                    status = KernelStatus.InvalidHandle;
                }
                else
                {
                    status = PicoTrap.ValidateRegistrationAndResolve(caller->Flags, caller->Pml4Physical, trapHandlerRip, trapFrameVaddr, out ulong framePhys);
                    if (status == KernelStatus.Ok)
                    {
                        thread->PicoTrapHandlerRip = trapHandlerRip;
                        thread->PicoTrapFrameVaddr = trapFrameVaddr;
                        thread->CachedPicoEpoch = caller->Pml4MutationEpoch;
                        thread->CachedPicoFramePhys = framePhys;
                        thread->CachedPicoStackPage = 0UL;
                    }
                }

                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Populates a thread's resume <see cref="TrapFrame"/> from a Ring-3 <see cref="SyscallFrame"/> prior to yielding or blocking.</summary>
        /// <param name="thread">Thread control block receiving the saved register snapshot.</param>
        /// <param name="frame">Active syscall register frame.</param>
        /// <param name="returnStatus">Default status stored in RAX when resumed.</param>
        internal static void PopulateSyscallResumeContext(ThreadControlBlock* thread, SyscallFrame* frame, KernelStatus returnStatus)
        {
            ulong restoredRflags = (frame->UserRflags & PicoTrap.SanitizedRflagsMask) | InitialUserRflags;
            thread->Context.Rax = (ulong)(long)returnStatus;
            thread->Context.Rcx = frame->UserRip;
            thread->Context.Rdx = 0;
            thread->Context.Rbx = frame->Rbx;
            thread->Context.Rbp = frame->Rbp;
            thread->Context.Rsi = frame->Arg1;
            thread->Context.Rdi = frame->Arg0;
            thread->Context.R8 = 0;
            thread->Context.R9 = 0;
            thread->Context.R10 = 0;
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
        }
    }
}
