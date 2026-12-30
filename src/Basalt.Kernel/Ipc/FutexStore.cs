using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Ipc
{
    /// <summary>Represents one 64-byte cache-line-aligned hash bucket of blocked physical-address futex waiters.</summary>
    [StructLayout(LayoutKind.Sequential, Size = 64)]
    internal unsafe struct FutexBucket
    {
        /// <summary>One-based thread identifier at the FIFO head of this bucket, or 0 when empty.</summary>
        internal uint HeadThreadId;

        /// <summary>One-based thread identifier at the FIFO tail of this bucket, or 0 when empty.</summary>
        internal uint TailThreadId;

        /// <summary>Active waiter count updated with atomic Dekker barriers before reading user memory in BeginWait.</summary>
        internal uint WaiterCount;

        /// <summary>Padding ensuring each bucket occupies an independent 64-byte cache line.</summary>
        internal fixed uint CacheLinePad[13];
    }

    /// <summary>Implements physical-address-keyed FutexWait and FutexWake operations across private and shared VMOs on Call 9.</summary>
    internal static unsafe class FutexStore
    {
        /// <summary>Number of cache-line-padded hash buckets (power of two).</summary>
        internal const int BucketCount = 256;

        /// <summary>Physical base address of the permanently carved <see cref="FutexBucket"/> array.</summary>
        private static ulong _bucketsPhys;

        /// <summary>PhysicalAllocator initialization epoch for which <see cref="_bucketsPhys"/> was carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Ensures the futex hash bucket table is carved for the current <see cref="PhysicalAllocator.InitEpoch"/>.</summary>
        private static void EnsureInitialized()
        {
            ulong epoch = PhysicalAllocator.InitEpoch;
            if (_allocatedEpoch == epoch && _bucketsPhys != 0UL)
            {
                return;
            }
            ulong bytes = (ulong)BucketCount * (ulong)sizeof(FutexBucket);
            ulong phys = PhysicalAllocator.CarvePermanentArenaBytes(bytes);
            if (phys == 0UL)
            {
                KernelPlatform.Panic("FutexStore arena carve failed");
                return;
            }
            _bucketsPhys = phys;
            _allocatedEpoch = epoch;
        }

        /// <summary>Returns a pointer to the hash bucket for zero-based <paramref name="bucketIdx"/>.</summary>
        /// <param name="bucketIdx">Zero-based bucket index (0 to <see cref="BucketCount"/> minus 1).</param>
        /// <returns>Pointer to the <see cref="FutexBucket"/> entry.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static FutexBucket* GetBucketPtr(uint bucketIdx)
        {
            return ((FutexBucket*)PhysicalAllocator.PhysToVirt(_bucketsPhys)) + bucketIdx;
        }

        /// <summary>Hashes a 4-byte-aligned physical word address into a bucket index.</summary>
        /// <param name="physWordAddr">4-byte-aligned physical byte address of the futex word.</param>
        /// <returns>Zero-based bucket index.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static uint HashPhysAddr(ulong physWordAddr)
        {
            ulong mixed = (physWordAddr >> 2) * 0x9E37_79B9_7F4A_7C15UL;
            return (uint)((mixed >> 56) & (ulong)(BucketCount - 1));
        }

        /// <summary>Zeroes every futex wait bucket during boot or host test reset.</summary>
        internal static void Reset()
        {
            EnsureInitialized();
            if (_bucketsPhys == 0UL)
            {
                return;
            }
            ulong* words = (ulong*)PhysicalAllocator.PhysToVirt(_bucketsPhys);
            int wordCount = (BucketCount * sizeof(FutexBucket)) / 8;
            for (int i = 0; i < wordCount; i++)
            {
                words[i] = 0UL;
            }
        }

        /// <summary>Resolves a 4-byte-aligned Ring-3 address to its RAM physical word address and optionally reads the 32-bit word under a short <see cref="TaskControlBlock.InFlightPicoReflect"/> guard.</summary>
        /// <param name="caller">Task owning the user address space.</param>
        /// <param name="userAddr">4-byte-aligned user virtual address.</param>
        /// <param name="readWord">True to perform an acquire 32-bit load from the direct-mapped physical address.</param>
        /// <param name="physWordAddr">Receives the resolved 4-byte-aligned physical word address.</param>
        /// <param name="wordValue">Receives the loaded 32-bit value when <paramref name="readWord"/> is true.</param>
        /// <returns>True when <paramref name="userAddr"/> maps to readable non-executable managed RAM.</returns>
        private static bool TryResolveUserWord(
            TaskControlBlock* caller,
            ulong userAddr,
            bool readWord,
            out ulong physWordAddr,
            out uint wordValue)
        {
            physWordAddr = 0UL;
            wordValue = 0u;
            if (caller == null || userAddr == 0UL || (userAddr & 3UL) != 0UL)
            {
                return false;
            }

            KernelPlatform.AtomicFetchAddU32(&caller->InFlightPicoReflect, 1u);
            ulong pml4 = caller->Pml4Physical;
            ulong trampPhys = caller->TrampolinePhys;
            bool ok = PageTables.TryLookupUserPte(pml4, userAddr, out ulong leafPte) &&
                      !PageTables.IsUserExecutableAddress(pml4, userAddr);
            if (ok)
            {
                ulong physPage = leafPte & PageTables.AddrMask;
                if (physPage == 0UL || physPage == trampPhys || !PhysicalAllocator.TryPhysToCompactBit(physPage, out _))
                {
                    ok = false;
                }
                else
                {
                    physWordAddr = physPage | (userAddr & 0xFFCUL);
                    if (readWord)
                    {
                        wordValue = KernelPlatform.AtomicLoadAcquireU32((uint*)PhysicalAllocator.PhysToVirt(physWordAddr));
                    }
                }
            }
            KernelPlatform.AtomicFetchAddU32(&caller->InFlightPicoReflect, 0xFFFF_FFFFu);
            return ok;
        }

        /// <summary>Executes a lock-free fast path for Call 9 FutexWake when the target physical-address bucket has zero waiters.</summary>
        /// <param name="caller">Task invoking FutexWake.</param>
        /// <param name="userAddr">4-byte-aligned user virtual address.</param>
        /// <param name="maxWakeArg">Caller-requested maximum waiter wakeup count.</param>
        /// <param name="arg2">Reserved syscall argument (must be 0).</param>
        /// <param name="arg4">Reserved syscall argument (must be 0).</param>
        /// <param name="arg5">Reserved syscall argument (must be 0).</param>
        /// <param name="status">Receives the terminal status when returning true.</param>
        /// <returns>True when handled lock-free without acquiring TaskLock, or false to enter the slow path.</returns>
        internal static bool TryFastFutexWake(
            TaskControlBlock* caller,
            ulong userAddr,
            ulong maxWakeArg,
            ulong arg2,
            ulong arg4,
            ulong arg5,
            out KernelStatus status)
        {
            status = KernelStatus.Ok;
            if (arg2 != 0UL || arg4 != 0UL || arg5 != 0UL || maxWakeArg > 0xFFFF_FFFFUL)
            {
                status = KernelStatus.InvalidArgument;
                return true;
            }
            EnsureInitialized();
            if (!TryResolveUserWord(caller, userAddr, readWord: false, out ulong physWordAddr, out _))
            {
                status = KernelStatus.InvalidArgument;
                return true;
            }
            if ((uint)maxWakeArg == 0u)
            {
                status = KernelStatus.Ok;
                return true;
            }
            FutexBucket* bucket = GetBucketPtr(HashPhysAddr(physWordAddr));
            if (KernelPlatform.AtomicLoadAcquireU32(&bucket->WaiterCount) == 0u)
            {
                status = KernelStatus.Ok;
                return true;
            }
            return false;
        }

        /// <summary>Unlinks <paramref name="ws"/> from its owning futex bucket in O(1) while holding TaskLock.</summary>
        /// <param name="ws">Wait slot currently linked into a futex bucket.</param>
        internal static void UnlinkWaitSlotLocked(WaitSlot* ws)
        {
            uint bucketPlusOne = ws->FutexBucketPlusOne;
            if (bucketPlusOne == 0u || _bucketsPhys == 0UL || bucketPlusOne > (uint)BucketCount)
            {
                return;
            }
            FutexBucket* bucket = GetBucketPtr(bucketPlusOne - 1u);
            uint prev = ws->FutexPrevThreadId;
            uint next = ws->FutexNextThreadId;
            if (prev != 0u)
            {
                ChannelStore.GetWaitSlotForFutexLocked(prev)->FutexNextThreadId = next;
            }
            else
            {
                bucket->HeadThreadId = next;
            }
            if (next != 0u)
            {
                ChannelStore.GetWaitSlotForFutexLocked(next)->FutexPrevThreadId = prev;
            }
            else
            {
                bucket->TailThreadId = prev;
            }
            ws->FutexPrevThreadId = 0u;
            ws->FutexNextThreadId = 0u;
            ws->FutexBucketPlusOne = 0u;
            ws->FutexKey = 0UL;
            KernelPlatform.AtomicFetchAddU32(&bucket->WaiterCount, 0xFFFF_FFFFu);
        }

        /// <summary>Wakes up to <paramref name="maxWakeArg"/> FIFO threads waiting on the physical word backing <paramref name="userAddr"/>.</summary>
        /// <param name="caller">Task invoking FutexWake.</param>
        /// <param name="userAddr">4-byte-aligned user virtual address.</param>
        /// <param name="maxWakeArg">Maximum number of threads to wake.</param>
        /// <param name="arg2">Reserved syscall argument (must be 0).</param>
        /// <param name="arg4">Reserved syscall argument (must be 0).</param>
        /// <param name="arg5">Reserved syscall argument (must be 0).</param>
        /// <param name="nowTsc">Current monotonic cycle counter reading.</param>
        /// <param name="wokenCount">Receives the number of threads woken.</param>
        /// <param name="handoffTid">Receives the sole woken thread identifier eligible for direct handoff, or 0.</param>
        /// <param name="handoffGen">Receives the generation counter of <paramref name="handoffTid"/>, or 0.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus Wake(
            TaskControlBlock* caller,
            ulong userAddr,
            ulong maxWakeArg,
            ulong arg2,
            ulong arg4,
            ulong arg5,
            ulong nowTsc,
            out ulong wokenCount,
            out uint handoffTid,
            out uint handoffGen)
        {
            wokenCount = 0UL;
            handoffTid = 0u;
            handoffGen = 0u;
            if (caller == null || arg2 != 0UL || arg4 != 0UL || arg5 != 0UL || maxWakeArg > 0xFFFF_FFFFUL)
            {
                return KernelStatus.InvalidArgument;
            }
            ChannelStore.EnsureInitializedForFutex();
            EnsureInitialized();
            if (!TryResolveUserWord(caller, userAddr, readWord: false, out ulong physWordAddr, out _))
            {
                return KernelStatus.InvalidArgument;
            }
            uint maxWake = (uint)maxWakeArg;
            if (maxWake == 0u)
            {
                return KernelStatus.Ok;
            }
            uint bucketIdx = HashPhysAddr(physWordAddr);
            FutexBucket* bucket = GetBucketPtr(bucketIdx);
            if (KernelPlatform.AtomicLoadAcquireU32(&bucket->WaiterCount) == 0u)
            {
                return KernelStatus.Ok;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (!TaskManager.IsTaskAliveLocked(caller))
                {
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidHandle;
                }
                uint curTid = bucket->HeadThreadId;
                uint woken = 0u;
                uint lastTid = 0u;
                uint lastGen = 0u;
                while (curTid != 0u && woken < maxWake)
                {
                    WaitSlot* ws = ChannelStore.GetWaitSlotForFutexLocked(curTid);
                    uint nextTid = ws->FutexNextThreadId;
                    if (ws->Active != 0u && ws->Mode == WaitMode.FutexWait && ws->FutexKey == physWordAddr)
                    {
                        uint tid = ws->ThreadId;
                        uint cpu = ws->WaiterCpuId;
                        ChannelStore.DeactivateWaitSlotForFutexLocked(ws);
                        uint gen = TaskManager.DeliverWaitWakeup(tid, cpu, KernelStatus.Ok, 0UL, nowTsc);
                        if (gen != 0u)
                        {
                            woken++;
                            lastTid = tid;
                            lastGen = gen;
                        }
                    }
                    curTid = nextTid;
                }
                IrqSpinLock.Release(tlk, tTok);
                wokenCount = woken;
                if (woken == 1u)
                {
                    handoffTid = lastTid;
                    handoffGen = lastGen;
                }
                return KernelStatus.Ok;
            }
        }

        /// <summary>Atomically compares the 32-bit word at <paramref name="userAddr"/> against <paramref name="expectedArg"/> and blocks <paramref name="callerThreadId"/> on match.</summary>
        /// <param name="caller">Task invoking FutexWait.</param>
        /// <param name="callerThreadId">One-based calling thread identifier.</param>
        /// <param name="waiterCpuId">Logical processor identifier owning the timed deadline queue.</param>
        /// <param name="userAddr">4-byte-aligned user virtual address.</param>
        /// <param name="expectedArg">Expected 32-bit word value in the lower 32 bits.</param>
        /// <param name="arg2">Reserved syscall argument (must be 0).</param>
        /// <param name="timeoutTscDelta">Relative cycle timeout, 0 for poll, or <see cref="TicklessPolicy.NoDeadline"/>.</param>
        /// <param name="arg5">Reserved syscall argument (must be 0).</param>
        /// <param name="nowTsc">Current monotonic cycle counter reading.</param>
        /// <param name="immediateStatus">Receives the immediate return status when <paramref name="shouldBlock"/> is false.</param>
        /// <param name="shouldBlock">True when the thread was registered blocked and must yield to the scheduler.</param>
        internal static void BeginWait(
            TaskControlBlock* caller,
            uint callerThreadId,
            uint waiterCpuId,
            ulong userAddr,
            ulong expectedArg,
            ulong arg2,
            ulong timeoutTscDelta,
            ulong arg5,
            ulong nowTsc,
            out KernelStatus immediateStatus,
            out bool shouldBlock)
        {
            immediateStatus = KernelStatus.Ok;
            shouldBlock = false;
            if (caller == null || callerThreadId == 0u || arg2 != 0UL || arg5 != 0UL || (expectedArg >> 32) != 0UL)
            {
                immediateStatus = KernelStatus.InvalidArgument;
                return;
            }
            ChannelStore.EnsureInitializedForFutex();
            EnsureInitialized();

            if (!TryResolveUserWord(caller, userAddr, readWord: true, out ulong physWordAddr, out uint curWord))
            {
                immediateStatus = KernelStatus.InvalidArgument;
                return;
            }
            uint expected = (uint)expectedArg;
            if (curWord != expected)
            {
                immediateStatus = KernelStatus.Busy;
                return;
            }
            if (timeoutTscDelta == 0UL)
            {
                immediateStatus = KernelStatus.TimedOut;
                return;
            }

            uint bucketIdx = HashPhysAddr(physWordAddr);
            FutexBucket* bucket = GetBucketPtr(bucketIdx);
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (!TaskManager.IsTaskAliveLocked(caller) || callerThreadId > (uint)ChannelStore.MaxWaiters)
                {
                    IrqSpinLock.Release(tlk, tTok);
                    immediateStatus = KernelStatus.InvalidHandle;
                    return;
                }
                WaitSlot* ws = ChannelStore.GetWaitSlotForFutexLocked(callerThreadId);
                if (ws->Active != 0u)
                {
                    ChannelStore.DeactivateWaitSlotForFutexLocked(ws);
                }

                KernelPlatform.AtomicFetchAddU32(&bucket->WaiterCount, 1u);
                if (!TryResolveUserWord(caller, userAddr, readWord: true, out ulong physWordAddr2, out uint curWord2) ||
                    physWordAddr2 != physWordAddr)
                {
                    KernelPlatform.AtomicFetchAddU32(&bucket->WaiterCount, 0xFFFF_FFFFu);
                    IrqSpinLock.Release(tlk, tTok);
                    immediateStatus = KernelStatus.InvalidArgument;
                    return;
                }
                if (curWord2 != expected)
                {
                    KernelPlatform.AtomicFetchAddU32(&bucket->WaiterCount, 0xFFFF_FFFFu);
                    IrqSpinLock.Release(tlk, tTok);
                    immediateStatus = KernelStatus.Busy;
                    return;
                }

                *ws = default;
                ws->Active = 1u;
                ws->ThreadId = callerThreadId;
                ws->OwnerTaskId = caller->TaskId;
                ws->WaiterCpuId = waiterCpuId;
                ws->Mode = WaitMode.FutexWait;
                ws->HandleCount = 0u;
                ws->FutexKey = physWordAddr;
                if (timeoutTscDelta == TicklessPolicy.NoDeadline)
                {
                    ws->DeadlineTsc = TicklessPolicy.NoDeadline;
                }
                else
                {
                    ulong deadline = nowTsc + timeoutTscDelta;
                    ws->DeadlineTsc = deadline < nowTsc ? (TicklessPolicy.NoDeadline - 1UL) : deadline;
                }

                ws->FutexPrevThreadId = bucket->TailThreadId;
                ws->FutexNextThreadId = 0u;
                if (bucket->TailThreadId != 0u)
                {
                    ChannelStore.GetWaitSlotForFutexLocked(bucket->TailThreadId)->FutexNextThreadId = callerThreadId;
                }
                else
                {
                    bucket->HeadThreadId = callerThreadId;
                }
                bucket->TailThreadId = callerThreadId;
                ws->FutexBucketPlusOne = bucketIdx + 1u;

                ChannelStore.ActivateFutexWaitSlotLocked(ws);
                TaskManager.MarkThreadBlockedLocked(callerThreadId, nowTsc);
                shouldBlock = true;
                immediateStatus = KernelStatus.Ok;
                IrqSpinLock.Release(tlk, tTok);
            }
        }

        /// <summary>Verifies futex bucket list integrity and waiter counts while holding TaskLock.</summary>
        /// <returns>Number of structural violations detected.</returns>
        internal static ulong AuditBucketsLocked()
        {
            if (_bucketsPhys == 0UL)
            {
                return 0UL;
            }
            ulong violations = 0UL;
            for (uint b = 0u; b < (uint)BucketCount; b++)
            {
                FutexBucket* bucket = GetBucketPtr(b);
                uint walked = 0u;
                uint prev = 0u;
                uint cur = bucket->HeadThreadId;
                uint maxWalk = (uint)ChannelStore.MaxWaiters;
                while (cur != 0u && walked <= maxWalk)
                {
                    if (cur > maxWalk)
                    {
                        violations++;
                        break;
                    }
                    WaitSlot* ws = ChannelStore.GetWaitSlotForFutexLocked(cur);
                    if (ws->Active == 0u ||
                        ws->Mode != WaitMode.FutexWait ||
                        ws->FutexBucketPlusOne != (b + 1u) ||
                        ws->FutexPrevThreadId != prev ||
                        ws->ThreadId != cur)
                    {
                        violations++;
                    }
                    prev = cur;
                    cur = ws->FutexNextThreadId;
                    walked++;
                }
                if (cur != 0u || walked != bucket->WaiterCount || prev != bucket->TailThreadId)
                {
                    violations++;
                }
            }
            return violations;
        }
    }
}
