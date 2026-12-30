using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Ipc
{
    /// <summary>Represents one endpoint of a bidirectional zero-copy IPC channel including its doorbell and linear handle inbox.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct ChannelEndpoint
    {
        /// <summary>Non-zero while this endpoint is live and owned by a task capability slot.</summary>
        internal uint Active;

        /// <summary>One-based task identifier holding the unique linear capability handle to this endpoint.</summary>
        internal uint HolderTaskId;

        /// <summary>Zero-based handle slot index inside <see cref="HolderTaskId"/>.</summary>
        internal uint HolderSlotIndex;

        /// <summary>Zero-based VMO descriptor identifier bound to this channel's shared memory ring.</summary>
        internal uint RingVmoId;

        /// <summary>Power-of-two ring slot capacity validated at ChannelCreate.</summary>
        internal uint CapacityPow2;

        /// <summary>Persistent auto-reset doorbell flag set by peer RingSignal, HandleTransfer, or fault delivery.</summary>
        internal uint SignalPending;

        /// <summary>Circular read index into <see cref="TransferHandles"/>.</summary>
        internal uint TransferHead;

        /// <summary>Circular write index into <see cref="TransferHandles"/>.</summary>
        internal uint TransferTail;

        /// <summary>Number of transferred capability handles currently queued for receive dequeue.</summary>
        internal uint TransferCount;

        /// <summary>Expected object generation counter of <see cref="RingVmoId"/> captured at ChannelCreate.</summary>
        internal uint RingVmoGeneration;

        /// <summary>Monotonically incremented generation counter preventing stale fault-endpoint ID aliasing across reuse.</summary>
        internal uint EndpointGeneration;

        /// <summary>Count of active blocked wait slots currently monitoring this endpoint.</summary>
        internal uint WaiterRefCount;

        /// <summary>Bounded 8-slot FIFO inbox storing packed 64-bit receiver capability handles already placed in the receiver table.</summary>
        internal fixed ulong TransferHandles[8];

        /// <summary>Intrusive next one-based endpoint identifier in an iterative close worklist, or 0 at tail.</summary>
        internal uint CloseWorklistNext;

        /// <summary>Non-zero while this endpoint is queued on the active iterative close worklist.</summary>
        internal uint CloseWorklistQueued;

        /// <summary>Cache-line padding word 2 aligning each endpoint to 128 bytes.</summary>
        internal ulong EndpointPad2;
    }

    /// <summary>Stores the architecture-neutral 176-byte register payload embedded inside <see cref="FrozenTaskSnapshot"/>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct FrozenRegisterState
    {
        /// <summary>Primary return register (x86_64 RAX, ARM64 X0).</summary>
        internal ulong Rax;

        /// <summary>Counter or link register (x86_64 RCX, ARM64 X30).</summary>
        internal ulong Rcx;

        /// <summary>Secondary return register (x86_64 RDX, ARM64 X1).</summary>
        internal ulong Rdx;

        /// <summary>Callee-saved register 0 (x86_64 RBX, ARM64 X19).</summary>
        internal ulong Rbx;

        /// <summary>Frame pointer register (x86_64 RBP, ARM64 X29).</summary>
        internal ulong Rbp;

        /// <summary>Argument register 1 (x86_64 RSI, ARM64 X2).</summary>
        internal ulong Rsi;

        /// <summary>Argument register 0 (x86_64 RDI, ARM64 X3).</summary>
        internal ulong Rdi;

        /// <summary>General register 8 (x86_64 R8, ARM64 X4).</summary>
        internal ulong R8;

        /// <summary>General register 9 (x86_64 R9, ARM64 X5).</summary>
        internal ulong R9;

        /// <summary>General register 10 (x86_64 R10, ARM64 X6).</summary>
        internal ulong R10;

        /// <summary>General register 11 (x86_64 R11, ARM64 X7).</summary>
        internal ulong R11;

        /// <summary>Callee-saved register 1 (x86_64 R12, ARM64 X20).</summary>
        internal ulong R12;

        /// <summary>Callee-saved register 2 (x86_64 R13, ARM64 X21).</summary>
        internal ulong R13;

        /// <summary>Callee-saved register 3 (x86_64 R14, ARM64 X22).</summary>
        internal ulong R14;

        /// <summary>Callee-saved register 4 (x86_64 R15, ARM64 X23).</summary>
        internal ulong R15;

        /// <summary>Normalized hardware exception vector or fault class.</summary>
        internal ulong Vector;

        /// <summary>Hardware error code or exception syndrome value.</summary>
        internal ulong ErrorCode;

        /// <summary>Faulting or interrupted instruction pointer (x86_64 RIP, ARM64 ELR_EL1).</summary>
        internal ulong Rip;

        /// <summary>Code segment selector (x86_64 CS) or 0 on ARM64.</summary>
        internal ulong Cs;

        /// <summary>Processor status flags (x86_64 RFLAGS, ARM64 SPSR_EL1).</summary>
        internal ulong Rflags;

        /// <summary>User stack pointer (x86_64 RSP, ARM64 SP_EL0).</summary>
        internal ulong Rsp;

        /// <summary>Stack segment selector (x86_64 SS) or 0 on ARM64.</summary>
        internal ulong Ss;
    }

    /// <summary>Stores the 192-byte frozen register snapshot written into a 4 KB fault channel ring VMO on FreezeOnFault.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct FrozenTaskSnapshot
    {
        /// <summary>Captured 176-byte portable register snapshot of the faulting thread.</summary>
        internal FrozenRegisterState Registers;

        /// <summary>Non-zero inspector token matching <see cref="FaultRecord.FrozenStateHandle"/>.</summary>
        internal ulong FrozenStateHandle;

        /// <summary>One-based thread identifier of the faulting thread.</summary>
        internal uint FaultingThreadId;

        /// <summary>Total count of task threads synchronously halted across cores.</summary>
        internal uint FrozenThreadCount;
    }

    /// <summary>Tracks one blocked thread registered in WaitSetWait across up to 16 channel or thread handles plus an optional deadline.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct WaitSlot
    {
        /// <summary>Non-zero while this thread is parked in WaitSetWait.</summary>
        internal uint Active;

        /// <summary>One-based identifier of the blocked thread.</summary>
        internal uint ThreadId;

        /// <summary>One-based identifier of the task owning <see cref="ThreadId"/>.</summary>
        internal uint OwnerTaskId;

        /// <summary>Logical processor identifier preferred when re-enqueuing on wakeup.</summary>
        internal uint WaiterCpuId;

        /// <summary>Wait evaluation mode (WaitAny or WaitAll).</summary>
        internal WaitMode Mode;

        /// <summary>Number of wait objects stored in <see cref="Kinds"/> and <see cref="ObjectIds"/> (0 to 16).</summary>
        internal uint HandleCount;

        /// <summary>Absolute TSC timeout deadline, or <see cref="TicklessPolicy.NoDeadline"/> for infinite wait.</summary>
        internal ulong DeadlineTsc;

        /// <summary>Resolved object kind tags for each handle in the wait set.</summary>
        internal fixed byte Kinds[16];

        /// <summary>Resolved kernel object identifiers (endpoint IDs or thread IDs) for each handle in the wait set.</summary>
        internal fixed uint ObjectIds[16];

        /// <summary>Captured object generation counters for thread handles in the wait set.</summary>
        internal fixed uint TargetGenerations[16];

        /// <summary>Resolved 4-byte-aligned physical word address for FutexWait registrations.</summary>
        internal ulong FutexKey;

        /// <summary>Intrusive previous one-based thread identifier in the owning per-CPU timed list.</summary>
        internal uint TimedPrevThreadId;

        /// <summary>Intrusive next one-based thread identifier in the owning per-CPU timed list.</summary>
        internal uint TimedNextThreadId;

        /// <summary>Zero when untimed, or (cpuId + 1) identifying the owning <see cref="CpuTimedWaitState"/>.</summary>
        internal uint TimedCpuPlusOne;

        /// <summary>Intrusive previous one-based thread identifier in the owning futex bucket list.</summary>
        internal uint FutexPrevThreadId;

        /// <summary>Intrusive next one-based thread identifier in the owning futex bucket list.</summary>
        internal uint FutexNextThreadId;

        /// <summary>Zero when not a futex waiter, or (bucketIndex + 1) identifying the owning futex bucket.</summary>
        internal uint FutexBucketPlusOne;
    }

    /// <summary>Cache-line-aligned 64-byte per-CPU timed wait queue header eliminating global CPU 0 timer contention.</summary>
    [StructLayout(LayoutKind.Sequential, Size = 64)]
    internal unsafe struct CpuTimedWaitState
    {
        /// <summary>Earliest absolute TSC deadline across timed waiters parked on this CPU, or <see cref="TicklessPolicy.NoDeadline"/>.</summary>
        internal ulong EarliestDeadlineTsc;

        /// <summary>One-based thread identifier at the head of this CPU's timed list, or 0.</summary>
        internal uint TimedHeadThreadId;

        /// <summary>One-based thread identifier at the tail of this CPU's timed list, or 0.</summary>
        internal uint TimedTailThreadId;

        /// <summary>Active timed waiter count on this CPU.</summary>
        internal uint TimedCount;

        /// <summary>Cache-line padding isolating adjacent CPU timer heads.</summary>
        internal fixed uint CacheLinePad[11];
    }

    /// <summary>Implements dual-target IPC channels, RingSignal doorbells, atomic linear HandleTransfer, WaitSetWait, and FaultRecord delivery.</summary>
    internal static unsafe class ChannelStore
    {
        /// <summary>Dynamic boot-proportional power-of-two capacity of concurrent bidirectional IPC channels.</summary>
        internal static int MaxChannels;

        /// <summary>Total number of channel endpoints (two per channel).</summary>
        internal static int MaxEndpoints;

        /// <summary>Maximum number of transferred capability handles queued per endpoint inbox.</summary>
        internal const int MaxTransferInbox = 8;

        /// <summary>Maximum number of handles accepted by one WaitSetWait invocation.</summary>
        internal const int MaxWaitHandles = 16;

        /// <summary>Dynamic boot-proportional capacity of concurrent blocked threads matching ThreadManager.MaxThreads.</summary>
        internal static int MaxWaiters;

        /// <summary>Number of 64-bit words in the dynamic active waiter bitmask (<see cref="MaxWaiters"/> / 64).</summary>
        private static int _activeWaiterMaskWords;

        /// <summary>Minimum allowed power-of-two ring slot capacity for ChannelCreate.</summary>
        internal const uint MinRingCapacity = 4u;

        /// <summary>Maximum allowed power-of-two ring slot capacity for ChannelCreate.</summary>
        internal const uint MaxRingCapacity = 65536u;

        /// <summary>Byte offset inside a fault channel ring VMO where the first 48-byte FaultRecord slot begins.</summary>
        internal const ulong FaultRingSlotsOffset = 0x40UL;

        /// <summary>Stride in bytes of each FaultRecord slot inside a fault channel ring VMO.</summary>
        internal const ulong FaultRingSlotStride = 48UL;

        /// <summary>Byte offset inside a 4 KB fault channel ring VMO where 16 frozen register snapshots begin.</summary>
        internal const ulong FrozenSnapshotSlotsOffset = 0x400UL;

        /// <summary>Stride in bytes of each <see cref="FrozenTaskSnapshot"/> slot inside a 4 KB fault channel ring VMO.</summary>
        internal const ulong FrozenSnapshotSlotStride = 192UL;

        /// <summary>Count of currently active blocked wait slots enabling lock-free idle fast-path skipping.</summary>
        private static uint _activeWaiterCount;

        /// <summary>Physical base address of the permanently carved per-CPU <see cref="CpuTimedWaitState"/> array.</summary>
        private static ulong _cpuTimedStatesPhys;

        /// <summary>Exclusive upper bound (highest cpuId + 1) observed for per-CPU timed waiters under TaskLock.</summary>
        private static uint _maxTimedCpuPlusOne = 1u;

        /// <summary>Roving cursor locating the next free bidirectional channel pair slot under TaskLock.</summary>
        private static uint _nextFreeChannelPair;

        /// <summary>Physical base address of the permanently carved active waiter bitmask words.</summary>
        private static ulong _activeWaiterMaskPhys;

        /// <summary>Holds the top-level directory physical addresses for the demand-paged 2-level <see cref="ChannelEndpoint"/> table.</summary>
        [StructLayout(LayoutKind.Sequential)]
        private unsafe struct EndpointDirRoot
        {
            /// <summary>Physical addresses of allocated 4 KB L1 directory pages, each holding 512 4 KB chunk pointers.</summary>
            internal fixed ulong DirPhys[ChannelStore.MaxEndpointDirs];
        }

        /// <summary>Number of 128-byte <see cref="ChannelEndpoint"/> descriptors stored per 4 KB chunk page (16 bidirectional pairs).</summary>
        internal const int EndpointsPerChunk = 32;

        /// <summary>Number of 4 KB chunk pointers stored per 4 KB L1 directory page.</summary>
        internal const int ChunksPerDir = 512;

        /// <summary>Maximum number of top-level L1 directory pages supporting up to 131,072 endpoints (65,536 channels).</summary>
        internal const int MaxEndpointDirs = 8;

        /// <summary>Top-level directory root storing physical addresses of demand-paged endpoint directory pages.</summary>
        private static EndpointDirRoot _endpointDirs;

        /// <summary>Exact count of live demand-paged 4 KB endpoint directory and chunk pages owned by <see cref="ChannelStore"/>.</summary>
        internal static ulong TableFrameCount;

        /// <summary>Monotonic non-zero generation counter assigned whenever a channel pair is allocated.</summary>
        private static uint _nextEndpointGeneration = 1u;

        /// <summary>Physical base address of the permanently carved <see cref="WaitSlot"/> array.</summary>
        private static ulong _waitersPhys;

        /// <summary>PhysicalAllocator initialization epoch for which dynamic IPC tables were carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Ensures boot-proportional wait-slot and waiter-mask tables are carved for the current <see cref="PhysicalAllocator.InitEpoch"/> without carving endpoint chunks upfront.</summary>
        private static void EnsureInitialized()
        {
            ulong epoch = PhysicalAllocator.InitEpoch;
            if (_allocatedEpoch == epoch && _waitersPhys != 0UL && _activeWaiterMaskPhys != 0UL)
            {
                return;
            }

            ulong ramMB = (PhysicalAllocator.TotalFrameCount + 255UL) >> 8;
            int channels = 256;
            while (channels < 8192 && (ulong)(channels * 2) <= ramMB * 2UL)
            {
                channels *= 2;
            }
            int hardMaxChannels = (MaxEndpointDirs * ChunksPerDir * EndpointsPerChunk) / 2;
            if (channels > hardMaxChannels)
            {
                channels = hardMaxChannels;
            }
            int endpoints = channels * 2;
            int waiters = PhysicalAllocator.ComputeScaledThreadCapacity();
            int maskWords = waiters >> 6;
            if (maskWords < 8)
            {
                maskWords = 8;
            }

            ulong wPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)waiters * (ulong)sizeof(WaitSlot));
            ulong mPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)maskWords * 8UL);
            ulong tPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)TicklessPolicy.MaxCpus * (ulong)sizeof(CpuTimedWaitState));
            if (wPhys == 0UL || mPhys == 0UL || tPhys == 0UL)
            {
                KernelPlatform.Panic("ChannelStore arena carve failed");
                return;
            }

            for (int d = 0; d < MaxEndpointDirs; d++)
            {
                _endpointDirs.DirPhys[d] = 0UL;
            }
            TableFrameCount = 0UL;
            _nextEndpointGeneration = 1u;
            _nextFreeChannelPair = 0u;
            _waitersPhys = wPhys;
            _activeWaiterMaskPhys = mPhys;
            _cpuTimedStatesPhys = tPhys;
            MaxChannels = channels;
            MaxEndpoints = endpoints;
            MaxWaiters = waiters;
            _activeWaiterMaskWords = maskWords;
            _maxTimedCpuPlusOne = 1u;
            for (uint c = 0u; c < (uint)TicklessPolicy.MaxCpus; c++)
            {
                CpuTimedWaitState* cs = GetCpuTimedStatePtr(c);
                cs->EarliestDeadlineTsc = TicklessPolicy.NoDeadline;
                cs->TimedHeadThreadId = 0u;
                cs->TimedTailThreadId = 0u;
                cs->TimedCount = 0u;
            }
            _allocatedEpoch = epoch;
        }

        /// <summary>Allocates the next non-zero monotonic endpoint generation counter.</summary>
        /// <returns>Fresh non-zero endpoint generation.</returns>
        private static uint NextEndpointGenerationLocked()
        {
            uint gen = _nextEndpointGeneration;
            _nextEndpointGeneration = gen == 0xFFFF_FFFFu ? 1u : (gen + 1u);
            if (gen == 0u)
            {
                gen = _nextEndpointGeneration;
                _nextEndpointGeneration = gen == 0xFFFF_FFFFu ? 1u : (gen + 1u);
            }
            return gen;
        }

        /// <summary>Reports whether all 512 64-bit entries of a 4 KB endpoint directory page are zero.</summary>
        /// <param name="entries">Pointer to the 512 directory entries.</param>
        /// <returns>True when every entry is zero.</returns>
        private static bool IsEndpointDirEmpty(ulong* entries)
        {
            for (int i = 0; i < 512; i++)
            {
                if (entries[i] != 0UL)
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Reclaims a demand-paged endpoint chunk whose 32 slots are inactive and frees its parent directory page if empty.</summary>
        /// <param name="endpointId">One-based endpoint identifier inside the candidate chunk.</param>
        private static void ReclaimEmptyEndpointChunkLocked(uint endpointId)
        {
            if (endpointId == 0u || endpointId > (uint)MaxEndpoints)
            {
                return;
            }
            uint chunkIdx = (endpointId - 1u) >> 5;
            uint dirIdx = chunkIdx >> 9;
            if (dirIdx >= (uint)MaxEndpointDirs)
            {
                return;
            }
            ulong dirPhys = _endpointDirs.DirPhys[dirIdx];
            if (dirPhys == 0UL)
            {
                return;
            }
            ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
            uint dirSlot = chunkIdx & 511u;
            ulong chunkPhys = dir[dirSlot];
            if (chunkPhys == 0UL)
            {
                return;
            }
            ChannelEndpoint* chunk = (ChannelEndpoint*)PhysicalAllocator.PhysToVirt(chunkPhys);
            for (int s = 0; s < EndpointsPerChunk; s++)
            {
                if (chunk[s].Active != 0u || chunk[s].CloseWorklistQueued != 0u)
                {
                    return;
                }
            }
            dir[dirSlot] = 0UL;
            PhysicalAllocator.FreeFrame4K(chunkPhys);
            if (TableFrameCount > 0UL)
            {
                TableFrameCount--;
            }
            if (IsEndpointDirEmpty(dir))
            {
                _endpointDirs.DirPhys[dirIdx] = 0UL;
                PhysicalAllocator.FreeFrame4K(dirPhys);
                if (TableFrameCount > 0UL)
                {
                    TableFrameCount--;
                }
            }
        }

        /// <summary>Walks every live demand-paged endpoint directory and chunk frame, marking each unique in <see cref="Audit.KernelAudit"/>.</summary>
        /// <param name="seenWords">Audit uniqueness bitmap words.</param>
        /// <param name="freeWords">Physical allocator free bitmap words.</param>
        /// <param name="usedWords">Active word count in the bitmaps.</param>
        /// <param name="violations">Violation counter incremented on overlap or invalid address.</param>
        /// <returns>Exact count of live 4 KB directory and chunk pages visited.</returns>
        internal static ulong WalkTableUniqueFrames(
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            ulong count = 0UL;
            for (int d = 0; d < MaxEndpointDirs; d++)
            {
                ulong dirPhys = _endpointDirs.DirPhys[d];
                if (dirPhys == 0UL)
                {
                    continue;
                }
                MarkAuditFrameUnique(dirPhys, seenWords, freeWords, usedWords, ref violations);
                count++;
                ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
                for (int c = 0; c < ChunksPerDir; c++)
                {
                    ulong chunkPhys = dir[c];
                    if (chunkPhys == 0UL)
                    {
                        continue;
                    }
                    MarkAuditFrameUnique(chunkPhys, seenWords, freeWords, usedWords, ref violations);
                    count++;
                }
            }
            return count;
        }

        /// <summary>Marks one 4 KB metadata frame unique inside the audit seen bitmap.</summary>
        /// <param name="phys">4 KB-aligned physical address.</param>
        /// <param name="seenWords">Audit uniqueness bitmap words.</param>
        /// <param name="freeWords">Physical allocator free bitmap words.</param>
        /// <param name="usedWords">Active word count in the bitmaps.</param>
        /// <param name="violations">Violation counter incremented on invalid address or overlap.</param>
        private static void MarkAuditFrameUnique(
            ulong phys,
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            if (!PhysicalAllocator.TryPhysToCompactBit(phys, out ulong bitIdx))
            {
                violations++;
                return;
            }
            int wordIdx = (int)(bitIdx >> 6);
            if (wordIdx >= usedWords)
            {
                violations++;
                return;
            }
            ulong bit = 1UL << (int)(bitIdx & 63UL);
            if ((freeWords[wordIdx] & bit) != 0UL || (seenWords[wordIdx] & bit) != 0UL)
            {
                violations++;
                return;
            }
            seenWords[wordIdx] |= bit;
        }

        /// <summary>Ensures ChannelStore tables are carved before FutexStore accesses wait slots.</summary>
        internal static void EnsureInitializedForFutex()
        {
            EnsureInitialized();
        }

        /// <summary>Returns a pointer to the per-CPU timed wait state header for <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the <see cref="CpuTimedWaitState"/> entry.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static CpuTimedWaitState* GetCpuTimedStatePtr(uint cpuId)
        {
            return ((CpuTimedWaitState*)PhysicalAllocator.PhysToVirt(_cpuTimedStatesPhys)) + cpuId;
        }

        /// <summary>Returns a pointer to the <see cref="WaitSlot"/> for <paramref name="threadId"/> for use by <see cref="FutexStore"/> under TaskLock.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <returns>Pointer to the thread's wait slot.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static WaitSlot* GetWaitSlotForFutexLocked(uint threadId)
        {
            return GetWaitSlotPtr(threadId);
        }

        /// <summary>Returns a pointer to the endpoint descriptor for one-based <paramref name="endpointId"/>, or null when unallocated or out of range.</summary>
        /// <param name="endpointId">One-based endpoint identifier (1 to <see cref="MaxEndpoints"/>).</param>
        /// <returns>Pointer to the <see cref="ChannelEndpoint"/> slot, or null if its chunk is not allocated.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ChannelEndpoint* GetEndpointPtr(uint endpointId)
        {
            if (endpointId == 0u || endpointId > (uint)MaxEndpoints)
            {
                return null;
            }
            uint zeroBased = endpointId - 1u;
            uint chunkIdx = zeroBased >> 5;
            uint dirIdx = chunkIdx >> 9;
            if (dirIdx >= (uint)MaxEndpointDirs)
            {
                return null;
            }
            ulong dirPhys = _endpointDirs.DirPhys[dirIdx];
            if (dirPhys == 0UL)
            {
                return null;
            }
            ulong chunkPhys = ((ulong*)PhysicalAllocator.PhysToVirt(dirPhys))[chunkIdx & 511u];
            if (chunkPhys == 0UL)
            {
                return null;
            }
            return ((ChannelEndpoint*)PhysicalAllocator.PhysToVirt(chunkPhys)) + (zeroBased & 31u);
        }

        /// <summary>Returns the one-based peer endpoint identifier opposite <paramref name="endpointId"/>.</summary>
        /// <param name="endpointId">One-based endpoint identifier.</param>
        /// <returns>One-based peer endpoint identifier.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static uint GetPeerEndpointId(uint endpointId)
        {
            return (((endpointId - 1u) ^ 1u) + 1u);
        }

        /// <summary>Returns a pointer to the wait registration slot for one-based <paramref name="threadId"/>.</summary>
        /// <param name="threadId">One-based thread identifier (1 to <see cref="MaxWaiters"/>).</param>
        /// <returns>Pointer to the <see cref="WaitSlot"/> entry.</returns>
        private static WaitSlot* GetWaitSlotPtr(uint threadId)
        {
            return ((WaitSlot*)PhysicalAllocator.PhysToVirt(_waitersPhys)) + (threadId - 1u);
        }

        /// <summary>Returns a pointer to the dynamic active waiter bitmask words.</summary>
        /// <returns>Pointer to <see cref="_activeWaiterMaskWords"/> 64-bit words.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static ulong* GetWaiterMaskWords()
        {
            return (ulong*)PhysicalAllocator.PhysToVirt(_activeWaiterMaskPhys);
        }

        /// <summary>Links a timed <see cref="WaitSlot"/> into its owning CPU deadline list while holding TaskLock.</summary>
        /// <param name="ws">Active wait slot carrying a finite <see cref="WaitSlot.DeadlineTsc"/>.</param>
        private static void LinkTimedWaitSlotLocked(WaitSlot* ws)
        {
            if (ws->DeadlineTsc == TicklessPolicy.NoDeadline || _cpuTimedStatesPhys == 0UL)
            {
                return;
            }
            uint cpu = ws->WaiterCpuId < (uint)TicklessPolicy.MaxCpus ? ws->WaiterCpuId : 0u;
            if (cpu + 1u > _maxTimedCpuPlusOne)
            {
                _maxTimedCpuPlusOne = cpu + 1u;
            }
            CpuTimedWaitState* cs = GetCpuTimedStatePtr(cpu);
            uint tid = ws->ThreadId;
            ws->TimedPrevThreadId = cs->TimedTailThreadId;
            ws->TimedNextThreadId = 0u;
            if (cs->TimedTailThreadId != 0u)
            {
                GetWaitSlotPtr(cs->TimedTailThreadId)->TimedNextThreadId = tid;
            }
            else
            {
                cs->TimedHeadThreadId = tid;
            }
            cs->TimedTailThreadId = tid;
            ws->TimedCpuPlusOne = cpu + 1u;
            KernelPlatform.AtomicStoreReleaseU32(&cs->TimedCount, cs->TimedCount + 1u);
            ulong curEarliest = KernelPlatform.AtomicLoadAcquireU64(&cs->EarliestDeadlineTsc);
            if (ws->DeadlineTsc < curEarliest)
            {
                KernelPlatform.AtomicStoreReleaseU64(&cs->EarliestDeadlineTsc, ws->DeadlineTsc);
            }
        }

        /// <summary>Unlinks a timed <see cref="WaitSlot"/> from its owning CPU deadline list in O(1) while holding TaskLock.</summary>
        /// <param name="ws">Wait slot currently linked into a per-CPU timed list.</param>
        /// <param name="recomputeEarliest">True to recompute the CPU earliest deadline immediately.</param>
        private static void UnlinkTimedWaitSlotLocked(WaitSlot* ws, bool recomputeEarliest)
        {
            uint cpuPlusOne = ws->TimedCpuPlusOne;
            if (cpuPlusOne == 0u || _cpuTimedStatesPhys == 0UL || cpuPlusOne > (uint)TicklessPolicy.MaxCpus)
            {
                return;
            }
            uint cpu = cpuPlusOne - 1u;
            CpuTimedWaitState* cs = GetCpuTimedStatePtr(cpu);
            uint prev = ws->TimedPrevThreadId;
            uint next = ws->TimedNextThreadId;
            if (prev != 0u)
            {
                GetWaitSlotPtr(prev)->TimedNextThreadId = next;
            }
            else
            {
                cs->TimedHeadThreadId = next;
            }
            if (next != 0u)
            {
                GetWaitSlotPtr(next)->TimedPrevThreadId = prev;
            }
            else
            {
                cs->TimedTailThreadId = prev;
            }
            ws->TimedPrevThreadId = 0u;
            ws->TimedNextThreadId = 0u;
            ws->TimedCpuPlusOne = 0u;
            uint newCount = cs->TimedCount > 0u ? (cs->TimedCount - 1u) : 0u;
            KernelPlatform.AtomicStoreReleaseU32(&cs->TimedCount, newCount);
            if (newCount == 0u)
            {
                KernelPlatform.AtomicStoreReleaseU64(&cs->EarliestDeadlineTsc, TicklessPolicy.NoDeadline);
            }
            else if (recomputeEarliest)
            {
                ulong minDl = TicklessPolicy.NoDeadline;
                uint cur = cs->TimedHeadThreadId;
                while (cur != 0u)
                {
                    WaitSlot* node = GetWaitSlotPtr(cur);
                    if (node->DeadlineTsc < minDl)
                    {
                        minDl = node->DeadlineTsc;
                    }
                    cur = node->TimedNextThreadId;
                }
                KernelPlatform.AtomicStoreReleaseU64(&cs->EarliestDeadlineTsc, minDl);
            }
        }

        /// <summary>Activates a futex <see cref="WaitSlot"/> in the global waiter mask and its owning per-CPU timed list while holding TaskLock.</summary>
        /// <param name="ws">Initialized active futex wait slot.</param>
        internal static void ActivateFutexWaitSlotLocked(WaitSlot* ws)
        {
            uint tid = ws->ThreadId;
            ulong* mask = GetWaiterMaskWords();
            mask[(int)((tid - 1u) >> 6)] |= 1UL << ((int)(tid - 1u) & 63);
            uint* cnt = (uint*)Unsafe.AsPointer(ref _activeWaiterCount);
            KernelPlatform.AtomicFetchAddU32(cnt, 1u);
            LinkTimedWaitSlotLocked(ws);
        }

        /// <summary>Deactivates a wait slot on behalf of <see cref="FutexStore"/> while holding TaskLock.</summary>
        /// <param name="ws">Wait slot to deactivate.</param>
        internal static void DeactivateWaitSlotForFutexLocked(WaitSlot* ws)
        {
            DeactivateWaitSlotLocked(ws);
        }

        /// <summary>Deactivates <paramref name="ws"/> if currently active, unlinking endpoint, timer, and futex registrations.</summary>
        /// <param name="ws">Wait slot pointer to deactivate.</param>
        private static void DeactivateWaitSlotLocked(WaitSlot* ws)
        {
            DeactivateWaitSlotLocked(ws, recomputeTimedEarliest: true);
        }

        /// <summary>Deactivates <paramref name="ws"/> if currently active with optional deferred per-CPU deadline recomputation.</summary>
        /// <param name="ws">Wait slot pointer to deactivate.</param>
        /// <param name="recomputeTimedEarliest">True to recompute the owning CPU earliest deadline immediately.</param>
        private static void DeactivateWaitSlotLocked(WaitSlot* ws, bool recomputeTimedEarliest)
        {
            if (ws->Active != 0)
            {
                if (ws->TimedCpuPlusOne != 0u)
                {
                    UnlinkTimedWaitSlotLocked(ws, recomputeTimedEarliest);
                }
                if (ws->FutexBucketPlusOne != 0u)
                {
                    FutexStore.UnlinkWaitSlotLocked(ws);
                }
                uint hCount = ws->HandleCount;
                for (uint i = 0; i < hCount; i++)
                {
                    if ((ObjectKind)ws->Kinds[i] == ObjectKind.Channel)
                    {
                        uint epId = ws->ObjectIds[i];
                        if (epId >= 1u && epId <= MaxEndpoints)
                        {
                            ChannelEndpoint* ep = GetEndpointPtr(epId);
                            if (ep != null && ep->WaiterRefCount > 0u)
                            {
                                ep->WaiterRefCount--;
                            }
                        }
                    }
                }
                uint tid = ws->ThreadId;
                if (tid >= 1u && tid <= (uint)MaxWaiters)
                {
                    ulong* mask = GetWaiterMaskWords();
                    mask[(int)((tid - 1u) >> 6)] &= ~(1UL << ((int)(tid - 1u) & 63));
                }
                ws->Active = 0;
                if (_activeWaiterCount > 0u)
                {
                    uint* cnt = (uint*)Unsafe.AsPointer(ref _activeWaiterCount);
                    _ = KernelPlatform.AtomicFetchAddU32(cnt, 0xFFFF_FFFFu);
                }
            }
        }

        /// <summary>Zeroes all channel endpoint and thread wait-slot tables.</summary>
        internal static void Reset()
        {
            EnsureInitialized();
            _nextFreeChannelPair = 0u;
            _maxTimedCpuPlusOne = 1u;
            fixed (uint* cnt = &_activeWaiterCount)
            {
                KernelPlatform.AtomicStoreReleaseU32(cnt, 0u);
            }
            for (uint c = 0u; c < (uint)TicklessPolicy.MaxCpus; c++)
            {
                CpuTimedWaitState* cs = GetCpuTimedStatePtr(c);
                KernelPlatform.AtomicStoreReleaseU64(&cs->EarliestDeadlineTsc, TicklessPolicy.NoDeadline);
                cs->TimedHeadThreadId = 0u;
                cs->TimedTailThreadId = 0u;
                KernelPlatform.AtomicStoreReleaseU32(&cs->TimedCount, 0u);
            }
            ulong* mask = GetWaiterMaskWords();
            for (int w = 0; w < _activeWaiterMaskWords; w++)
            {
                mask[w] = 0UL;
            }
            for (int d = 0; d < MaxEndpointDirs; d++)
            {
                ulong dirPhys = _endpointDirs.DirPhys[d];
                if (dirPhys == 0UL)
                {
                    continue;
                }
                ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
                for (int c = 0; c < ChunksPerDir; c++)
                {
                    ulong chunkPhys = dir[c];
                    if (chunkPhys != 0UL)
                    {
                        dir[c] = 0UL;
                        PhysicalAllocator.FreeFrame4K(chunkPhys);
                    }
                }
                _endpointDirs.DirPhys[d] = 0UL;
                PhysicalAllocator.FreeFrame4K(dirPhys);
            }
            TableFrameCount = 0UL;
            _nextEndpointGeneration = 1u;
            ulong* wWordsPtr = (ulong*)PhysicalAllocator.PhysToVirt(_waitersPhys);
            int wWords = (MaxWaiters * sizeof(WaitSlot)) / 8;
            for (int i = 0; i < wWords; i++)
            {
                wWordsPtr[i] = 0UL;
            }
            FutexStore.Reset();
            EventPortStore.Reset();
        }

        /// <summary>Allocates one channel pair bound to <paramref name="vmoId"/> and inserts handles into <paramref name="taskA"/> and <paramref name="taskB"/>.</summary>
        /// <param name="taskA">Task receiving endpoint A.</param>
        /// <param name="taskB">Task receiving endpoint B.</param>
        /// <param name="vmoId">Validated active ring VMO identifier.</param>
        /// <param name="capacityPow2">Validated power-of-two ring capacity.</param>
        /// <param name="endpointA">Receives endpoint A handle.</param>
        /// <param name="endpointB">Receives endpoint B handle.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or <see cref="KernelStatus.OutOfMemory"/>.</returns>
        private static KernelStatus AllocateChannelPairLocked(
            TaskControlBlock* taskA,
            TaskControlBlock* taskB,
            uint vmoId,
            uint capacityPow2,
            out ulong endpointA,
            out ulong endpointB)
        {
            endpointA = 0;
            endpointB = 0;

            int freePair = -1;
            int maxChunks = MaxEndpoints >> 5;
            uint startChunk = (_nextFreeChannelPair >> 4) & (uint)(maxChunks - 1);
            for (int step = 0; step < maxChunks && freePair < 0; step++)
            {
                int chunkIdx = (int)((startChunk + (uint)step) & (uint)(maxChunks - 1));
                int dirIdx = chunkIdx >> 9;
                ulong dirPhys = _endpointDirs.DirPhys[dirIdx];
                if (dirPhys == 0UL)
                {
                    continue;
                }
                ulong chunkPhys = ((ulong*)PhysicalAllocator.PhysToVirt(dirPhys))[chunkIdx & 511];
                if (chunkPhys == 0UL)
                {
                    continue;
                }
                ChannelEndpoint* chunk = (ChannelEndpoint*)PhysicalAllocator.PhysToVirt(chunkPhys);
                for (int p = 0; p < (EndpointsPerChunk / 2); p++)
                {
                    if (chunk[p * 2].Active == 0u && chunk[p * 2 + 1].Active == 0u)
                    {
                        freePair = (chunkIdx << 4) | p;
                        _nextFreeChannelPair = (uint)((freePair + 1) & (MaxChannels - 1));
                        break;
                    }
                }
            }
            if (freePair < 0)
            {
                bool allowEmergency = taskA->IsRootTask != 0u || taskB->IsRootTask != 0u;
                for (int chunkIdx = 0; chunkIdx < maxChunks; chunkIdx++)
                {
                    int dirIdx = chunkIdx >> 9;
                    int dirSlot = chunkIdx & 511;
                    ulong dirPhys = _endpointDirs.DirPhys[dirIdx];
                    ulong chunkPhys = dirPhys != 0UL ? ((ulong*)PhysicalAllocator.PhysToVirt(dirPhys))[dirSlot] : 0UL;
                    if (chunkPhys != 0UL)
                    {
                        continue;
                    }
                    ulong metaNeeded = dirPhys == 0UL ? 2UL : 1UL;
                    if (!allowEmergency && !PhysicalAllocator.HasUnprivilegedHeadroom(metaNeeded))
                    {
                        return KernelStatus.OutOfMemory;
                    }
                    if (dirPhys == 0UL)
                    {
                        dirPhys = PhysicalAllocator.AllocZeroFrame4K();
                        if (dirPhys == 0UL)
                        {
                            return KernelStatus.OutOfMemory;
                        }
                        _endpointDirs.DirPhys[dirIdx] = dirPhys;
                        TableFrameCount++;
                    }
                    chunkPhys = PhysicalAllocator.AllocZeroFrame4K();
                    if (chunkPhys == 0UL)
                    {
                        if (IsEndpointDirEmpty((ulong*)PhysicalAllocator.PhysToVirt(dirPhys)))
                        {
                            _endpointDirs.DirPhys[dirIdx] = 0UL;
                            PhysicalAllocator.FreeFrame4K(dirPhys);
                            TableFrameCount--;
                        }
                        return KernelStatus.OutOfMemory;
                    }
                    ((ulong*)PhysicalAllocator.PhysToVirt(dirPhys))[dirSlot] = chunkPhys;
                    TableFrameCount++;
                    freePair = chunkIdx << 4;
                    _nextFreeChannelPair = (uint)((freePair + 1) & (MaxChannels - 1));
                    break;
                }
            }
            if (freePair < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            uint epIdA = (uint)(freePair * 2 + 1);
            uint epIdB = (uint)(freePair * 2 + 2);

            if (!TaskManager.TryInsertHandleLocked(taskA, ObjectKind.Channel, RightsMask.AllChannel, epIdA, 0, out ulong handleA, out uint slotA))
            {
                ReclaimEmptyEndpointChunkLocked(epIdA);
                return KernelStatus.OutOfMemory;
            }
            if (!TaskManager.TryInsertHandleLocked(taskB, ObjectKind.Channel, RightsMask.AllChannel, epIdB, 0, out ulong handleB, out uint slotB))
            {
                TaskManager.ClearSlotForLinearMoveLocked(taskA, slotA);
                ReclaimEmptyEndpointChunkLocked(epIdA);
                return KernelStatus.OutOfMemory;
            }

            uint ringVmoGen = VmoStore.GetVmoGenerationLocked(vmoId);
            ChannelEndpoint* epA = GetEndpointPtr(epIdA);
            ChannelEndpoint* epB = GetEndpointPtr(epIdB);
            uint genA = NextEndpointGenerationLocked();
            uint genB = NextEndpointGenerationLocked();

            epA->Active = 1;
            epA->HolderTaskId = taskA->TaskId;
            epA->HolderSlotIndex = slotA;
            epA->RingVmoId = vmoId;
            epA->RingVmoGeneration = ringVmoGen;
            epA->EndpointGeneration = genA;
            epA->CapacityPow2 = capacityPow2;
            epA->SignalPending = 0;
            epA->TransferHead = 0;
            epA->TransferTail = 0;
            epA->TransferCount = 0;
            epA->WaiterRefCount = 0;

            epB->Active = 1;
            epB->HolderTaskId = taskB->TaskId;
            epB->HolderSlotIndex = slotB;
            epB->RingVmoId = vmoId;
            epB->RingVmoGeneration = ringVmoGen;
            epB->EndpointGeneration = genB;
            epB->CapacityPow2 = capacityPow2;
            epB->SignalPending = 0;
            epB->TransferHead = 0;
            epB->TransferTail = 0;
            epB->TransferCount = 0;
            epB->WaiterRefCount = 0;

            endpointA = handleA;
            endpointB = handleB;
            return KernelStatus.Ok;
        }

        /// <summary>Creates a bidirectional IPC channel bound to <paramref name="ringVmoHandle"/> and returns both endpoints (Call 4).</summary>
        /// <param name="caller">Task invoking ChannelCreate.</param>
        /// <param name="ringVmoHandle">Capability handle to a shared VMO with Read, Write, and Map rights.</param>
        /// <param name="capacityPow2">Power-of-two ring slot capacity in [4, 65536].</param>
        /// <param name="endpointA">Receives the packed capability handle for endpoint A.</param>
        /// <param name="endpointB">Receives the packed capability handle for endpoint B.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus CreateChannel(
            TaskControlBlock* caller,
            ulong ringVmoHandle,
            uint capacityPow2,
            out ulong endpointA,
            out ulong endpointB)
        {
            endpointA = 0;
            endpointB = 0;
            if (caller == null || capacityPow2 < MinRingCapacity || capacityPow2 > MaxRingCapacity || (capacityPow2 & (capacityPow2 - 1u)) != 0u)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = CreateChannelLocked(caller, ringVmoHandle, capacityPow2, out endpointA, out endpointB);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Creates a bidirectional IPC channel bound to <paramref name="ringVmoHandle"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="caller">Task invoking ChannelCreate.</param>
        /// <param name="ringVmoHandle">Capability handle to a shared VMO with Read, Write, and Map rights.</param>
        /// <param name="capacityPow2">Power-of-two ring slot capacity in [4, 65536].</param>
        /// <param name="endpointA">Receives the packed capability handle for endpoint A.</param>
        /// <param name="endpointB">Receives the packed capability handle for endpoint B.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus CreateChannelLocked(
            TaskControlBlock* caller,
            ulong ringVmoHandle,
            uint capacityPow2,
            out ulong endpointA,
            out ulong endpointB)
        {
            endpointA = 0;
            endpointB = 0;
            if (caller == null || capacityPow2 < MinRingCapacity || capacityPow2 > MaxRingCapacity || (capacityPow2 & (capacityPow2 - 1u)) != 0u)
            {
                return KernelStatus.InvalidArgument;
            }
            if (!TaskManager.IsTaskAliveLocked(caller))
            {
                return KernelStatus.InvalidHandle;
            }
            if (!TaskManager.TryResolveHandleLocked(caller, ringVmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((vmoSlot->Rights & (RightsMask.Read | RightsMask.Write | RightsMask.Map)) != (RightsMask.Read | RightsMask.Write | RightsMask.Map))
            {
                return KernelStatus.AccessDenied;
            }
            if (!VmoStore.IsVmoActive(vmoSlot->ObjectId))
            {
                return KernelStatus.InvalidHandle;
            }
            return AllocateChannelPairLocked(caller, caller, vmoSlot->ObjectId, capacityPow2, out endpointA, out endpointB);
        }

        /// <summary>Creates a bidirectional IPC channel with endpoint A placed in <paramref name="taskA"/> and endpoint B in <paramref name="taskB"/>.</summary>
        /// <param name="taskA">First task owning <paramref name="ringVmoHandleInA"/> and receiving endpoint A.</param>
        /// <param name="taskB">Second task receiving endpoint B.</param>
        /// <param name="ringVmoHandleInA">Ring VMO capability handle in <paramref name="taskA"/>.</param>
        /// <param name="capacityPow2">Power-of-two ring slot capacity in [4, 65536].</param>
        /// <param name="endpointA">Receives endpoint A capability handle in <paramref name="taskA"/>.</param>
        /// <param name="endpointB">Receives endpoint B capability handle in <paramref name="taskB"/>.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus CreateCrossTaskChannel(
            TaskControlBlock* taskA,
            TaskControlBlock* taskB,
            ulong ringVmoHandleInA,
            uint capacityPow2,
            out ulong endpointA,
            out ulong endpointB)
        {
            endpointA = 0;
            endpointB = 0;
            if (taskA == null || taskB == null || capacityPow2 < MinRingCapacity || capacityPow2 > MaxRingCapacity || (capacityPow2 & (capacityPow2 - 1u)) != 0u)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status;
                if (!TaskManager.IsTaskAliveLocked(taskA) || !TaskManager.IsTaskAliveLocked(taskB))
                {
                    status = KernelStatus.InvalidHandle;
                }
                else if (!TaskManager.TryResolveHandleLocked(taskA, ringVmoHandleInA, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
                {
                    status = KernelStatus.InvalidHandle;
                }
                else if (!VmoStore.IsVmoActive(vmoSlot->ObjectId))
                {
                    status = KernelStatus.InvalidHandle;
                }
                else
                {
                    status = AllocateChannelPairLocked(taskA, taskB, vmoSlot->ObjectId, capacityPow2, out endpointA, out endpointB);
                }
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Gets a value indicating whether at least one thread is currently registered in the wait-set table.</summary>
        internal static bool HasActiveWaiters
        {
            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            get => KernelPlatform.AtomicLoadAcquireU32((uint*)Unsafe.AsPointer(ref _activeWaiterCount)) != 0u;
        }

        /// <summary>Reports lock-free whether <paramref name="cpuId"/> currently has at least one finite-deadline waiter.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>True when <paramref name="cpuId"/> holds at least one active timed waiter.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool HasTimedWaitersOnCpu(uint cpuId)
        {
            if (_cpuTimedStatesPhys == 0UL || cpuId >= (uint)TicklessPolicy.MaxCpus)
            {
                return false;
            }
            return KernelPlatform.AtomicLoadAcquireU32(&GetCpuTimedStatePtr(cpuId)->TimedCount) != 0u;
        }

        /// <summary>Gets a value indicating whether at least one active wait registration on any CPU carries a finite TSC timeout deadline.</summary>
        internal static bool HasTimedWaiters
        {
            get
            {
                if (_cpuTimedStatesPhys == 0UL || !HasActiveWaiters)
                {
                    return false;
                }
                uint limit = _maxTimedCpuPlusOne;
                if (limit > (uint)TicklessPolicy.MaxCpus)
                {
                    limit = (uint)TicklessPolicy.MaxCpus;
                }
                for (uint c = 0u; c < limit; c++)
                {
                    if (KernelPlatform.AtomicLoadAcquireU32(&GetCpuTimedStatePtr(c)->TimedCount) != 0u)
                    {
                        return true;
                    }
                }
                return false;
            }
        }

        /// <summary>Signals the peer endpoint of <paramref name="endpointHandle"/> and wakes matching blocked waiters (Call 5).</summary>
        /// <param name="caller">Task invoking RingSignal.</param>
        /// <param name="endpointHandle">Capability handle to the sender's channel endpoint.</param>
        /// <param name="nowTsc">Current monotonic TSC reading.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus Signal(TaskControlBlock* caller, ulong endpointHandle, ulong nowTsc)
        {
            return Signal(caller, endpointHandle, nowTsc, out _, out _);
        }

        /// <summary>Signals the peer endpoint of <paramref name="endpointHandle"/>, wakes matching blocked waiters, and reports any sole woken peer eligible for bounded direct handoff (Call 5).</summary>
        /// <param name="caller">Task invoking RingSignal.</param>
        /// <param name="endpointHandle">Capability handle to the sender's channel endpoint.</param>
        /// <param name="nowTsc">Current monotonic TSC reading.</param>
        /// <param name="handoffThreadId">Receives the one-based thread identifier of the sole woken peer, or 0 when zero or multiple waiters woke.</param>
        /// <param name="handoffThreadGen">Receives the object generation of <paramref name="handoffThreadId"/>, or 0.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus Signal(
            TaskControlBlock* caller,
            ulong endpointHandle,
            ulong nowTsc,
            out uint handoffThreadId,
            out uint handoffThreadGen)
        {
            handoffThreadId = 0u;
            handoffThreadGen = 0u;
            if (caller == null)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                KernelStatus status = SignalLocked(caller, endpointHandle, nowTsc, out handoffThreadId, out handoffThreadGen);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Signals the peer endpoint without waking waiters when zero threads are blocked on that peer endpoint, returning false only if the peer has active waiters while holding TaskLock.</summary>
        /// <param name="caller">Task invoking RingSignal.</param>
        /// <param name="endpointHandle">Sender channel endpoint handle.</param>
        /// <param name="status">Receives the resulting <see cref="KernelStatus"/> when returning true.</param>
        /// <returns>True when handled completely without waiter wakeups, or false when peer waiters require full dispatch.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryFastRingSignalLocked(TaskControlBlock* caller, ulong endpointHandle, out KernelStatus status)
        {
            status = KernelStatus.Ok;
            if (!TaskManager.IsTaskAliveLocked(caller) ||
                !TaskManager.TryResolveHandleLocked(caller, endpointHandle, ObjectKind.Channel, out CapabilitySlot* epSlot))
            {
                status = KernelStatus.InvalidHandle;
                return true;
            }
            if ((epSlot->Rights & RightsMask.Write) == 0)
            {
                status = KernelStatus.AccessDenied;
                return true;
            }
            uint epId = epSlot->ObjectId;
            if (epId == 0 || epId > MaxEndpoints)
            {
                status = KernelStatus.InvalidHandle;
                return true;
            }
            ChannelEndpoint* ep = GetEndpointPtr(epId);
            if (ep == null || ep->Active == 0)
            {
                status = KernelStatus.InvalidHandle;
                return true;
            }
            uint peerId = GetPeerEndpointId(epId);
            ChannelEndpoint* peer = GetEndpointPtr(peerId);
            if (peer == null || peer->Active == 0)
            {
                status = KernelStatus.PeerClosed;
                return true;
            }
            if (peer->WaiterRefCount != 0u || EventPortStore.HasEndpointBindings(peerId))
            {
                return false;
            }
            peer->SignalPending = 1u;
            return true;
        }

        /// <summary>Evaluates a non-blocking single-channel poll while holding TaskLock without blocking or waking threads.</summary>
        /// <param name="caller">Task invoking WaitSetWait poll.</param>
        /// <param name="endpointHandle">Inline channel endpoint capability handle.</param>
        /// <returns><see cref="KernelStatus.Ok"/> when signaled or inbox non-empty, <see cref="KernelStatus.PeerClosed"/>, <see cref="KernelStatus.TimedOut"/>, or an error code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static KernelStatus PollSingleChannelLocked(TaskControlBlock* caller, ulong endpointHandle)
        {
            if (!TaskManager.IsTaskAliveLocked(caller) ||
                !TaskManager.TryResolveHandleLocked(caller, endpointHandle, ObjectKind.Channel, out CapabilitySlot* fastSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((fastSlot->Rights & RightsMask.Read) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            uint fastEpId = fastSlot->ObjectId;
            if (fastEpId == 0 || fastEpId > MaxEndpoints)
            {
                return KernelStatus.InvalidHandle;
            }
            ChannelEndpoint* fastEp = GetEndpointPtr(fastEpId);
            if (fastEp == null || fastEp->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (fastEp->SignalPending != 0 || fastEp->TransferCount > 0)
            {
                fastEp->SignalPending = 0;
                return KernelStatus.Ok;
            }
            ChannelEndpoint* fastPeer = GetEndpointPtr(GetPeerEndpointId(fastEpId));
            if (fastPeer == null || fastPeer->Active == 0)
            {
                return KernelStatus.PeerClosed;
            }
            return KernelStatus.TimedOut;
        }

        /// <summary>Sets the peer doorbell flag, wakes satisfied waiters, and reports any sole woken peer while holding TaskLock.</summary>
        /// <param name="caller">Task invoking RingSignal.</param>
        /// <param name="endpointHandle">Sender channel endpoint handle.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <param name="handoffThreadId">Receives the sole woken peer thread identifier, or 0.</param>
        /// <param name="handoffThreadGen">Receives the sole woken peer object generation, or 0.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        private static KernelStatus SignalLocked(
            TaskControlBlock* caller,
            ulong endpointHandle,
            ulong nowTsc,
            out uint handoffThreadId,
            out uint handoffThreadGen)
        {
            handoffThreadId = 0u;
            handoffThreadGen = 0u;
            if (!TaskManager.IsTaskAliveLocked(caller) ||
                !TaskManager.TryResolveHandleLocked(caller, endpointHandle, ObjectKind.Channel, out CapabilitySlot* epSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((epSlot->Rights & RightsMask.Write) == 0)
            {
                return KernelStatus.AccessDenied;
            }

            uint epId = epSlot->ObjectId;
            if (epId == 0 || epId > MaxEndpoints)
            {
                return KernelStatus.InvalidHandle;
            }
            ChannelEndpoint* ep = GetEndpointPtr(epId);
            if (ep == null || ep->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }

            uint peerId = GetPeerEndpointId(epId);
            ChannelEndpoint* peer = GetEndpointPtr(peerId);
            if (peer == null || peer->Active == 0)
            {
                return KernelStatus.PeerClosed;
            }

            peer->SignalPending = 1u;
            EventPortStore.NotifyEndpointEventLocked(peerId, PortEvents.Readable, clearSignalIfDelivered: true);
            WakeSatisfiedWaitersLocked(nowTsc, out uint wokenCount, out uint lastWokenTid, out uint lastWokenGen);
            if (wokenCount == 1u && lastWokenTid != 0u && lastWokenGen != 0u)
            {
                handoffThreadId = lastWokenTid;
                handoffThreadGen = lastWokenGen;
            }
            return KernelStatus.Ok;
        }

        /// <summary>Inspects <paramref name="endpointHandle"/> while holding TaskLock to identify the peer endpoint's owning task for canonical shard ordering.</summary>
        /// <param name="caller">Sending task.</param>
        /// <param name="endpointHandle">Sender's channel endpoint handle.</param>
        /// <param name="peerTaskId">Receives the peer task identifier when the channel and peer endpoint are live.</param>
        /// <returns>True when a live peer task identifier was resolved.</returns>
        private static bool TryPeekTransferPeerTaskIdLocked(
            TaskControlBlock* caller,
            ulong endpointHandle,
            out uint peerTaskId)
        {
            peerTaskId = caller->TaskId;
            if (!TaskManager.IsTaskAliveLocked(caller) ||
                !TaskManager.TryResolveHandleLocked(caller, endpointHandle, ObjectKind.Channel, out CapabilitySlot* epSlot))
            {
                return false;
            }
            uint epId = epSlot->ObjectId;
            if (epId == 0u || epId > MaxEndpoints)
            {
                return false;
            }
            ChannelEndpoint* ep = GetEndpointPtr(epId);
            if (ep == null || ep->Active == 0)
            {
                return false;
            }
            ChannelEndpoint* peer = GetEndpointPtr(GetPeerEndpointId(epId));
            if (peer == null || peer->Active == 0 || peer->HolderTaskId == 0u)
            {
                return false;
            }
            peerTaskId = peer->HolderTaskId;
            return true;
        }

        /// <summary>Executes an atomic linear capability move (when <paramref name="handleToMove"/> is non-zero) or dequeues a received handle (when zero) (Call 6).</summary>
        /// <param name="caller">Task invoking HandleTransfer.</param>
        /// <param name="endpointHandle">Channel endpoint used for send or receive.</param>
        /// <param name="handleToMove">Capability handle to move linearly to the peer task, or 0 to dequeue the next received handle.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <param name="outToken">Receives the destination slot index on send, or the packed 64-bit capability handle on receive.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus TransferHandle(
            TaskControlBlock* caller,
            ulong endpointHandle,
            ulong handleToMove,
            ulong nowTsc,
            out ulong outToken)
        {
            outToken = 0;
            if (caller == null)
            {
                return KernelStatus.InvalidArgument;
            }

            ShardedLockTable.EnterTransferReadGuard();
            KernelStatus status = KernelStatus.InvalidHandle;
            uint targetTaskId = caller->TaskId;
            if (handleToMove != 0UL)
            {
                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                {
                    SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    if (TryPeekTransferPeerTaskIdLocked(caller, endpointHandle, out uint peekedTaskId))
                    {
                        targetTaskId = peekedTaskId;
                    }
                    IrqSpinLock.Release(tlk, tTok);
                }
            }

            for (int attempt = 0; attempt < 4; attempt++)
            {
                ShardedPairToken shardTok = ShardedLockTable.AcquireTaskPair(caller->TaskId, targetTaskId);
                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                {
                    SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    if (handleToMove == 0UL)
                    {
                        status = ReceiveTransferredHandleLocked(caller, endpointHandle, out outToken);
                        IrqSpinLock.Release(tlk, tTok);
                        ShardedLockTable.ReleaseTaskPair(shardTok);
                        break;
                    }
                    if (TryPeekTransferPeerTaskIdLocked(caller, endpointHandle, out uint currentPeerTaskId) &&
                        currentPeerTaskId != targetTaskId &&
                        attempt < 3)
                    {
                        targetTaskId = currentPeerTaskId;
                        IrqSpinLock.Release(tlk, tTok);
                        ShardedLockTable.ReleaseTaskPair(shardTok);
                        continue;
                    }
                    status = SendLinearHandleMoveLocked(caller, endpointHandle, handleToMove, nowTsc, out outToken);
                    IrqSpinLock.Release(tlk, tTok);
                }
                ShardedLockTable.ReleaseTaskPair(shardTok);
                break;
            }

            ShardedLockTable.ExitTransferReadGuard();
            return status;
        }

        /// <summary>Dequeues the oldest transferred capability handle from <paramref name="endpointHandle"/> while holding TaskLock.</summary>
        /// <param name="caller">Receiving task.</param>
        /// <param name="endpointHandle">Receiver's channel endpoint handle.</param>
        /// <param name="outHandle">Receives the packed 64-bit handle already populated in <paramref name="caller"/>, or 0 on error or revocation.</param>
        /// <returns><see cref="KernelStatus.Ok"/>, <see cref="KernelStatus.Revoked"/> if the head entry was revoked before receipt, <see cref="KernelStatus.TimedOut"/> when empty with live peer, <see cref="KernelStatus.PeerClosed"/> when empty with closed peer, or an error code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static KernelStatus ReceiveTransferredHandleLocked(
            TaskControlBlock* caller,
            ulong endpointHandle,
            out ulong outHandle)
        {
            outHandle = 0;
            if (!TaskManager.IsTaskAliveLocked(caller) ||
                !TaskManager.TryResolveHandleLocked(caller, endpointHandle, ObjectKind.Channel, out CapabilitySlot* epSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((epSlot->Rights & RightsMask.Read) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            uint epId = epSlot->ObjectId;
            if (epId == 0 || epId > MaxEndpoints)
            {
                return KernelStatus.InvalidHandle;
            }
            ChannelEndpoint* ep = GetEndpointPtr(epId);
            if (ep == null || ep->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (ep->TransferCount == 0)
            {
                ChannelEndpoint* peer = GetEndpointPtr(GetPeerEndpointId(epId));
                return (peer == null || peer->Active == 0) ? KernelStatus.PeerClosed : KernelStatus.TimedOut;
            }

            ulong candidate = ep->TransferHandles[ep->TransferHead];
            ep->TransferHandles[ep->TransferHead] = 0;
            ep->TransferHead = (ep->TransferHead + 1u) & (MaxTransferInbox - 1u);
            ep->TransferCount--;
            if (!CapabilityTableOps.TryResolveInFlightSlot(
                &caller->Handles,
                candidate,
                out CapabilitySlot* recvSlot))
            {
                outHandle = 0;
                return KernelStatus.Revoked;
            }
            recvSlot->InFlightInbox = 0;
            outHandle = candidate;
            return KernelStatus.Ok;
        }

        /// <summary>Reports whether <paramref name="threadId"/> currently holds an active single-channel wait registration on <paramref name="endpointId"/>.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <param name="endpointId">Expected one-based channel endpoint identifier.</param>
        /// <returns>True when the thread is actively registered in WaitSetWait on <paramref name="endpointId"/>.</returns>
        internal static bool IsWaitSlotActiveOnEndpoint(uint threadId, uint endpointId)
        {
            if (threadId == 0u || threadId > MaxWaiters || endpointId == 0u || endpointId > MaxEndpoints)
            {
                return false;
            }
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                WaitSlot* ws = GetWaitSlotPtr(threadId);
                bool active = ws->Active != 0u &&
                              ws->ThreadId == threadId &&
                              ws->HandleCount == 1u &&
                              ws->Kinds[0] == (byte)ObjectKind.Channel &&
                              ws->ObjectIds[0] == endpointId;
                IrqSpinLock.Release(tlk, tTok);
                return active;
            }
        }

        /// <summary>Locates an active wait registration owned by <paramref name="ownerTaskId"/> matching <paramref name="expectedHandleCount"/> and <paramref name="expectedMode"/>.</summary>
        /// <param name="ownerTaskId">One-based task identifier owning the blocked thread.</param>
        /// <param name="expectedHandleCount">Expected number of wait handles registered in the wait slot.</param>
        /// <param name="expectedMode">Expected <see cref="WaitMode"/>.</param>
        /// <param name="waiterThreadId">Receives the one-based identifier of the matching blocked thread, or 0.</param>
        /// <returns>True when a matching active wait registration exists.</returns>
        internal static bool FindActiveWaitSlotForTask(
            uint ownerTaskId,
            uint expectedHandleCount,
            WaitMode expectedMode,
            out uint waiterThreadId)
        {
            waiterThreadId = 0u;
            if (ownerTaskId == 0u)
            {
                return false;
            }
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                for (uint t = 1u; t <= MaxWaiters; t++)
                {
                    WaitSlot* ws = GetWaitSlotPtr(t);
                    if (ws->Active != 0u &&
                        ws->OwnerTaskId == ownerTaskId &&
                        ws->HandleCount == expectedHandleCount &&
                        ws->Mode == expectedMode)
                    {
                        waiterThreadId = ws->ThreadId;
                        IrqSpinLock.Release(tlk, tTok);
                        return true;
                    }
                }
                IrqSpinLock.Release(tlk, tTok);
                return false;
            }
        }

        /// <summary>Reports whether <paramref name="threadId"/> currently holds any active <see cref="WaitSlot"/> registration.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <returns>True when the thread is actively registered in a blocking WaitSetWait.</returns>
        internal static bool IsWaitSlotActiveForThread(uint threadId)
        {
            if (threadId == 0u || threadId > MaxWaiters)
            {
                return false;
            }
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                WaitSlot* ws = GetWaitSlotPtr(threadId);
                bool active = ws->Active != 0u && ws->ThreadId == threadId;
                IrqSpinLock.Release(tlk, tTok);
                return active;
            }
        }

        /// <summary>Wakes any blocked thread in <paramref name="ownerTaskId"/> waiting on a transferred channel or IRQ event with <see cref="KernelStatus.InvalidHandle"/>.</summary>
        /// <param name="ownerTaskId">Task that just transferred ownership of the object away.</param>
        /// <param name="kind">Transferred object kind (Channel or IrqEvent).</param>
        /// <param name="movedObjectId">One-based object identifier transferred away.</param>
        private static void CancelTaskObjectWaitsLocked(uint ownerTaskId, ObjectKind kind, uint movedObjectId)
        {
            if (_activeWaiterCount == 0u)
            {
                return;
            }
            for (uint t = 1u; t <= MaxWaiters; t++)
            {
                WaitSlot* ws = GetWaitSlotPtr(t);
                if (ws->Active == 0 || ws->OwnerTaskId != ownerTaskId)
                {
                    continue;
                }
                for (uint i = 0; i < ws->HandleCount; i++)
                {
                    if ((ObjectKind)ws->Kinds[i] == kind && ws->ObjectIds[i] == movedObjectId)
                    {
                        uint tid = ws->ThreadId;
                        uint cpu = ws->WaiterCpuId;
                        DeactivateWaitSlotLocked(ws);
                        TaskManager.DeliverWaitWakeup(tid, cpu, KernelStatus.InvalidHandle, i);
                        break;
                    }
                }
            }
        }

        /// <summary>Atomically moves <paramref name="handleToMove"/> from <paramref name="caller"/> into the peer endpoint's owning task while holding TaskLock.</summary>
        /// <param name="caller">Sending task.</param>
        /// <param name="endpointHandle">Sender's channel endpoint handle.</param>
        /// <param name="handleToMove">Capability handle to move linearly.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <param name="outSlotToken">Receives the receiver capability slot index populated by the atomic move.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus SendLinearHandleMoveLocked(
            TaskControlBlock* caller,
            ulong endpointHandle,
            ulong handleToMove,
            ulong nowTsc,
            out ulong outSlotToken)
        {
            return SendLinearHandleMoveCoreLocked(caller, endpointHandle, handleToMove, nowTsc, fastNoWake: false, out outSlotToken, out _);
        }

        /// <summary>Executes Call 6 linear handle transfer on the fast path while holding TaskLock, deferring to full dispatch only when peer or moved-object waiters require wakeup.</summary>
        /// <param name="caller">Sending task.</param>
        /// <param name="endpointHandle">Sender's channel endpoint handle.</param>
        /// <param name="handleToMove">Capability handle to move linearly.</param>
        /// <param name="status">Receives the resulting <see cref="KernelStatus"/> when returning true.</param>
        /// <param name="outSlotToken">Receives the receiver capability slot index on success.</param>
        /// <returns>True when handled completely without waiter wakeups, or false when full dispatch is required.</returns>
        internal static bool TryFastSendLinearHandleMoveLocked(
            TaskControlBlock* caller,
            ulong endpointHandle,
            ulong handleToMove,
            out KernelStatus status,
            out ulong outSlotToken)
        {
            status = SendLinearHandleMoveCoreLocked(caller, endpointHandle, handleToMove, 0UL, fastNoWake: true, out outSlotToken, out bool deferredToSlow);
            return !deferredToSlow;
        }

        /// <summary>Core implementation of Call 6 linear handle transfer shared between fast-path and slow-path dispatch while holding TaskLock.</summary>
        /// <param name="caller">Sending task.</param>
        /// <param name="endpointHandle">Sender's channel endpoint handle.</param>
        /// <param name="handleToMove">Capability handle to move linearly.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <param name="fastNoWake">True to defer before mutation when waiters must be woken or cancelled.</param>
        /// <param name="outSlotToken">Receives the receiver capability slot index populated by the atomic move.</param>
        /// <param name="deferredToSlow">Receives true when <paramref name="fastNoWake"/> deferred to slow-path dispatch without mutating state.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        private static KernelStatus SendLinearHandleMoveCoreLocked(
            TaskControlBlock* caller,
            ulong endpointHandle,
            ulong handleToMove,
            ulong nowTsc,
            bool fastNoWake,
            out ulong outSlotToken,
            out bool deferredToSlow)
        {
            outSlotToken = 0;
            deferredToSlow = false;
            if (!TaskManager.IsTaskAliveLocked(caller) ||
                !TaskManager.TryResolveHandleLocked(caller, endpointHandle, ObjectKind.Channel, out CapabilitySlot* epSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            RightsMask reqChan = RightsMask.Write | RightsMask.Transfer;
            if ((epSlot->Rights & reqChan) != reqChan)
            {
                return KernelStatus.AccessDenied;
            }

            uint epId = epSlot->ObjectId;
            if (epId == 0 || epId > MaxEndpoints)
            {
                return KernelStatus.InvalidHandle;
            }
            ChannelEndpoint* ep = GetEndpointPtr(epId);
            if (ep == null || ep->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }

            uint peerId = GetPeerEndpointId(epId);
            ChannelEndpoint* peer = GetEndpointPtr(peerId);
            if (peer == null || peer->Active == 0)
            {
                return KernelStatus.PeerClosed;
            }
            if (peer->TransferCount >= MaxTransferInbox)
            {
                return KernelStatus.Busy;
            }
            if (fastNoWake && (peer->WaiterRefCount != 0u || EventPortStore.HasEndpointBindings(peerId)))
            {
                deferredToSlow = true;
                return KernelStatus.Ok;
            }

            TaskControlBlock* receiverTask = TaskManager.GetTaskById(peer->HolderTaskId);
            if (receiverTask == null ||
                receiverTask->State == TaskState.Free ||
                receiverTask->State == TaskState.Killed ||
                receiverTask->State == TaskState.Stopping ||
                receiverTask->State == TaskState.Frozen)
            {
                return KernelStatus.PeerClosed;
            }

            uint moveSlotIdx = HandleCodec.GetSlotIndex(handleToMove);
            if (moveSlotIdx >= (uint)TaskManager.MaxHandlesPerTask || moveSlotIdx == HandleCodec.GetSlotIndex(endpointHandle))
            {
                return KernelStatus.InvalidHandle;
            }
            CapabilitySlot* moveSlot = TaskManager.TryGetHandleSlotLocked(caller, moveSlotIdx);
            if (moveSlot == null ||
                moveSlot->Kind == ObjectKind.None ||
                moveSlot->InFlightInbox != 0 ||
                moveSlot->Kind != HandleCodec.GetKind(handleToMove) ||
                moveSlot->Generation != HandleCodec.GetGeneration(handleToMove) ||
                moveSlot->Rights != HandleCodec.GetRights(handleToMove))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((moveSlot->Rights & RightsMask.Transfer) == 0)
            {
                return KernelStatus.AccessDenied;
            }

            ObjectKind movedKind = moveSlot->Kind;
            RightsMask movedRights = moveSlot->Rights;
            uint movedObjId = moveSlot->ObjectId;
            uint movedTargetGen = moveSlot->TargetGeneration;
            byte movedIsDerived = moveSlot->IsDerivedGrant;
            if (fastNoWake &&
                ((_activeWaiterCount != 0u && (movedKind == ObjectKind.Channel || movedKind == ObjectKind.IrqEvent)) ||
                 (movedKind == ObjectKind.Channel && (EventPortStore.HasEndpointBindings(movedObjId) || EventPortStore.HasPortBindings(movedObjId))) ||
                 (movedKind == ObjectKind.IrqEvent && EventPortStore.HasIrqBindings(movedObjId))))
            {
                deferredToSlow = true;
                return KernelStatus.Ok;
            }

            if (movedKind == ObjectKind.Channel)
            {
                if (movedObjId == 0 || movedObjId > MaxEndpoints || movedObjId == epId || movedObjId == peerId)
                {
                    return KernelStatus.InvalidArgument;
                }
                ChannelEndpoint* movedEp = GetEndpointPtr(movedObjId);
                if (movedEp == null || movedEp->Active == 0)
                {
                    return KernelStatus.InvalidHandle;
                }
                if (movedEp->TransferCount != 0)
                {
                    return KernelStatus.Busy;
                }
            }
            else if (movedKind == ObjectKind.DeviceCap)
            {
                KernelStatus devCheck = IommuDomainStore.ValidateDeviceTransferLocked(movedObjId, movedTargetGen, movedIsDerived);
                if (devCheck != KernelStatus.Ok)
                {
                    return devCheck;
                }
            }
            else if (movedKind == ObjectKind.IrqEvent)
            {
                if (!IommuDomainStore.IsIrqEventActiveLocked(movedObjId, movedTargetGen))
                {
                    return KernelStatus.InvalidHandle;
                }
            }
            else if (movedKind == ObjectKind.Task && (movedRights & RightsMask.Manage) != 0)
            {
                if (TaskManager.IsAncestorOrSelfLocked(movedObjId, receiverTask->TaskId))
                {
                    return KernelStatus.InvalidArgument;
                }
            }

            uint callerQg = caller->QuotaGroupId;
            if (callerQg != 0u)
            {
                TaskQuotaStore.RefundHandlesLocked(callerQg, 1u);
            }
            if (!TaskManager.TryInsertHandleWithTargetGenLocked(
                receiverTask,
                movedKind,
                movedRights,
                movedObjId,
                movedTargetGen,
                movedIsDerived,
                incrementThreadRef: false,
                out ulong receiverHandle,
                out uint receiverSlotIndex))
            {
                if (callerQg != 0u)
                {
                    TaskQuotaStore.TryChargeHandlesLocked(callerQg, 1u);
                }
                return KernelStatus.OutOfMemory;
            }

            CapabilitySlot* recvSlotPtr = TaskManager.TryGetHandleSlotLocked(receiverTask, receiverSlotIndex);
            if (recvSlotPtr != null)
            {
                recvSlotPtr->InFlightInbox = 1;
            }
            TaskManager.ClearSlotForLinearMoveLocked(caller, moveSlotIdx, skipHandleQuotaRefund: callerQg != 0u);

            if (movedKind == ObjectKind.Vmo)
            {
                fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                {
                    SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                    VmoStore.OnHandleTransferredLocked(
                        movedObjId,
                        movedIsDerived,
                        caller->TaskId,
                        moveSlotIdx,
                        receiverTask->TaskId,
                        receiverSlotIndex);
                    IrqSpinLock.Release(vlk, vTok);
                }
            }
            else if (movedKind == ObjectKind.Channel)
            {
                ChannelEndpoint* movedEp = GetEndpointPtr(movedObjId);
                movedEp->HolderTaskId = receiverTask->TaskId;
                movedEp->HolderSlotIndex = receiverSlotIndex;
                EventPortStore.OnEndpointTransferredLocked(caller->TaskId, movedObjId);
                CancelTaskObjectWaitsLocked(caller->TaskId, ObjectKind.Channel, movedObjId);
            }
            else if (movedKind == ObjectKind.DeviceCap)
            {
                IommuDomainStore.OnHandleTransferredLocked(ObjectKind.DeviceCap, movedObjId, receiverTask->TaskId, receiverSlotIndex, movedIsDerived);
            }
            else if (movedKind == ObjectKind.IrqEvent)
            {
                IommuDomainStore.OnHandleTransferredLocked(ObjectKind.IrqEvent, movedObjId, receiverTask->TaskId, receiverSlotIndex, 0);
                EventPortStore.OnIrqEventTransferredLocked(caller->TaskId, movedObjId);
                CancelTaskObjectWaitsLocked(caller->TaskId, ObjectKind.IrqEvent, movedObjId);
            }
            else if (movedKind == ObjectKind.Task && (movedRights & RightsMask.Manage) != 0)
            {
                TaskControlBlock* movedTask = TaskManager.GetTaskById(movedObjId);
                if (movedTask != null && movedTask->ObjectGeneration == movedTargetGen)
                {
                    movedTask->ParentTaskId = receiverTask->TaskId;
                }
            }

            peer->TransferHandles[peer->TransferTail] = receiverHandle;
            peer->TransferTail = (peer->TransferTail + 1u) & (MaxTransferInbox - 1u);
            peer->TransferCount++;
            peer->SignalPending = 1u;
            outSlotToken = receiverSlotIndex;

            if (!fastNoWake)
            {
                EventPortStore.NotifyEndpointEventLocked(peerId, PortEvents.Readable, clearSignalIfDelivered: true);
                WakeSatisfiedWaitersLocked(nowTsc);
            }
            return KernelStatus.Ok;
        }

        /// <summary>Checks whether a single-channel blocking wait is already satisfied under TaskLock so the caller can skip saving extended register state.</summary>
        /// <param name="caller">Calling Ring-3 task.</param>
        /// <param name="waitVmoHandle">Wait array VMO handle (must be 0 for inline single-channel fast check).</param>
        /// <param name="inlineHandle">Inline channel endpoint handle.</param>
        /// <param name="count">Handle count (must be 1 for fast check).</param>
        /// <param name="mode">Wait mode (must be <see cref="WaitMode.WaitAny"/>).</param>
        /// <param name="immediateStatus">Receives the immediate <see cref="KernelStatus"/> when returning true.</param>
        /// <returns>True when the wait completed immediately without blocking, or false when the caller must save state and call <see cref="BeginWait"/>.</returns>
        internal static bool TrySatisfySingleWaitImmediate(
            TaskControlBlock* caller,
            ulong waitVmoHandle,
            ulong inlineHandle,
            uint count,
            WaitMode mode,
            out KernelStatus immediateStatus)
        {
            immediateStatus = KernelStatus.Ok;
            if (caller == null ||
                waitVmoHandle != 0UL ||
                count != 1u ||
                mode != WaitMode.WaitAny ||
                HandleCodec.GetKind(inlineHandle) != ObjectKind.Channel)
            {
                return false;
            }
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (!TaskManager.IsTaskAliveLocked(caller))
                {
                    immediateStatus = KernelStatus.InvalidHandle;
                    IrqSpinLock.Release(tlk, tTok);
                    return true;
                }
                if (!TaskManager.TryResolveHandleLocked(caller, inlineHandle, ObjectKind.Channel, out CapabilitySlot* fastSlot))
                {
                    immediateStatus = KernelStatus.InvalidHandle;
                    IrqSpinLock.Release(tlk, tTok);
                    return true;
                }
                if ((fastSlot->Rights & RightsMask.Read) == 0)
                {
                    immediateStatus = KernelStatus.AccessDenied;
                    IrqSpinLock.Release(tlk, tTok);
                    return true;
                }
                uint fastEpId = fastSlot->ObjectId;
                if (fastEpId == 0 || fastEpId > MaxEndpoints)
                {
                    immediateStatus = KernelStatus.InvalidHandle;
                    IrqSpinLock.Release(tlk, tTok);
                    return true;
                }
                ChannelEndpoint* fastEp = GetEndpointPtr(fastEpId);
                if (fastEp == null || fastEp->Active == 0)
                {
                    immediateStatus = KernelStatus.InvalidHandle;
                    IrqSpinLock.Release(tlk, tTok);
                    return true;
                }
                if (fastEp->SignalPending != 0 || fastEp->TransferCount > 0)
                {
                    fastEp->SignalPending = 0;
                    immediateStatus = KernelStatus.Ok;
                    IrqSpinLock.Release(tlk, tTok);
                    return true;
                }
                if (GetEndpointPtr(GetPeerEndpointId(fastEpId)) == null || GetEndpointPtr(GetPeerEndpointId(fastEpId))->Active == 0)
                {
                    immediateStatus = KernelStatus.PeerClosed;
                    IrqSpinLock.Release(tlk, tTok);
                    return true;
                }
                IrqSpinLock.Release(tlk, tTok);
                return false;
            }
        }

        /// <summary>Evaluates WaitSetWait immediately or registers <paramref name="callerThreadId"/> as blocked (Call 9).</summary>
        /// <param name="caller">Task invoking WaitSetWait.</param>
        /// <param name="callerThreadId">One-based thread identifier of the caller.</param>
        /// <param name="callerCpuId">Logical processor identifier currently executing the caller.</param>
        /// <param name="waitVmoHandle">VMO handle holding an array of 64-bit wait handles, or 0 for inline single-handle / timer sleep mode.</param>
        /// <param name="offsetOrInlineHandle">Byte offset inside <paramref name="waitVmoHandle"/>, or the single capability handle when <paramref name="waitVmoHandle"/> is 0 and <paramref name="count"/> is 1.</param>
        /// <param name="count">Number of handles to wait on (0 to 16).</param>
        /// <param name="mode">WaitAny or WaitAll evaluation policy.</param>
        /// <param name="timeoutTscDelta">0 for non-blocking poll, <see cref="TicklessPolicy.NoDeadline"/> for infinite wait, or relative TSC tick delta.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <param name="immediateStatus">Receives the result status when <paramref name="shouldBlock"/> is false.</param>
        /// <param name="signaledIndex">Receives the satisfied handle index when <paramref name="shouldBlock"/> is false.</param>
        /// <param name="shouldBlock">Receives true when the caller thread must transition to Blocked state.</param>
        internal static void BeginWait(
            TaskControlBlock* caller,
            uint callerThreadId,
            uint callerCpuId,
            ulong waitVmoHandle,
            ulong offsetOrInlineHandle,
            uint count,
            WaitMode mode,
            ulong timeoutTscDelta,
            ulong nowTsc,
            out KernelStatus immediateStatus,
            out ulong signaledIndex,
            out bool shouldBlock)
        {
            immediateStatus = KernelStatus.InvalidArgument;
            signaledIndex = 0;
            shouldBlock = false;

            if (caller == null || callerThreadId == 0 || callerThreadId > MaxWaiters || count > MaxWaitHandles)
            {
                return;
            }
            if (mode != WaitMode.WaitAny && mode != WaitMode.WaitAll)
            {
                return;
            }
            if (count == 0)
            {
                if (waitVmoHandle != 0 || timeoutTscDelta == TicklessPolicy.NoDeadline)
                {
                    return;
                }
                if (timeoutTscDelta == 0)
                {
                    immediateStatus = KernelStatus.TimedOut;
                    return;
                }
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);

                if (!TaskManager.IsTaskAliveLocked(caller))
                {
                    immediateStatus = KernelStatus.InvalidHandle;
                    shouldBlock = false;
                    IrqSpinLock.Release(tlk, tTok);
                    return;
                }

                if (waitVmoHandle == 0UL &&
                    count == 1u &&
                    mode == WaitMode.WaitAny &&
                    HandleCodec.GetKind(offsetOrInlineHandle) == ObjectKind.Channel)
                {
                    if (!TaskManager.TryResolveHandleLocked(caller, offsetOrInlineHandle, ObjectKind.Channel, out CapabilitySlot* fastSlot))
                    {
                        immediateStatus = KernelStatus.InvalidHandle;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                    if ((fastSlot->Rights & RightsMask.Read) == 0)
                    {
                        immediateStatus = KernelStatus.AccessDenied;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                    uint fastEpId = fastSlot->ObjectId;
                    if (fastEpId == 0 || fastEpId > MaxEndpoints)
                    {
                        immediateStatus = KernelStatus.InvalidHandle;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                    ChannelEndpoint* fastEp = GetEndpointPtr(fastEpId);
                    if (fastEp->Active == 0)
                    {
                        immediateStatus = KernelStatus.InvalidHandle;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                    if (fastEp->SignalPending != 0 || fastEp->TransferCount > 0)
                    {
                        fastEp->SignalPending = 0;
                        immediateStatus = KernelStatus.Ok;
                        signaledIndex = 0;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                    if (GetEndpointPtr(GetPeerEndpointId(fastEpId)) == null || GetEndpointPtr(GetPeerEndpointId(fastEpId))->Active == 0)
                    {
                        immediateStatus = KernelStatus.PeerClosed;
                        signaledIndex = 0;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                    if (timeoutTscDelta == 0)
                    {
                        immediateStatus = KernelStatus.TimedOut;
                        signaledIndex = 0;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                }

                ulong* rawHandles = stackalloc ulong[MaxWaitHandles];
                if (count > 0)
                {
                    if (waitVmoHandle == 0)
                    {
                        if (count != 1u)
                        {
                            IrqSpinLock.Release(tlk, tTok);
                            return;
                        }
                        rawHandles[0] = offsetOrInlineHandle;
                    }
                    else
                    {
                        if ((offsetOrInlineHandle & 7UL) != 0UL)
                        {
                            IrqSpinLock.Release(tlk, tTok);
                            return;
                        }
                        if (!TaskManager.TryResolveHandleLocked(caller, waitVmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
                        {
                            immediateStatus = KernelStatus.InvalidHandle;
                            IrqSpinLock.Release(tlk, tTok);
                            return;
                        }
                        if ((vmoSlot->Rights & RightsMask.Read) == 0)
                        {
                            immediateStatus = KernelStatus.AccessDenied;
                            IrqSpinLock.Release(tlk, tTok);
                            return;
                        }
                        KernelStatus readSt;
                        fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                        {
                            SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                            readSt = VmoStore.ReadBytesByIdLocked(vmoSlot->ObjectId, offsetOrInlineHandle, (byte*)rawHandles, (ulong)count * 8UL);
                            IrqSpinLock.Release(vlk, vTok);
                        }
                        if (readSt != KernelStatus.Ok)
                        {
                            immediateStatus = readSt;
                            IrqSpinLock.Release(tlk, tTok);
                            return;
                        }
                    }
                }

                byte* kinds = stackalloc byte[MaxWaitHandles];
                uint* objIds = stackalloc uint[MaxWaitHandles];
                uint* targetGens = stackalloc uint[MaxWaitHandles];
                for (uint i = 0; i < count; i++)
                {
                    ulong h = rawHandles[i];
                    ObjectKind k = HandleCodec.GetKind(h);
                    if (k != ObjectKind.Channel && k != ObjectKind.Thread && k != ObjectKind.IrqEvent)
                    {
                        immediateStatus = KernelStatus.InvalidHandle;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                    if (!TaskManager.TryResolveHandleLocked(caller, h, k, out CapabilitySlot* slot))
                    {
                        immediateStatus = KernelStatus.InvalidHandle;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                    if ((slot->Rights & RightsMask.Read) == 0)
                    {
                        immediateStatus = KernelStatus.AccessDenied;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                    if (k == ObjectKind.Channel && (slot->ObjectId == 0 || slot->ObjectId > MaxEndpoints || GetEndpointPtr(slot->ObjectId) == null || GetEndpointPtr(slot->ObjectId)->Active == 0))
                    {
                        immediateStatus = KernelStatus.InvalidHandle;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                    if (k == ObjectKind.IrqEvent && !IommuDomainStore.IsIrqEventActiveLocked(slot->ObjectId, slot->TargetGeneration))
                    {
                        immediateStatus = KernelStatus.InvalidHandle;
                        IrqSpinLock.Release(tlk, tTok);
                        return;
                    }
                    kinds[i] = (byte)k;
                    objIds[i] = slot->ObjectId;
                    targetGens[i] = slot->TargetGeneration;
                }

                if (count > 0 && TryEvaluateWaitSetLocked(kinds, objIds, targetGens, count, mode, out KernelStatus evalStatus, out ulong evalIdx))
                {
                    immediateStatus = evalStatus;
                    signaledIndex = evalIdx;
                    IrqSpinLock.Release(tlk, tTok);
                    return;
                }

                if (timeoutTscDelta == 0)
                {
                    immediateStatus = KernelStatus.TimedOut;
                    signaledIndex = 0;
                    IrqSpinLock.Release(tlk, tTok);
                    return;
                }

                WaitSlot* ws = GetWaitSlotPtr(callerThreadId);
                if (ws->Active != 0)
                {
                    DeactivateWaitSlotLocked(ws);
                }
                *ws = default;
                ws->Active = 1u;
                ws->ThreadId = callerThreadId;
                ws->OwnerTaskId = caller->TaskId;
                ws->WaiterCpuId = callerCpuId;
                ws->Mode = mode;
                ws->HandleCount = count;
                if (timeoutTscDelta == TicklessPolicy.NoDeadline)
                {
                    ws->DeadlineTsc = TicklessPolicy.NoDeadline;
                }
                else
                {
                    ulong deadline = nowTsc + timeoutTscDelta;
                    ws->DeadlineTsc = deadline < nowTsc ? (TicklessPolicy.NoDeadline - 1UL) : deadline;
                }
                for (uint i = 0; i < count; i++)
                {
                    ws->Kinds[i] = kinds[i];
                    ws->ObjectIds[i] = objIds[i];
                    ws->TargetGenerations[i] = targetGens[i];
                    if ((ObjectKind)kinds[i] == ObjectKind.Channel && objIds[i] >= 1u && objIds[i] <= MaxEndpoints)
                    {
                        GetEndpointPtr(objIds[i])->WaiterRefCount++;
                    }
                }
                ulong* mask = GetWaiterMaskWords();
                mask[(int)((callerThreadId - 1u) >> 6)] |= 1UL << ((int)(callerThreadId - 1u) & 63);
                uint* cnt = (uint*)Unsafe.AsPointer(ref _activeWaiterCount);
                KernelPlatform.AtomicFetchAddU32(cnt, 1u);
                LinkTimedWaitSlotLocked(ws);

                if (count > 0 && TryEvaluateWaitSetLocked(kinds, objIds, targetGens, count, mode, out KernelStatus postEvalStatus, out ulong postEvalIdx))
                {
                    DeactivateWaitSlotLocked(ws);
                    immediateStatus = postEvalStatus;
                    signaledIndex = postEvalIdx;
                    IrqSpinLock.Release(tlk, tTok);
                    return;
                }

                shouldBlock = true;
                TaskManager.MarkThreadBlockedLocked(callerThreadId, nowTsc);
                immediateStatus = KernelStatus.Ok;
                IrqSpinLock.Release(tlk, tTok);
            }
        }

        /// <summary>Evaluates whether a wait set is immediately satisfied or peer-closed and consumes channel signals on satisfaction.</summary>
        /// <param name="kinds">Array of resolved object kinds.</param>
        /// <param name="objIds">Array of resolved kernel object identifiers.</param>
        /// <param name="targetGens">Array of expected object generation counters.</param>
        /// <param name="count">Number of wait objects (1 to 16).</param>
        /// <param name="mode">WaitAny or WaitAll policy.</param>
        /// <param name="status">Receives Ok or PeerClosed when returning true.</param>
        /// <param name="signaledIndex">Receives the satisfied or closed handle index when returning true.</param>
        /// <returns>True when the wait set can complete immediately without blocking.</returns>
        private static bool TryEvaluateWaitSetLocked(
            byte* kinds,
            uint* objIds,
            uint* targetGens,
            uint count,
            WaitMode mode,
            out KernelStatus status,
            out ulong signaledIndex)
        {
            status = KernelStatus.Ok;
            signaledIndex = 0;
            if (count == 0)
            {
                return false;
            }

            if (mode == WaitMode.WaitAny)
            {
                bool sawPeerClosed = false;
                ulong closedIdx = 0;
                for (uint i = 0; i < count; i++)
                {
                    ObjectKind k = (ObjectKind)kinds[i];
                    uint id = objIds[i];
                    if (k == ObjectKind.Channel)
                    {
                        ChannelEndpoint* ep = GetEndpointPtr(id);
                        if (ep == null || ep->Active == 0)
                        {
                            if (!sawPeerClosed)
                            {
                                sawPeerClosed = true;
                                closedIdx = i;
                            }
                            continue;
                        }
                        if (ep->SignalPending != 0 || ep->TransferCount > 0)
                        {
                            ep->SignalPending = 0;
                            status = KernelStatus.Ok;
                            signaledIndex = i;
                            return true;
                        }
                        ChannelEndpoint* peer = GetEndpointPtr(GetPeerEndpointId(id));
                        if ((peer == null || peer->Active == 0) && !sawPeerClosed)
                        {
                            sawPeerClosed = true;
                            closedIdx = i;
                        }
                    }
                    else if (k == ObjectKind.Thread)
                    {
                        if (TaskManager.IsThreadSatisfiedForWaitLocked(id, targetGens[i]))
                        {
                            status = KernelStatus.Ok;
                            signaledIndex = i;
                            return true;
                        }
                    }
                    else if (k == ObjectKind.IrqEvent)
                    {
                        if (!IommuDomainStore.IsIrqEventActiveLocked(id, targetGens[i]))
                        {
                            if (!sawPeerClosed)
                            {
                                sawPeerClosed = true;
                                closedIdx = i;
                            }
                            continue;
                        }
                        if (IommuDomainStore.IsIrqSignaledLocked(id))
                        {
                            IommuDomainStore.ConsumeIrqSignalLocked(id);
                            status = KernelStatus.Ok;
                            signaledIndex = i;
                            return true;
                        }
                    }
                }
                if (sawPeerClosed)
                {
                    status = KernelStatus.PeerClosed;
                    signaledIndex = closedIdx;
                    return true;
                }
                return false;
            }

            bool allSatisfied = true;
            for (uint i = 0; i < count; i++)
            {
                ObjectKind k = (ObjectKind)kinds[i];
                uint id = objIds[i];
                if (k == ObjectKind.Channel)
                {
                    ChannelEndpoint* ep = GetEndpointPtr(id);
                    if (ep == null || ep->Active == 0)
                    {
                        status = KernelStatus.PeerClosed;
                        signaledIndex = i;
                        return true;
                    }
                    if (ep->SignalPending == 0 && ep->TransferCount == 0)
                    {
                        ChannelEndpoint* peer = GetEndpointPtr(GetPeerEndpointId(id));
                        if (peer == null || peer->Active == 0)
                        {
                            status = KernelStatus.PeerClosed;
                            signaledIndex = i;
                            return true;
                        }
                        allSatisfied = false;
                    }
                }
                else if (k == ObjectKind.Thread)
                {
                    if (!TaskManager.IsThreadSatisfiedForWaitLocked(id, targetGens[i]))
                    {
                        allSatisfied = false;
                    }
                }
                else if (k == ObjectKind.IrqEvent)
                {
                    if (!IommuDomainStore.IsIrqEventActiveLocked(id, targetGens[i]))
                    {
                        status = KernelStatus.PeerClosed;
                        signaledIndex = i;
                        return true;
                    }
                    if (!IommuDomainStore.IsIrqSignaledLocked(id))
                    {
                        allSatisfied = false;
                    }
                }
            }

            if (!allSatisfied)
            {
                return false;
            }

            for (uint i = 0; i < count; i++)
            {
                ObjectKind k = (ObjectKind)kinds[i];
                if (k == ObjectKind.Channel)
                {
                    GetEndpointPtr(objIds[i])->SignalPending = 0;
                }
                else if (k == ObjectKind.IrqEvent)
                {
                    IommuDomainStore.ConsumeIrqSignalLocked(objIds[i]);
                }
            }
            status = KernelStatus.Ok;
            signaledIndex = 0;
            return true;
        }

        /// <summary>Scans only active blocked waiters via bitmask TZCNT while holding TaskLock, waking any whose predicate or deadline is now satisfied.</summary>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <returns>Earliest remaining active deadline across all still-blocked waiters, or <see cref="TicklessPolicy.NoDeadline"/>.</returns>
        internal static ulong WakeSatisfiedWaitersLocked(ulong nowTsc)
        {
            return WakeSatisfiedWaitersLocked(nowTsc, out _, out _, out _);
        }

        /// <summary>Scans active blocked waiters while holding TaskLock, waking satisfied or timed-out entries and reporting non-timeout wakeup counts.</summary>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <param name="wokenCount">Receives the count of waiters woken by satisfied predicates with <see cref="KernelStatus.Ok"/>.</param>
        /// <param name="lastWokenThreadId">Receives the one-based thread identifier of the most recently woken satisfied waiter, or 0.</param>
        /// <param name="lastWokenGen">Receives the object generation of <paramref name="lastWokenThreadId"/>, or 0.</param>
        /// <returns>Earliest remaining active deadline across all still-blocked waiters, or <see cref="TicklessPolicy.NoDeadline"/>.</returns>
        internal static ulong WakeSatisfiedWaitersLocked(
            ulong nowTsc,
            out uint wokenCount,
            out uint lastWokenThreadId,
            out uint lastWokenGen)
        {
            wokenCount = 0u;
            lastWokenThreadId = 0u;
            lastWokenGen = 0u;
            if (_activeWaiterCount == 0u)
            {
                return TicklessPolicy.NoDeadline;
            }

            ulong earliest = TicklessPolicy.NoDeadline;
            ulong* maskWords = GetWaiterMaskWords();
            for (int w = 0; w < _activeWaiterMaskWords; w++)
            {
                ulong bits = maskWords[w];
                while (bits != 0UL)
                {
                    int bit = KernelPlatform.TrailingZeroCount64(bits);
                    bits &= bits - 1UL;
                    uint t = (uint)((w << 6) + bit + 1);
                    WaitSlot* ws = GetWaitSlotPtr(t);
                    if (ws->Active == 0)
                    {
                        continue;
                    }

                    if (ws->HandleCount > 0 && TryEvaluateWaitSetLocked(ws->Kinds, ws->ObjectIds, ws->TargetGenerations, ws->HandleCount, ws->Mode, out KernelStatus st, out ulong idx))
                    {
                        uint tid = ws->ThreadId;
                        uint cpu = ws->WaiterCpuId;
                        bool isHardwareIrqWake = st == KernelStatus.Ok &&
                                                 idx < ws->HandleCount &&
                                                 ws->Kinds[idx] == (byte)ObjectKind.IrqEvent;
                        DeactivateWaitSlotLocked(ws);
                        uint wokenGen = TaskManager.DeliverWaitWakeup(tid, cpu, st, idx, nowTsc, isHardwareIrqWake);
                        if (st == KernelStatus.Ok && wokenGen != 0u)
                        {
                            wokenCount++;
                            lastWokenThreadId = tid;
                            lastWokenGen = wokenGen;
                        }
                        continue;
                    }

                    if (ws->DeadlineTsc != TicklessPolicy.NoDeadline)
                    {
                        if (nowTsc >= ws->DeadlineTsc)
                        {
                            uint tid = ws->ThreadId;
                            uint cpu = ws->WaiterCpuId;
                            DeactivateWaitSlotLocked(ws);
                            TaskManager.DeliverWaitWakeup(tid, cpu, KernelStatus.TimedOut, 0, nowTsc);
                            continue;
                        }
                        if (ws->DeadlineTsc < earliest)
                        {
                            earliest = ws->DeadlineTsc;
                        }
                    }
                }
            }
            return earliest;
        }

        /// <summary>Returns the lock-free cached earliest active timed-wait deadline on <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Earliest active deadline on <paramref name="cpuId"/>, or <see cref="TicklessPolicy.NoDeadline"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ulong PeekEarliestTimedDeadlineOnCpu(uint cpuId)
        {
            if (_cpuTimedStatesPhys == 0UL || cpuId >= (uint)TicklessPolicy.MaxCpus)
            {
                return TicklessPolicy.NoDeadline;
            }
            CpuTimedWaitState* cs = GetCpuTimedStatePtr(cpuId);
            if (KernelPlatform.AtomicLoadAcquireU32(&cs->TimedCount) == 0u)
            {
                return TicklessPolicy.NoDeadline;
            }
            return KernelPlatform.AtomicLoadAcquireU64(&cs->EarliestDeadlineTsc);
        }

        /// <summary>Wakes any expired timed waiters parked on <paramref name="cpuId"/> and returns that CPU's earliest remaining deadline.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <returns>Earliest remaining deadline on <paramref name="cpuId"/>, or <see cref="TicklessPolicy.NoDeadline"/>.</returns>
        internal static ulong WakeExpiredWaitersOnCpu(uint cpuId, ulong nowTsc)
        {
            if (_cpuTimedStatesPhys == 0UL || cpuId >= (uint)TicklessPolicy.MaxCpus)
            {
                return TicklessPolicy.NoDeadline;
            }
            CpuTimedWaitState* cs = GetCpuTimedStatePtr(cpuId);
            if (KernelPlatform.AtomicLoadAcquireU32(&cs->TimedCount) == 0u)
            {
                return TicklessPolicy.NoDeadline;
            }
            ulong cached = KernelPlatform.AtomicLoadAcquireU64(&cs->EarliestDeadlineTsc);
            if (cached == TicklessPolicy.NoDeadline || nowTsc < cached)
            {
                return cached;
            }

            TicketSpinLock* tlk = (TicketSpinLock*)Unsafe.AsPointer(ref TaskManager.TaskLock);
            SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
            ulong earliest = TicklessPolicy.NoDeadline;
            uint cur = cs->TimedHeadThreadId;
            while (cur != 0u)
            {
                WaitSlot* ws = GetWaitSlotPtr(cur);
                uint next = ws->TimedNextThreadId;
                if (ws->Active != 0u && ws->DeadlineTsc != TicklessPolicy.NoDeadline)
                {
                    if (nowTsc >= ws->DeadlineTsc)
                    {
                        uint tid = ws->ThreadId;
                        uint targetCpu = ws->WaiterCpuId;
                        DeactivateWaitSlotLocked(ws, recomputeTimedEarliest: false);
                        TaskManager.DeliverWaitWakeup(tid, targetCpu, KernelStatus.TimedOut, 0UL, nowTsc);
                    }
                    else if (ws->DeadlineTsc < earliest)
                    {
                        earliest = ws->DeadlineTsc;
                    }
                }
                cur = next;
            }
            if (cs->TimedCount == 0u)
            {
                earliest = TicklessPolicy.NoDeadline;
            }
            KernelPlatform.AtomicStoreReleaseU64(&cs->EarliestDeadlineTsc, earliest);
            IrqSpinLock.Release(tlk, tTok);
            return earliest;
        }

        /// <summary>Returns the lock-free cached earliest active timed-wait deadline across all CPUs without acquiring TaskLock.</summary>
        /// <returns>Earliest active timed-wait deadline, or <see cref="TicklessPolicy.NoDeadline"/> if none are armed.</returns>
        internal static ulong PeekEarliestTimedDeadline()
        {
            if (_cpuTimedStatesPhys == 0UL || !HasActiveWaiters)
            {
                return TicklessPolicy.NoDeadline;
            }
            uint limit = _maxTimedCpuPlusOne;
            if (limit > (uint)TicklessPolicy.MaxCpus)
            {
                limit = (uint)TicklessPolicy.MaxCpus;
            }
            ulong earliest = TicklessPolicy.NoDeadline;
            for (uint c = 0u; c < limit; c++)
            {
                ulong dl = PeekEarliestTimedDeadlineOnCpu(c);
                if (dl < earliest)
                {
                    earliest = dl;
                }
            }
            return earliest;
        }

        /// <summary>Wakes any expired timed waiters across all CPUs and returns the earliest remaining wait deadline.</summary>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <returns>Earliest active wait deadline, or <see cref="TicklessPolicy.NoDeadline"/> if none are armed.</returns>
        internal static ulong WakeExpiredWaitersAndGetEarliestDeadline(ulong nowTsc)
        {
            if (_cpuTimedStatesPhys == 0UL || !HasActiveWaiters)
            {
                return TicklessPolicy.NoDeadline;
            }
            uint limit = _maxTimedCpuPlusOne;
            if (limit > (uint)TicklessPolicy.MaxCpus)
            {
                limit = (uint)TicklessPolicy.MaxCpus;
            }
            ulong earliest = TicklessPolicy.NoDeadline;
            for (uint c = 0u; c < limit; c++)
            {
                ulong dl = WakeExpiredWaitersOnCpu(c, nowTsc);
                if (dl < earliest)
                {
                    earliest = dl;
                }
            }
            return earliest;
        }

        /// <summary>Reports whether any active WaitSlot directly monitors IRQ event <paramref name="irqEventId"/> while holding TaskLock.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <returns>True when at least one blocked thread holds a direct WaitSlot entry for <paramref name="irqEventId"/>.</returns>
        internal static bool HasDirectWaiterOnIrqLocked(uint irqEventId)
        {
            if (_activeWaiterCount == 0u || irqEventId == 0u)
            {
                return false;
            }
            ulong* maskWords = GetWaiterMaskWords();
            for (int w = 0; w < _activeWaiterMaskWords; w++)
            {
                ulong bits = maskWords[w];
                while (bits != 0UL)
                {
                    int bit = KernelPlatform.TrailingZeroCount64(bits);
                    bits &= bits - 1UL;
                    uint t = (uint)((w << 6) + bit + 1);
                    WaitSlot* ws = GetWaitSlotPtr(t);
                    if (ws->Active == 0)
                    {
                        continue;
                    }
                    uint hCount = ws->HandleCount;
                    for (uint i = 0u; i < hCount; i++)
                    {
                        if ((ObjectKind)ws->Kinds[i] == ObjectKind.IrqEvent && ws->ObjectIds[i] == irqEventId)
                        {
                            return true;
                        }
                    }
                }
            }
            return false;
        }

        /// <summary>Notifies all blocked waiters that <paramref name="threadId"/> has exited or frozen.</summary>
        /// <param name="threadId">One-based identifier of the thread that terminated.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        internal static void NotifyThreadExited(uint threadId, ulong nowTsc)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                CancelThreadWaitLocked(threadId);
                EventPortStore.NotifyThreadExitedLocked(threadId, 0u);
                WakeSatisfiedWaitersLocked(nowTsc);
                IrqSpinLock.Release(tlk, tTok);
            }
        }

        /// <summary>Clears any active WaitSetWait registration owned by <paramref name="threadId"/> while holding TaskLock.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        internal static void CancelThreadWaitLocked(uint threadId)
        {
            if (threadId == 0 || threadId > MaxWaiters)
            {
                return;
            }
            DeactivateWaitSlotLocked(GetWaitSlotPtr(threadId));
        }

        /// <summary>Computes the 64-byte-aligned byte offset where <see cref="FrozenTaskSnapshot"/> slots begin for a fault ring of <paramref name="capacityPow2"/> records.</summary>
        /// <param name="capacityPow2">Power-of-two fault record slot count.</param>
        /// <returns>Non-overlapping byte offset for snapshot slot 0.</returns>
        internal static ulong GetFaultSnapshotBaseOffset(uint capacityPow2)
        {
            ulong endOfFaults = FaultRingSlotsOffset + ((ulong)capacityPow2 * FaultRingSlotStride);
            ulong aligned = (endOfFaults + 63UL) & ~63UL;
            return aligned < FrozenSnapshotSlotsOffset ? FrozenSnapshotSlotsOffset : aligned;
        }

        /// <summary>Computes the minimum backing VMO byte length required for a fault channel with <paramref name="capacityPow2"/> slots.</summary>
        /// <param name="capacityPow2">Power-of-two fault record slot count.</param>
        /// <returns>Minimum required VMO byte size guaranteeing zero overlap between fault records and frozen snapshots.</returns>
        internal static ulong GetRequiredFaultRingBytes(uint capacityPow2)
        {
            if (capacityPow2 < MinRingCapacity || capacityPow2 > MaxRingCapacity || (capacityPow2 & (capacityPow2 - 1u)) != 0u)
            {
                return 0xFFFF_FFFF_FFFF_FFFFUL;
            }
            ulong snapBase = GetFaultSnapshotBaseOffset(capacityPow2);
            return snapBase + ((ulong)capacityPow2 * FrozenSnapshotSlotStride);
        }

        /// <summary>Validates a supervisor fault channel endpoint handle and its backing VMO capacity while holding TaskLock and VmoLock.</summary>
        /// <param name="caller">Parent task invoking TaskCreate.</param>
        /// <param name="endpointHandle">Channel capability handle to bind as fault destination.</param>
        /// <param name="endpointId">Receives the validated one-based endpoint identifier.</param>
        /// <param name="endpointGen">Receives the endpoint generation binding the destination to this endpoint lifetime.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus ValidateFaultEndpointLocked(
            TaskControlBlock* caller,
            ulong endpointHandle,
            out uint endpointId,
            out uint endpointGen)
        {
            endpointId = 0;
            endpointGen = 0;
            if (!TaskManager.TryResolveHandleLocked(caller, endpointHandle, ObjectKind.Channel, out CapabilitySlot* epSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((epSlot->Rights & RightsMask.Read) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            uint epId = epSlot->ObjectId;
            if (epId == 0 || epId > MaxEndpoints)
            {
                return KernelStatus.InvalidHandle;
            }
            ChannelEndpoint* ep = GetEndpointPtr(epId);
            if (ep == null || ep->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            uint liveGen = VmoStore.GetVmoGenerationLocked(ep->RingVmoId);
            if (liveGen == 0u || (ep->RingVmoGeneration != 0u && liveGen != ep->RingVmoGeneration))
            {
                return KernelStatus.InvalidHandle;
            }
            ulong requiredBytes = GetRequiredFaultRingBytes(ep->CapacityPow2);
            if (VmoStore.GetVmoByteSizeLocked(ep->RingVmoId) < requiredBytes)
            {
                return KernelStatus.InvalidArgument;
            }
            endpointId = epId;
            endpointGen = ep->EndpointGeneration;
            return KernelStatus.Ok;
        }

        /// <summary>Validates a channel endpoint handle in <paramref name="caller"/> for atomic first-capability handoff during TaskCreate while holding TaskLock.</summary>
        /// <param name="caller">Parent task invoking TaskCreate with <see cref="TaskFlags.BootstrapChannel"/>.</param>
        /// <param name="bootstrapHandle">Channel endpoint handle to move into child slot 0.</param>
        /// <param name="forbiddenFaultEpId">Optional fault endpoint identifier that must not alias the moved bootstrap endpoint.</param>
        /// <param name="outSlotIndex">Receives the validated slot index inside <paramref name="caller"/>.</param>
        /// <param name="outEndpointId">Receives the validated one-based endpoint identifier.</param>
        /// <returns><see cref="KernelStatus.Ok"/> when transferable, or an explicit negative error code.</returns>
        internal static KernelStatus ValidateBootstrapEndpointLocked(
            TaskControlBlock* caller,
            ulong bootstrapHandle,
            uint forbiddenFaultEpId,
            out uint outSlotIndex,
            out uint outEndpointId)
        {
            outSlotIndex = 0;
            outEndpointId = 0;
            if (!TaskManager.TryResolveHandleLocked(caller, bootstrapHandle, ObjectKind.Channel, out CapabilitySlot* epSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((epSlot->Rights & RightsMask.Transfer) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            uint epId = epSlot->ObjectId;
            if (epId == 0 || epId > MaxEndpoints)
            {
                return KernelStatus.InvalidHandle;
            }
            if (forbiddenFaultEpId != 0 && epId == forbiddenFaultEpId)
            {
                return KernelStatus.InvalidArgument;
            }
            ChannelEndpoint* ep = GetEndpointPtr(epId);
            if (ep == null || ep->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (ep->TransferCount != 0)
            {
                return KernelStatus.Busy;
            }
            outSlotIndex = HandleCodec.GetSlotIndex(bootstrapHandle);
            outEndpointId = epId;
            return KernelStatus.Ok;
        }

        /// <summary>Atomically moves a pre-validated channel endpoint from <paramref name="parent"/> into slot 0 of <paramref name="child"/> while holding TaskLock.</summary>
        /// <param name="parent">Parent task relinquishing the endpoint.</param>
        /// <param name="parentSlotIndex">Validated capability slot index in <paramref name="parent"/>.</param>
        /// <param name="endpointId">Validated one-based endpoint identifier.</param>
        /// <param name="child">Newly created child task with empty handle slots.</param>
        /// <param name="outChildHandle">Receives the child-local packed 64-bit capability handle installed at slot 0.</param>
        internal static void CommitBootstrapEndpointMoveLocked(
            TaskControlBlock* parent,
            uint parentSlotIndex,
            uint endpointId,
            TaskControlBlock* child,
            out ulong outChildHandle)
        {
            CapabilitySlot* parentSlot = TaskManager.TryGetHandleSlotLocked(parent, parentSlotIndex);
            RightsMask rights = parentSlot != null ? parentSlot->Rights : RightsMask.None;
            uint parentQg = parent->QuotaGroupId;
            if (parentQg != 0u)
            {
                TaskQuotaStore.RefundHandlesLocked(parentQg, 1u);
            }
            TaskManager.TryInsertHandleWithTargetGenLocked(
                child,
                ObjectKind.Channel,
                rights,
                endpointId,
                0u,
                0,
                incrementThreadRef: false,
                out outChildHandle,
                out uint childSlotIdx);
            TaskManager.ClearSlotForLinearMoveLocked(parent, parentSlotIndex, skipHandleQuotaRefund: parentQg != 0u);
            ChannelEndpoint* ep = GetEndpointPtr(endpointId);
            ep->HolderTaskId = child->TaskId;
            ep->HolderSlotIndex = childSlotIdx;
            EventPortStore.OnEndpointTransferredLocked(parent->TaskId, endpointId);
            CancelTaskObjectWaitsLocked(parent->TaskId, ObjectKind.Channel, endpointId);
        }

        /// <summary>Writes a 40-byte <see cref="FaultRecord"/> into a supervisor fault channel ring VMO and wakes the waiting supervisor.</summary>
        /// <param name="faultEndpointId">One-based channel endpoint identifier held by the supervisor task.</param>
        /// <param name="fault">Captured Ring-3 fault metadata.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <returns>True if the record was written and the supervisor endpoint signaled.</returns>
        internal static bool PostFaultRecord(uint faultEndpointId, in FaultRecord fault, ulong nowTsc)
        {
            return PostFaultRecord(faultEndpointId, expectedEndpointGen: 0u, in fault, frozenFrame: null, faultingThreadId: 0u, frozenThreadCount: 0u, nowTsc);
        }

        /// <summary>Writes a <see cref="FaultRecord"/> and optional <see cref="FrozenTaskSnapshot"/> into a supervisor fault ring VMO and wakes waiters.</summary>
        /// <param name="faultEndpointId">One-based channel endpoint identifier held by the supervisor task.</param>
        /// <param name="fault">Captured Ring-3 fault metadata.</param>
        /// <param name="frozenFrame">Optional faulting <see cref="FrozenRegisterState"/> written when <see cref="FaultRecord.FrozenStateHandle"/> is non-zero.</param>
        /// <param name="faultingThreadId">One-based faulting thread identifier when frozen, or 0.</param>
        /// <param name="frozenThreadCount">Total synchronously halted thread count when frozen, or 0.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <returns>True if the record was written and the supervisor endpoint signaled.</returns>
        internal static bool PostFaultRecord(
            uint faultEndpointId,
            in FaultRecord fault,
            FrozenRegisterState* frozenFrame,
            uint faultingThreadId,
            uint frozenThreadCount,
            ulong nowTsc)
        {
            return PostFaultRecord(faultEndpointId, expectedEndpointGen: 0u, in fault, frozenFrame, faultingThreadId, frozenThreadCount, nowTsc);
        }

        /// <summary>Writes a <see cref="FaultRecord"/> and optional <see cref="FrozenTaskSnapshot"/> with endpoint generation binding and overflow tracking.</summary>
        /// <param name="faultEndpointId">One-based channel endpoint identifier held by the supervisor task.</param>
        /// <param name="expectedEndpointGen">Expected endpoint generation captured at TaskCreate, or 0 to match any live generation.</param>
        /// <param name="fault">Captured Ring-3 fault metadata.</param>
        /// <param name="frozenFrame">Optional faulting <see cref="FrozenRegisterState"/>, or null for asynchronous IOMMU DMA freezes.</param>
        /// <param name="faultingThreadId">One-based faulting thread identifier when CPU-frozen, or 0 for DMA freezes.</param>
        /// <param name="frozenThreadCount">Total synchronously halted thread count when frozen, or 0.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <returns>True if the record was written and the supervisor endpoint signaled.</returns>
        internal static bool PostFaultRecord(
            uint faultEndpointId,
            uint expectedEndpointGen,
            in FaultRecord fault,
            FrozenRegisterState* frozenFrame,
            uint faultingThreadId,
            uint frozenThreadCount,
            ulong nowTsc)
        {
            if (faultEndpointId == 0 || faultEndpointId > MaxEndpoints)
            {
                return false;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                ChannelEndpoint* ep = GetEndpointPtr(faultEndpointId);
                if (ep == null || ep->Active == 0 || (expectedEndpointGen != 0u && ep->EndpointGeneration != expectedEndpointGen))
                {
                    IrqSpinLock.Release(tlk, tTok);
                    return false;
                }

                uint ringVmoId = ep->RingVmoId;
                uint ringVmoGen = ep->RingVmoGeneration;
                uint capacity = ep->CapacityPow2;
                uint capMask = capacity > 0 ? (capacity - 1u) : 0u;
                ulong snapBase = GetFaultSnapshotBaseOffset(capacity);
                ulong requiredBytes = GetRequiredFaultRingBytes(capacity);
                bool wroteOk = false;
                bool notifyOverflow = false;

                fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                {
                    SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                    byte* hdr = VmoStore.TryGetPageZeroVirtLocked(ringVmoId, ringVmoGen, requiredBytes);
                    if (hdr != null)
                    {
                        uint* writeSeqPtr = (uint*)(hdr + 0x00);
                        uint* readSeqPtr = (uint*)(hdr + 0x04);
                        uint* capMaskPtr = (uint*)(hdr + 0x08);
                        uint* droppedPtr = (uint*)(hdr + 0x0C);
                        ulong* snapBasePtr = (ulong*)(hdr + 0x10);
                        uint writeSeq = KernelPlatform.AtomicLoadAcquireU32(writeSeqPtr);
                        uint readSeq = KernelPlatform.AtomicLoadAcquireU32(readSeqPtr);
                        if ((writeSeq - readSeq) >= capacity)
                        {
                            uint dropped = KernelPlatform.AtomicLoadAcquireU32(droppedPtr) + 1u;
                            KernelPlatform.AtomicStoreReleaseU64(snapBasePtr, snapBase);
                            KernelPlatform.AtomicStoreReleaseU32(capMaskPtr, capMask);
                            KernelPlatform.AtomicStoreReleaseU32(droppedPtr, dropped);
                            notifyOverflow = true;
                        }
                        else
                        {
                            bool snapOk = true;
                            if (fault.FrozenStateHandle != 0UL)
                            {
                                ulong snapOff = snapBase + ((ulong)(writeSeq & capMask) * FrozenSnapshotSlotStride);
                                FrozenTaskSnapshot snap = new FrozenTaskSnapshot
                                {
                                    Registers = frozenFrame != null ? *frozenFrame : default,
                                    FrozenStateHandle = fault.FrozenStateHandle,
                                    FaultingThreadId = faultingThreadId,
                                    FrozenThreadCount = frozenThreadCount
                                };
                                snapOk = VmoStore.WriteBytesByIdLocked(ringVmoId, snapOff, (byte*)&snap, (ulong)sizeof(FrozenTaskSnapshot)) == KernelStatus.Ok;
                            }

                            if (snapOk)
                            {
                                ulong slotOff = FaultRingSlotsOffset + ((ulong)(writeSeq & capMask) * FaultRingSlotStride);
                                FaultRecord copy = fault;
                                if (VmoStore.WriteBytesByIdLocked(ringVmoId, slotOff, (byte*)&copy, (ulong)sizeof(FaultRecord)) == KernelStatus.Ok)
                                {
                                    KernelPlatform.AtomicStoreReleaseU64(snapBasePtr, snapBase);
                                    KernelPlatform.AtomicStoreReleaseU32(capMaskPtr, capMask);
                                    KernelPlatform.AtomicStoreReleaseU32(writeSeqPtr, writeSeq + 1u);
                                    wroteOk = true;
                                }
                            }
                        }
                    }
                    if (wroteOk || notifyOverflow)
                    {
                        _ = EventPortStore.NotifyEndpointEventVmoHeldLocked(faultEndpointId, PortEvents.Readable);
                    }
                    IrqSpinLock.Release(vlk, vTok);
                }

                if (wroteOk || notifyOverflow)
                {
                    ep->SignalPending = 1u;
                    WakeSatisfiedWaitersLocked(nowTsc);
                }

                IrqSpinLock.Release(tlk, tTok);
                return wroteOk;
            }
        }

        /// <summary>Resolves the one-based endpoint identifier behind a channel handle while holding TaskLock.</summary>
        /// <param name="task">Task owning the handle.</param>
        /// <param name="endpointHandle">Packed 64-bit channel handle.</param>
        /// <param name="endpointId">Receives the one-based endpoint identifier on success.</param>
        /// <returns>True when the handle resolves to a live endpoint.</returns>
        internal static bool TryGetEndpointIdLocked(TaskControlBlock* task, ulong endpointHandle, out uint endpointId)
        {
            endpointId = 0;
            if (!TaskManager.TryResolveHandleLocked(task, endpointHandle, ObjectKind.Channel, out CapabilitySlot* slot))
            {
                return false;
            }
            if (slot->ObjectId == 0 || slot->ObjectId > MaxEndpoints || GetEndpointPtr(slot->ObjectId) == null || GetEndpointPtr(slot->ObjectId)->Active == 0)
            {
                return false;
            }
            endpointId = slot->ObjectId;
            return true;
        }

        /// <summary>Marks an endpoint closed, revokes any undelivered queued handles in its holder, and bumps endpoint generation while holding TaskLock and VmoLock.</summary>
        /// <param name="endpointId">One-based endpoint identifier being closed.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <returns>True when all hardware IOMMU teardowns triggered by inbox cleanup succeeded, or false on timeout.</returns>
        internal static bool OnEndpointHandleClosedLocked(uint endpointId, ulong nowTsc)
        {
            int ignored = 0;
            return OnEndpointHandleClosedLocked(endpointId, nowTsc, closeOwnerTask: null, orphanRegIndices: null, ref ignored, maxOrphans: 0);
        }

        /// <summary>Iteratively closes an endpoint and any nested unread channel endpoints while registering all reachable unread managed Task closes.</summary>
        /// <param name="endpointId">One-based root endpoint identifier being closed.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        /// <param name="closeOwnerTask">Optional supervisor task taking ownership of queued child task closes.</param>
        /// <param name="orphanRegIndices">Optional buffer receiving close registration indices for unread managed child tasks.</param>
        /// <param name="orphanRegCount">Running count of registered unread child tasks.</param>
        /// <param name="maxOrphans">Capacity of <paramref name="orphanRegIndices"/>.</param>
        /// <returns>True when all hardware IOMMU teardowns triggered by inbox cleanup succeeded, or false on timeout.</returns>
        internal static bool OnEndpointHandleClosedLocked(
            uint endpointId,
            ulong nowTsc,
            TaskControlBlock* closeOwnerTask,
            uint* orphanRegIndices,
            ref int orphanRegCount,
            int maxOrphans)
        {
            if (endpointId == 0 || endpointId > (uint)MaxEndpoints)
            {
                return true;
            }

            ulong* queuedHandles = stackalloc ulong[MaxTransferInbox];
            uint* touchedEps = stackalloc uint[64];
            int touchedCount = 0;
            ChannelEndpoint* firstEp = GetEndpointPtr(endpointId);
            if (firstEp == null)
            {
                return true;
            }
            firstEp->CloseWorklistNext = 0u;
            firstEp->CloseWorklistQueued = 1u;
            uint epHead = endpointId;
            uint epTail = endpointId;
            bool allHardwareSynced = true;

            while (epHead != 0u)
            {
                uint curEpId = epHead;
                ChannelEndpoint* ep = GetEndpointPtr(curEpId);
                if (ep == null)
                {
                    break;
                }
                epHead = ep->CloseWorklistNext;
                if (epHead == 0u)
                {
                    epTail = 0u;
                }
                ep->CloseWorklistNext = 0u;
                ep->CloseWorklistQueued = 0u;
                if (ep->Active == 0)
                {
                    continue;
                }
                if (touchedCount < 64)
                {
                    touchedEps[touchedCount++] = curEpId;
                }

                uint holderTaskId = ep->HolderTaskId;
                uint queuedCount = ep->TransferCount;
                uint copied = 0;
                uint head = ep->TransferHead;
                while (copied < queuedCount && copied < (uint)MaxTransferInbox)
                {
                    queuedHandles[copied] = ep->TransferHandles[head];
                    ep->TransferHandles[head] = 0UL;
                    head = (head + 1u) & (MaxTransferInbox - 1u);
                    copied++;
                }

                uint nextGen = ep->EndpointGeneration + 1u;
                if (nextGen == 0u)
                {
                    nextGen = 1u;
                }
                ep->Active = 0;
                ep->HolderTaskId = 0;
                ep->HolderSlotIndex = 0;
                ep->RingVmoGeneration = 0;
                ep->EndpointGeneration = nextGen;
                ep->SignalPending = 0;
                ep->TransferHead = 0;
                ep->TransferTail = 0;
                ep->TransferCount = 0;
                EventPortStore.OnEndpointClosedVmoHeldLocked(curEpId);

                TaskControlBlock* holder = holderTaskId != 0 ? TaskManager.GetTaskById(holderTaskId) : null;
                if (holder == null || holder->State == TaskState.Free)
                {
                    continue;
                }

                for (uint i = 0; i < copied; i++)
                {
                    ulong qh = queuedHandles[i];
                    if (qh == 0UL || !CapabilityTableOps.TryResolveInFlightSlot(
                        &holder->Handles,
                        qh,
                        out CapabilitySlot* qSlot))
                    {
                        continue;
                    }
                    uint qSlotIdx = HandleCodec.GetSlotIndex(qh);
                    if (qSlot->Kind == ObjectKind.Vmo)
                    {
                        if (VmoStore.CloseVmoHandleLocked(holder, qSlot, qSlotIdx) != KernelStatus.Ok)
                        {
                            allHardwareSynced = false;
                        }
                    }
                    else if (qSlot->Kind == ObjectKind.DeviceCap)
                    {
                        if (!IommuDomainStore.OnDeviceCapClosedLocked(holder, qSlot->ObjectId, qSlot->TargetGeneration, qSlot->IsDerivedGrant))
                        {
                            allHardwareSynced = false;
                        }
                        TaskManager.ClearSlotForLinearMoveLocked(holder, qSlotIdx);
                    }
                    else if (qSlot->Kind == ObjectKind.Channel)
                    {
                        uint nestedEpId = qSlot->ObjectId;
                        TaskManager.ClearSlotForLinearMoveLocked(holder, qSlotIdx);
                        if (nestedEpId != 0 && nestedEpId <= (uint)MaxEndpoints)
                        {
                            ChannelEndpoint* nestedEp = GetEndpointPtr(nestedEpId);
                            if (nestedEp != null && nestedEp->Active != 0 && nestedEp->CloseWorklistQueued == 0u)
                            {
                                nestedEp->CloseWorklistNext = 0u;
                                nestedEp->CloseWorklistQueued = 1u;
                                if (epTail != 0u)
                                {
                                    GetEndpointPtr(epTail)->CloseWorklistNext = nestedEpId;
                                }
                                else
                                {
                                    epHead = nestedEpId;
                                }
                                epTail = nestedEpId;
                            }
                        }
                    }
                    else if (qSlot->Kind == ObjectKind.Thread)
                    {
                        uint thId = qSlot->ObjectId;
                        uint thGen = qSlot->TargetGeneration;
                        TaskManager.ClearSlotForLinearMoveLocked(holder, qSlotIdx);
                        TaskManager.OnQueuedThreadHandleClosedLocked(thId, thGen);
                    }
                    else if (qSlot->Kind == ObjectKind.IrqEvent)
                    {
                        uint irqId = qSlot->ObjectId;
                        uint irqGen = qSlot->TargetGeneration;
                        TaskManager.ClearSlotForLinearMoveLocked(holder, qSlotIdx);
                        if (!IommuDomainStore.OnIrqEventClosedLocked(irqId, irqGen, nowTsc))
                        {
                            allHardwareSynced = false;
                        }
                    }
                    else if (qSlot->Kind == ObjectKind.Task)
                    {
                        uint childId = qSlot->ObjectId;
                        uint childGen = qSlot->TargetGeneration;
                        RightsMask childRights = qSlot->Rights;
                        TaskManager.ClearSlotForLinearMoveLocked(holder, qSlotIdx);
                        if (orphanRegIndices != null &&
                            (childRights & RightsMask.Manage) != 0 &&
                            childId != 0)
                        {
                            TaskManager.QueueManagedTaskCloseLocked(
                                childId,
                                childGen,
                                closeOwnerTask,
                                orphanRegIndices,
                                ref orphanRegCount,
                                maxOrphans);
                        }
                    }
                }
            }
            for (int t = 0; t < touchedCount; t++)
            {
                ReclaimEmptyEndpointChunkLocked(touchedEps[t]);
            }
            return allHardwareSynced;
        }

        /// <summary>Verifies that an active endpoint is held by the exact task and capability slot recorded in <see cref="TaskControlBlock"/>.</summary>
        /// <param name="endpointId">One-based endpoint identifier.</param>
        /// <param name="taskId">Expected holding task identifier.</param>
        /// <param name="slotIndex">Expected holding handle slot index.</param>
        /// <returns>True when the endpoint is live and back-references the exact slot.</returns>
        internal static bool IsEndpointHeldByLocked(uint endpointId, uint taskId, uint slotIndex)
        {
            if (endpointId == 0 || endpointId > MaxEndpoints)
            {
                return false;
            }
            ChannelEndpoint* ep = GetEndpointPtr(endpointId);
            return ep != null && ep->Active != 0 && ep->HolderTaskId == taskId && ep->HolderSlotIndex == slotIndex;
        }

        /// <summary>Audits every active channel endpoint against task handle tables and VMO liveness while holding TaskLock and VmoLock.</summary>
        /// <returns>Count of endpoint or cross-reference integrity violations detected.</returns>
        internal static ulong AuditEndpointsLocked()
        {
            ulong violations = 0;
            for (int d = 0; d < MaxEndpointDirs; d++)
            {
                ulong dirPhys = _endpointDirs.DirPhys[d];
                if (dirPhys == 0UL)
                {
                    continue;
                }
                ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
                for (int c = 0; c < ChunksPerDir; c++)
                {
                    ulong chunkPhys = dir[c];
                    if (chunkPhys == 0UL)
                    {
                        continue;
                    }
                    ChannelEndpoint* chunk = (ChannelEndpoint*)PhysicalAllocator.PhysToVirt(chunkPhys);
                    uint baseId = (uint)(((d << 9) + c) << 5) + 1u;
                    for (uint s = 0u; s < (uint)EndpointsPerChunk; s++)
                    {
                        ChannelEndpoint* ep = chunk + s;
                        if (ep->Active == 0)
                        {
                            continue;
                        }
                        uint id = baseId + s;
                        TaskControlBlock* holder = TaskManager.GetTaskById(ep->HolderTaskId);
                        if (holder == null || holder->State == TaskState.Free || ep->HolderSlotIndex >= TaskManager.MaxHandlesPerTask)
                        {
                            violations++;
                            continue;
                        }
                        CapabilitySlot* slot = TaskManager.TryGetHandleSlotLocked(holder, ep->HolderSlotIndex);
                        if (slot == null || slot->Kind != ObjectKind.Channel || slot->ObjectId != id)
                        {
                            violations++;
                        }
                    }
                }
            }
            violations += EventPortStore.AuditBindingsLocked();
            if (_cpuTimedStatesPhys != 0UL)
            {
                for (uint c = 0u; c < (uint)TicklessPolicy.MaxCpus; c++)
                {
                    CpuTimedWaitState* cs = GetCpuTimedStatePtr(c);
                    uint walked = 0u;
                    uint prev = 0u;
                    uint cur = cs->TimedHeadThreadId;
                    ulong minDl = TicklessPolicy.NoDeadline;
                    uint maxWalk = (uint)MaxWaiters;
                    while (cur != 0u && walked <= maxWalk)
                    {
                        if (cur > maxWalk)
                        {
                            violations++;
                            break;
                        }
                        WaitSlot* ws = GetWaitSlotPtr(cur);
                        if (ws->Active == 0u ||
                            ws->TimedCpuPlusOne != (c + 1u) ||
                            ws->TimedPrevThreadId != prev ||
                            ws->DeadlineTsc == TicklessPolicy.NoDeadline ||
                            ws->ThreadId != cur)
                        {
                            violations++;
                        }
                        if (ws->DeadlineTsc < minDl)
                        {
                            minDl = ws->DeadlineTsc;
                        }
                        prev = cur;
                        cur = ws->TimedNextThreadId;
                        walked++;
                    }
                    if (cur != 0u || walked != cs->TimedCount || prev != cs->TimedTailThreadId || minDl != cs->EarliestDeadlineTsc)
                    {
                        violations++;
                    }
                }
            }
            violations += FutexStore.AuditBucketsLocked();
            return violations;
        }
    }
}
