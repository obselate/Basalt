using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Sync
{
    /// <summary>Represents one 64-byte cache-line-isolated task shard ticket spinlock preventing cross-core false sharing.</summary>
    [StructLayout(LayoutKind.Explicit, Size = 64)]
    internal struct ShardedLockSlot
    {
        /// <summary>Underlying FIFO ticket spinlock protecting this shard.</summary>
        [FieldOffset(0)]
        internal TicketSpinLock Lock;

        /// <summary>Cumulative acquisitions observed on this shard for diagnostics and verification.</summary>
        [FieldOffset(8)]
        internal ulong Acquisitions;

        /// <summary>Cache-line padding word 0.</summary>
        [FieldOffset(16)]
        internal ulong Pad0;

        /// <summary>Cache-line padding word 1.</summary>
        [FieldOffset(24)]
        internal ulong Pad1;

        /// <summary>Cache-line padding word 2.</summary>
        [FieldOffset(32)]
        internal ulong Pad2;

        /// <summary>Cache-line padding word 3.</summary>
        [FieldOffset(40)]
        internal ulong Pad3;

        /// <summary>Cache-line padding word 4.</summary>
        [FieldOffset(48)]
        internal ulong Pad4;

        /// <summary>Cache-line padding word 5.</summary>
        [FieldOffset(56)]
        internal ulong Pad5;
    }

    /// <summary>Fixed 4 KB .bss storage backing 64 cache-line-aligned <see cref="ShardedLockSlot"/> entries.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct ShardedLockArrayStorage
    {
        /// <summary>Raw byte backing store for 64 shards of 64 bytes each (4,096 bytes total).</summary>
        internal fixed byte Bytes[ShardedLockTable.ShardCount * 64];
    }

    /// <summary>Captures canonical minId-to-maxId shard indices and saved lock state for a paired shard acquisition.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct ShardedPairToken
    {
        /// <summary>Lower-or-equal canonical shard index.</summary>
        internal uint LowShard;

        /// <summary>Higher-or-equal canonical shard index.</summary>
        internal uint HighShard;

        /// <summary>Saved IRQ and lock-rank token returned by <see cref="IrqSpinLock.AcquirePairCanonical"/>.</summary>
        internal SpinLockToken LockToken;
    }

    /// <summary>Provides canonical minId-to-maxId sharded task locks at <see cref="LockRank.TaskShard"/> and a single-word atomic subtree revocation barrier.</summary>
    internal static unsafe class ShardedLockTable
    {
        /// <summary>Number of power-of-two cache-line-aligned task lock shards.</summary>
        internal const int ShardCount = 64;

        /// <summary>Bitmask mapping any task or endpoint identifier into [0, <see cref="ShardCount"/> - 1].</summary>
        internal const uint ShardMask = ShardCount - 1u;

        /// <summary>Bitmask of active handle-transfer reader count stored in the low 16 bits of <see cref="_revokeBarrierState"/>.</summary>
        private const uint ReaderMask = 0x0000_FFFFu;

        /// <summary>Bitmask of active subtree-revocation writer count stored in the upper 16 bits of <see cref="_revokeBarrierState"/>.</summary>
        private const uint WriterMask = 0xFFFF_0000u;

        /// <summary>Single-writer increment unit added to the upper 16 bits of <see cref="_revokeBarrierState"/>.</summary>
        private const uint WriterUnit = 0x0001_0000u;

        /// <summary>Static .bss backing storage for the 64 task lock shards.</summary>
        private static ShardedLockArrayStorage _shards;

        /// <summary>Single-word atomic reader-writer barrier packing active transfer readers (bits 0..15) and active subtree revokers (bits 16..31).</summary>
        private static uint _revokeBarrierState = 0u;

        /// <summary>Atomic count of completed subtree revocation barriers for telemetry and verification.</summary>
        private static uint _revokeBarrierCount = 0u;

        /// <summary>Atomic count of canonical dual-shard acquisitions performed across tasks.</summary>
        private static uint _canonicalPairAcquisitions = 0u;

        /// <summary>Gets the total number of completed subtree revocation barriers.</summary>
        internal static uint RevokeBarrierCount => KernelPlatform.AtomicLoadAcquireU32((uint*)Unsafe.AsPointer(ref _revokeBarrierCount));

        /// <summary>Gets the total number of canonical dual-shard acquisitions performed across tasks.</summary>
        internal static uint CanonicalPairAcquisitions => KernelPlatform.AtomicLoadAcquireU32((uint*)Unsafe.AsPointer(ref _canonicalPairAcquisitions));

        /// <summary>Gets a value indicating whether any subtree revocation barrier is currently active.</summary>
        internal static bool IsRevokeBarrierActive
        {
            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            get => (KernelPlatform.AtomicLoadAcquireU32((uint*)Unsafe.AsPointer(ref _revokeBarrierState)) & WriterMask) != 0u;
        }

        /// <summary>Resets all sharded locks, revocation barrier state, and counters for deterministic host test world resets.</summary>
        internal static void ResetForTests()
        {
            fixed (ShardedLockArrayStorage* s = &_shards)
            {
                ulong* words = (ulong*)s->Bytes;
                int wordCount = (ShardCount * 64) / 8;
                for (int i = 0; i < wordCount; i++)
                {
                    words[i] = 0UL;
                }
            }
            KernelPlatform.AtomicStoreReleaseU32((uint*)Unsafe.AsPointer(ref _revokeBarrierState), 0u);
            KernelPlatform.AtomicStoreReleaseU32((uint*)Unsafe.AsPointer(ref _revokeBarrierCount), 0u);
            KernelPlatform.AtomicStoreReleaseU32((uint*)Unsafe.AsPointer(ref _canonicalPairAcquisitions), 0u);
        }

        /// <summary>Returns a pointer to the <see cref="ShardedLockSlot"/> at index <paramref name="shardIndex"/>.</summary>
        /// <param name="shardIndex">Shard index masked by <see cref="ShardMask"/>.</param>
        /// <returns>Pointer to the requested shard slot.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ShardedLockSlot* GetShardPtr(uint shardIndex)
        {
            ShardedLockArrayStorage* storage = (ShardedLockArrayStorage*)Unsafe.AsPointer(ref _shards);
            return ((ShardedLockSlot*)storage->Bytes) + (shardIndex & ShardMask);
        }

        /// <summary>Computes the canonical ascending shard pair (low &lt;= high) for two task identifiers.</summary>
        /// <param name="taskIdA">First task identifier.</param>
        /// <param name="taskIdB">Second task identifier.</param>
        /// <param name="lowShard">Receives the lower-or-equal shard index.</param>
        /// <param name="highShard">Receives the higher-or-equal shard index.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void ComputeCanonicalShards(uint taskIdA, uint taskIdB, out uint lowShard, out uint highShard)
        {
            uint a = taskIdA & ShardMask;
            uint b = taskIdB & ShardMask;
            if (a <= b)
            {
                lowShard = a;
                highShard = b;
            }
            else
            {
                lowShard = b;
                highShard = a;
            }
        }

        /// <summary>Acquires the canonical minId-to-maxId task shard pair at <see cref="LockRank.TaskShard"/>.</summary>
        /// <param name="taskIdA">First task identifier.</param>
        /// <param name="taskIdB">Second task identifier.</param>
        /// <returns>A <see cref="ShardedPairToken"/> to pass to <see cref="ReleaseTaskPair"/>.</returns>
        internal static ShardedPairToken AcquireTaskPair(uint taskIdA, uint taskIdB)
        {
            ComputeCanonicalShards(taskIdA, taskIdB, out uint low, out uint high);
            ShardedLockSlot* firstSlot = GetShardPtr(low);
            ShardedLockSlot* secondSlot = GetShardPtr(high);
            SpinLockToken lockToken = IrqSpinLock.AcquirePairCanonical(&firstSlot->Lock, &secondSlot->Lock, LockRank.TaskShard);
            firstSlot->Acquisitions++;
            if (secondSlot != firstSlot)
            {
                secondSlot->Acquisitions++;
            }
            KernelPlatform.AtomicFetchAddU32((uint*)Unsafe.AsPointer(ref _canonicalPairAcquisitions), 1u);

            ShardedPairToken pair;
            pair.LowShard = low;
            pair.HighShard = high;
            pair.LockToken = lockToken;
            return pair;
        }

        /// <summary>Releases a canonical task shard pair previously acquired by <see cref="AcquireTaskPair"/>.</summary>
        /// <param name="token">Token returned by <see cref="AcquireTaskPair"/>.</param>
        internal static void ReleaseTaskPair(ShardedPairToken token)
        {
            ShardedLockSlot* firstSlot = GetShardPtr(token.LowShard);
            ShardedLockSlot* secondSlot = GetShardPtr(token.HighShard);
            IrqSpinLock.ReleasePairCanonical(&firstSlot->Lock, &secondSlot->Lock, token.LockToken);
        }

        /// <summary>Enters the handle-transfer read guard strictly outside all spinlocks, waiting for any active subtree revocation barrier to finish.</summary>
        internal static void EnterTransferReadGuard()
        {
            if (KernelPlatform.GetHeldLockRankMask() != 0)
            {
                KernelPlatform.Panic("Transfer read guard entered while holding a spinlock");
            }
            uint* statePtr = (uint*)Unsafe.AsPointer(ref _revokeBarrierState);
            while (true)
            {
                uint state = KernelPlatform.AtomicLoadAcquireU32(statePtr);
                if ((state & WriterMask) != 0u || (state & ReaderMask) >= ReaderMask)
                {
                    KernelPlatform.PollIpiWhileSpinning();
                    KernelPlatform.SpinPause();
                    continue;
                }
                if (KernelPlatform.AtomicCompareExchangeU32(statePtr, state + 1u, state) == state)
                {
                    return;
                }
                KernelPlatform.SpinPause();
            }
        }

        /// <summary>Attempts to enter the handle-transfer read guard without spinning, returning false if a subtree revocation barrier is active.</summary>
        /// <returns>True when the transfer read guard was acquired and must be paired with <see cref="ExitTransferReadGuard"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryEnterTransferReadGuardNonBlocking()
        {
            uint* statePtr = (uint*)Unsafe.AsPointer(ref _revokeBarrierState);
            for (int attempt = 0; attempt < 4; attempt++)
            {
                uint state = KernelPlatform.AtomicLoadAcquireU32(statePtr);
                if ((state & WriterMask) != 0u || (state & ReaderMask) >= ReaderMask)
                {
                    return false;
                }
                if (KernelPlatform.AtomicCompareExchangeU32(statePtr, state + 1u, state) == state)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Exits the handle-transfer read guard previously entered via <see cref="EnterTransferReadGuard"/> or <see cref="TryEnterTransferReadGuardNonBlocking"/>.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void ExitTransferReadGuard()
        {
            uint* statePtr = (uint*)Unsafe.AsPointer(ref _revokeBarrierState);
            KernelPlatform.AtomicFetchAddU32(statePtr, 0xFFFF_FFFFu);
        }

        /// <summary>Acquires the outer subtree revocation barrier strictly outside all spinlocks, blocking new handle transfers and draining in-flight transfers.</summary>
        internal static void AcquireSubtreeRevokeBarrier()
        {
            if (KernelPlatform.GetHeldLockRankMask() != 0)
            {
                KernelPlatform.Panic("Subtree revoke barrier entered while holding a spinlock");
            }
            uint* statePtr = (uint*)Unsafe.AsPointer(ref _revokeBarrierState);
            KernelPlatform.AtomicFetchAddU32(statePtr, WriterUnit);
            while ((KernelPlatform.AtomicLoadAcquireU32(statePtr) & ReaderMask) != 0u)
            {
                KernelPlatform.PollIpiWhileSpinning();
                KernelPlatform.SpinPause();
            }
            KernelPlatform.AtomicFetchAddU32((uint*)Unsafe.AsPointer(ref _revokeBarrierCount), 1u);
        }

        /// <summary>Releases the outer subtree revocation barrier previously acquired by <see cref="AcquireSubtreeRevokeBarrier"/>.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void ReleaseSubtreeRevokeBarrier()
        {
            uint* statePtr = (uint*)Unsafe.AsPointer(ref _revokeBarrierState);
            KernelPlatform.AtomicFetchAddU32(statePtr, unchecked(0u - WriterUnit));
        }
    }
}
