using System;
using System.Threading;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Tests
{
    /// <summary>Deterministic and 16-thread stress regressions for per-core zeroed frame magazines, low-memory remote drains, canonical sharded locks, and subtree revoke barriers.</summary>
    internal static unsafe class MagazinesAndShardingTests
    {
        /// <summary>Runs all magazine and sharded-lock regression suites.</summary>
        /// <param name="resetKernelWorld">Callback resetting the host arena, allocator, PML4, and task tables.</param>
        internal static void Run(Action resetKernelWorld)
        {
            TestPerCoreMagazineZeroingOverflowAndAudit(resetKernelWorld);
            TestRemoteDrainDefeatsIdleCoreHoardingOom(resetKernelWorld);
            TestCanonicalPairOrderAndSubtreeRevokeBarrier(resetKernelWorld);
            TestSixteenThreadRevokeTransferAndMagazineFuzzer(resetKernelWorld);
            TestCrossCpuDoubleFreeRejected(resetKernelWorld);
            TestSparse64TbCompactRegions(resetKernelWorld);
            TestEmptyInboxChannelCloseSkipsSubtreeRevokeBarrier(resetKernelWorld);
        }

        /// <summary>Asserts a Boolean invariant and throws with <paramref name="message"/> on failure.</summary>
        /// <param name="cond">Boolean condition.</param>
        /// <param name="message">Failure diagnostic message.</param>
        private static void Assert(bool cond, string message)
        {
            if (!cond)
            {
                throw new InvalidOperationException($"[MagazinesAndSharding] {message}");
            }
        }

        /// <summary>Verifies 64-frame magazine caching, poison-page zeroing, half-magazine overflow spill, LIFO hits, and live KernelAudit accounting.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestPerCoreMagazineZeroingOverflowAndAudit(Action resetKernelWorld)
        {
            resetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;
            uint cpuId = KernelPlatform.GetCurrentCpuId();
            FrameMagazine* mag = PhysicalAllocator.GetMagazineForCpu(cpuId);
            Assert(mag != null, "Current CPU magazine was null after InitializeFromRange");
            Assert(sizeof(FrameMagazine) == 576, "FrameMagazine size must be 576 bytes");
            Assert(sizeof(ShardedLockSlot) == 64, "ShardedLockSlot size must be 64 bytes");

            ulong[] frames = new ulong[96];
            for (int i = 0; i < frames.Length; i++)
            {
                ulong f = PhysicalAllocator.AllocZeroFrame4K();
                Assert(f != 0UL, $"Allocation {i} failed");
                ulong* ptr = (ulong*)PhysicalAllocator.PhysToVirt(f);
                ptr[0] = 0xDEAD_BEEF_1234_5678UL ^ (ulong)i;
                ptr[511] = 0xCAFE_BABE_9876_5432UL ^ (ulong)i;
                frames[i] = f;
            }

            for (int i = 0; i < frames.Length; i++)
            {
                PhysicalAllocator.FreeFrame4K(frames[i]);
            }

            Assert(mag->Count == (uint)PhysicalAllocator.MagazineCapacity, $"Expected full 64-frame magazine, got {mag->Count}");
            Assert(mag->Spills >= 1UL, "Expected at least one half-magazine overflow spill");
            Assert(PhysicalAllocator.ReadMagazineFrameCount() >= 64UL, "Magazine frame counter under-reported");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "FreeFrameCount drifted after magazine fill and spill");

            AuditReport midAudit = KernelAudit.VerifyAll();
            Assert(midAudit.Passed && midAudit.FrameAccountingDelta == 0UL,
                $"KernelAudit failed with populated magazines (delta={midAudit.FrameAccountingDelta}, h={midAudit.HandleIntegrityViolations})");

            ulong hitsBefore = mag->Hits;
            for (int i = 0; i < 64; i++)
            {
                ulong f = PhysicalAllocator.AllocZeroFrame4K();
                Assert(f != 0UL, $"Magazine fast-path allocation {i} failed");
                ulong* ptr = (ulong*)PhysicalAllocator.PhysToVirt(f);
                Assert(ptr[0] == 0UL && ptr[255] == 0UL && ptr[511] == 0UL, "Magazine frame was not pre-zeroed");
                frames[i] = f;
            }
            Assert(mag->Hits - hitsBefore == 64UL, $"Expected 64 magazine hits, got {mag->Hits - hitsBefore}");
            Assert(mag->Count == 0u, $"Expected empty magazine after 64 pops, got {mag->Count}");

            for (int i = 0; i < 64; i++)
            {
                PhysicalAllocator.FreeFrame4K(frames[i]);
            }
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "FreeFrameCount drifted after re-free");
            Assert(KernelAudit.VerifyAll().Passed, "Final magazine audit failed");
        }

        /// <summary>Verifies that low-memory bitmap exhaustion triggers remote magazine draining so idle-core hoarding never causes false OOM.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestRemoteDrainDefeatsIdleCoreHoardingOom(Action resetKernelWorld)
        {
            resetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            Thread[] hoarders = new Thread[4];
            Exception hoarderErr = null;
            for (int w = 0; w < hoarders.Length; w++)
            {
                hoarders[w] = new Thread(() =>
                {
                    try
                    {
                        ulong[] local = new ulong[48];
                        for (int i = 0; i < local.Length; i++)
                        {
                            local[i] = PhysicalAllocator.AllocZeroFrame4K();
                            if (local[i] == 0UL)
                            {
                                throw new InvalidOperationException("Hoarder allocation failed");
                            }
                        }
                        for (int i = 0; i < local.Length; i++)
                        {
                            PhysicalAllocator.FreeFrame4K(local[i]);
                        }
                    }
                    catch (Exception ex)
                    {
                        Interlocked.CompareExchange(ref hoarderErr, ex, null);
                    }
                });
                hoarders[w].Start();
            }
            for (int w = 0; w < hoarders.Length; w++)
            {
                hoarders[w].Join();
            }
            Assert(hoarderErr == null, $"Hoarder thread failed: {hoarderErr}");
            Assert(PhysicalAllocator.ReadMagazineFrameCount() >= 48UL, "Expected remote magazines to hold hoarded frames");

            ulong[] drained2M = new ulong[128];
            int count2M = 0;
            while (PhysicalAllocator.BitmapFreeFrameCount >= 512UL && count2M < drained2M.Length)
            {
                ulong block = PhysicalAllocator.AllocZeroFrame2M();
                if (block == 0UL)
                {
                    break;
                }
                drained2M[count2M++] = block;
            }

            ulong[] drained4K = new ulong[4096];
            int count4K = 0;
            while (PhysicalAllocator.BitmapFreeFrameCount > 0UL && count4K < drained4K.Length)
            {
                ulong f = PhysicalAllocator.AllocZeroFrame4K();
                if (f == 0UL)
                {
                    break;
                }
                drained4K[count4K++] = f;
            }

            ulong magBefore = PhysicalAllocator.ReadMagazineFrameCount();
            if (magBefore > 0UL)
            {
                ulong rescued = PhysicalAllocator.AllocZeroFrame4K();
                Assert(rescued != 0UL, "AllocZeroFrame4K returned OOM despite frames hoarded in remote magazines");
                PhysicalAllocator.FreeFrame4K(rescued);
            }

            ulong explicitDrained = PhysicalAllocator.DrainAllMagazinesToBitmap();
            Assert(PhysicalAllocator.ReadMagazineFrameCount() == 0UL, $"Expected 0 magazine frames after explicit drain (drained={explicitDrained})");

            for (int i = 0; i < count4K; i++)
            {
                PhysicalAllocator.FreeFrame4K(drained4K[i]);
            }
            for (int i = 0; i < count2M; i++)
            {
                PhysicalAllocator.FreeFrame2M(drained2M[i]);
            }

            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Frame conservation mismatch after remote drain test: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed after remote drain test");
        }

        /// <summary>Verifies canonical minId-to-maxId shard ordering, reverse-order panic enforcement, and outer subtree revoke barrier gating.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestCanonicalPairOrderAndSubtreeRevokeBarrier(Action resetKernelWorld)
        {
            resetKernelWorld();

            ShardedLockTable.ComputeCanonicalShards(45u, 12u, out uint low, out uint high);
            Assert(low == 12u && high == 45u, "Canonical shard ordering failed for descending pair");

            ShardedLockTable.ComputeCanonicalShards(7u, 7u, out low, out high);
            Assert(low == 7u && high == 7u, "Canonical shard ordering failed for identical pair");

            ShardedLockSlot* lowSlot = ShardedLockTable.GetShardPtr(3u);
            ShardedLockSlot* highSlot = ShardedLockTable.GetShardPtr(19u);
            bool reverseThrew = false;
            try
            {
                IrqSpinLock.AcquirePairCanonical(&highSlot->Lock, &lowSlot->Lock, LockRank.TaskShard);
            }
            catch (InvalidOperationException)
            {
                reverseThrew = true;
            }
            Assert(reverseThrew, "AcquirePairCanonical failed to reject reverse address order");

            ShardedPairToken tok = ShardedLockTable.AcquireTaskPair(50u, 10u);
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken innerTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                IrqSpinLock.Release(tlk, innerTok);
            }
            ShardedLockTable.ReleaseTaskPair(tok);

            bool rankViolationThrew = false;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken outerTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                try
                {
                    ShardedLockTable.AcquireTaskPair(1u, 2u);
                }
                catch (InvalidOperationException)
                {
                    rankViolationThrew = true;
                }
                IrqSpinLock.Release(tlk, outerTok);
            }
            Assert(rankViolationThrew, "TaskShard acquired inside TaskTable did not trigger lock-rank violation");

            ShardedLockTable.AcquireSubtreeRevokeBarrier();
            Assert(ShardedLockTable.IsRevokeBarrierActive, "Revoke barrier did not report active");
            Assert(!ShardedLockTable.TryEnterTransferReadGuardNonBlocking(), "Non-blocking transfer guard must fail while revoke barrier is active");

            int readerEntered = 0;
            ManualResetEventSlim readerStarted = new ManualResetEventSlim(false);
            Thread blockedReader = new Thread(() =>
            {
                readerStarted.Set();
                ShardedLockTable.EnterTransferReadGuard();
                Volatile.Write(ref readerEntered, 1);
                ShardedLockTable.ExitTransferReadGuard();
            });
            blockedReader.Start();
            Assert(readerStarted.Wait(2000), "Reader thread failed to start");
            Thread.Sleep(15);
            Assert(Volatile.Read(ref readerEntered) == 0, "Transfer reader bypassed active subtree revoke barrier");

            ShardedLockTable.ReleaseSubtreeRevokeBarrier();
            Assert(blockedReader.Join(2000), "Blocked transfer reader did not resume after barrier release");
            Assert(Volatile.Read(ref readerEntered) == 1, "Transfer reader did not complete after barrier release");
            Assert(!ShardedLockTable.IsRevokeBarrierActive, "Revoke barrier remained active after release");
        }

        /// <summary>Runs a 16-thread host concurrency fuzzer combining opposite-order canonical handle transfers, subtree revocations, and per-core magazine churn.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestSixteenThreadRevokeTransferAndMagazineFuzzer(Action resetKernelWorld)
        {
            resetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            const int TaskCount = 8;
            TaskControlBlock*[] tasks = new TaskControlBlock*[TaskCount];
            ulong[] rootVmos = new ulong[TaskCount];
            ulong[] transferVmos = new ulong[TaskCount];
            ulong[] ringVmos = new ulong[TaskCount / 2];
            ulong[] epA = new ulong[TaskCount / 2];
            ulong[] epB = new ulong[TaskCount / 2];

            for (int i = 0; i < TaskCount; i++)
            {
                tasks[i] = TaskManager.CreateHostTask(TaskFlags.None);
                Assert(tasks[i] != null, $"CreateHostTask {i} failed");
                Assert(VmoStore.Create(tasks[i], PhysicalAllocator.Page4K * 2UL, 0UL, out rootVmos[i]) == KernelStatus.Ok, $"Root VMO {i} create failed");
                Assert(VmoStore.Create(tasks[i], PhysicalAllocator.Page4K, 0UL, out transferVmos[i]) == KernelStatus.Ok, $"Transfer VMO {i} create failed");
            }

            for (int p = 0; p < TaskCount / 2; p++)
            {
                TaskControlBlock* left = tasks[p * 2];
                TaskControlBlock* right = tasks[(p * 2) + 1];
                Assert(VmoStore.Create(left, PhysicalAllocator.Page4K, 0UL, out ringVmos[p]) == KernelStatus.Ok, $"Ring VMO {p} create failed");
                Assert(ChannelStore.CreateCrossTaskChannel(left, right, ringVmos[p], 16u, out epA[p], out epB[p]) == KernelStatus.Ok, $"Cross-task channel {p} failed");
            }

            Exception workerError = null;
            ManualResetEventSlim go = new ManualResetEventSlim(false);
            Thread[] threads = new Thread[16];

            for (int t = 0; t < 8; t++)
            {
                int idx = t;
                int pair = idx >> 1;
                bool reverseDir = (idx & 1) != 0;
                threads[t] = new Thread(() =>
                {
                    try
                    {
                        go.Wait();
                        TaskControlBlock* sender = reverseDir ? tasks[(pair * 2) + 1] : tasks[pair * 2];
                        TaskControlBlock* receiver = reverseDir ? tasks[pair * 2] : tasks[(pair * 2) + 1];
                        ulong sendEp = reverseDir ? epB[pair] : epA[pair];
                        ulong recvEp = reverseDir ? epA[pair] : epB[pair];
                        ulong rootHandle = reverseDir ? rootVmos[(pair * 2) + 1] : rootVmos[pair * 2];
                        ulong steadyHandle = reverseDir ? transferVmos[(pair * 2) + 1] : transferVmos[pair * 2];

                        for (int iter = 0; iter < 400; iter++)
                        {
                            ulong srcVmo = (iter & 1) == 0 ? rootHandle : steadyHandle;
                            if (VmoStore.Grant(sender, srcVmo, RightsMask.Read | RightsMask.Transfer, out ulong derived) == KernelStatus.Ok)
                            {
                                KernelStatus st = ChannelStore.TransferHandle(sender, sendEp, derived, (ulong)(iter + 1), out _);
                                if (st == KernelStatus.Ok)
                                {
                                    ChannelStore.TransferHandle(receiver, recvEp, 0UL, (ulong)(iter + 2), out ulong received);
                                    if (received != 0UL)
                                    {
                                        SyscallContractCore.DispatchCapRevoke(receiver, received, 1UL, (ulong)(iter + 3));
                                    }
                                }
                                else
                                {
                                    SyscallContractCore.DispatchCapRevoke(sender, derived, 1UL, (ulong)(iter + 3));
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Interlocked.CompareExchange(ref workerError, ex, null);
                    }
                });
            }

            for (int t = 8; t < 12; t++)
            {
                int pair = t - 8;
                threads[t] = new Thread(() =>
                {
                    try
                    {
                        go.Wait();
                        TaskControlBlock* left = tasks[pair * 2];
                        TaskControlBlock* right = tasks[(pair * 2) + 1];
                        ulong leftRoot = rootVmos[pair * 2];
                        ulong rightRoot = rootVmos[(pair * 2) + 1];

                        for (int iter = 0; iter < 300; iter++)
                        {
                            SyscallContractCore.DispatchCapRevoke(left, leftRoot, 0UL, (ulong)(iter + 1000));
                            VmoStore.Revoke(right, rightRoot);
                        }
                    }
                    catch (Exception ex)
                    {
                        Interlocked.CompareExchange(ref workerError, ex, null);
                    }
                });
            }

            for (int t = 12; t < 16; t++)
            {
                int worker = t - 12;
                threads[t] = new Thread(() =>
                {
                    try
                    {
                        go.Wait();
                        ulong[] batch = new ulong[72];
                        for (int iter = 0; iter < 150; iter++)
                        {
                            int n = 16 + ((iter + worker * 7) % 56);
                            for (int i = 0; i < n; i++)
                            {
                                ulong f = PhysicalAllocator.AllocZeroFrame4K();
                                if (f == 0UL)
                                {
                                    throw new InvalidOperationException("Magazine fuzzer OOM");
                                }
                                ulong* p = (ulong*)PhysicalAllocator.PhysToVirt(f);
                                if (p[0] != 0UL || p[511] != 0UL)
                                {
                                    throw new InvalidOperationException("Magazine fuzzer observed non-zero frame");
                                }
                                p[0] = 0x55AA_55AA_0000_0000UL | (ulong)(uint)iter;
                                batch[i] = f;
                            }
                            for (int i = 0; i < n; i++)
                            {
                                PhysicalAllocator.FreeFrame4K(batch[i]);
                            }
                            if ((iter & 31) == 0 && worker == 0)
                            {
                                PhysicalAllocator.DrainAllMagazinesToBitmap();
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Interlocked.CompareExchange(ref workerError, ex, null);
                    }
                });
            }

            for (int t = 0; t < threads.Length; t++)
            {
                threads[t].Start();
            }
            go.Set();

            for (int t = 0; t < threads.Length; t++)
            {
                Assert(threads[t].Join(30000), $"16-thread fuzzer worker {t} timed out (possible deadlock)");
            }
            Assert(workerError == null, $"16-thread fuzzer worker failed: {workerError}");
            Assert(ShardedLockTable.CanonicalPairAcquisitions > 0u, "Expected canonical shard pair acquisitions");
            Assert(ShardedLockTable.RevokeBarrierCount > 0u, "Expected subtree revoke barriers");

            for (int i = 0; i < TaskCount; i++)
            {
                TaskManager.DestroyTask(tasks[i]);
            }

            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && finalAudit.FrameAccountingDelta == 0UL,
                $"16-thread fuzzer final audit failed (delta={finalAudit.FrameAccountingDelta}, h={finalAudit.HandleIntegrityViolations})");
            Assert(PhysicalAllocator.FreeFrameCount == baseline,
                $"16-thread fuzzer frame conservation mismatch: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Verifies F16 atomic AllocatedBitmap rejects a cross-CPU double free without corrupting frame accounting or audit state.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestCrossCpuDoubleFreeRejected(Action resetKernelWorld)
        {
            resetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;
            ulong frame = PhysicalAllocator.AllocZeroFrame4K();
            Assert(frame != 0UL, "Frame alloc failed");

            Thread cpuA = new Thread(() => PhysicalAllocator.FreeFrame4K(frame));
            cpuA.Start();
            Assert(cpuA.Join(5000), "CPU A free timed out");

            Thread cpuB = new Thread(() => PhysicalAllocator.FreeFrame4K(frame));
            cpuB.Start();
            Assert(cpuB.Join(5000), "CPU B duplicate free timed out");

            Assert(PhysicalAllocator.FreeFrameCount == baseline,
                $"Cross-CPU double free corrupted FreeFrameCount: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.FrameAccountingDelta == 0UL && audit.HandleIntegrityViolations == 0UL,
                $"Audit failed after cross-CPU double free: delta={audit.FrameAccountingDelta} h={audit.HandleIntegrityViolations}");
        }

        /// <summary>Verifies F20 compact sorted RAM regions map 64 MB plus a sparse 4 KB page at 64 TB using only 264 bitmap words.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestSparse64TbCompactRegions(Action resetKernelWorld)
        {
            KernelPlatform.ResetArena();
            ulong totalFrames = 16384UL + 1UL;
            int wordCount = PhysicalAllocator.ComputeCompactBitmapWordCount(totalFrames);
            Assert(wordCount == 264, $"Expected 264 compact words for 16385 frames, got {wordCount}");

            ulong highPhys = 0x3FFF_FFFF_F000UL;
            ulong freePhys = 0x0040_0000UL;
            ulong seenPhys = freePhys + 4096UL;
            ulong qPhys = seenPhys + 4096UL;
            ulong allocPhys = qPhys + 4096UL;
            ulong regionsPhys = allocPhys + 4096UL;

            PhysRamRegion* regions = (PhysRamRegion*)KernelPlatform.PhysToVirt(regionsPhys);
            regions[0] = new PhysRamRegion { BaseFrame = 0x200UL, FrameCount = 16384UL, BitmapBaseBit = 0UL };
            regions[1] = new PhysRamRegion { BaseFrame = highPhys >> 12, FrameCount = 1UL, BitmapBaseBit = 16384UL };

            PhysicalAllocator.BindDynamicBitmaps(freePhys, seenPhys, qPhys, allocPhys, wordCount, 0x4000_0000_0000UL);
            PhysicalAllocator.BindRamRegions(regionsPhys, 2u);

            Assert(PhysicalAllocator.TryPhysToCompactBit(0x0020_0000UL, out ulong loBit) && loBit == 0UL, "Low region bit mapping failed");
            Assert(PhysicalAllocator.TryPhysToCompactBit(highPhys, out ulong hiBit) && hiBit == 16384UL, "Sparse 64 TB bit mapping failed");
            Assert(PhysicalAllocator.CompactBitToPhys(hiBit) == highPhys, "Sparse 64 TB reverse mapping failed");
            Assert(!PhysicalAllocator.TryPhysToCompactBit(0x1000_0000_0000UL, out _), "Unmapped sparse gap address must be rejected");
            resetKernelWorld();
        }

        /// <summary>Verifies closing an empty-inbox Channel endpoint bypasses the global SubtreeRevokeBarrier while closing a non-empty inbox still takes it.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestEmptyInboxChannelCloseSkipsSubtreeRevokeBarrier(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "CreateHostTask failed");
            Assert(VmoStore.Create(task, PhysicalAllocator.Page4K, 0UL, out ulong ringVmo) == KernelStatus.Ok, "Ring VMO create failed");
            Assert(ChannelStore.CreateChannel(task, ringVmo, 16u, out ulong epA, out ulong epB) == KernelStatus.Ok, "ChannelCreate failed");

            uint barriersBefore = ShardedLockTable.RevokeBarrierCount;
            Assert(SyscallContractCore.DispatchCapRevoke(task, epA, 0UL, 1UL) == KernelStatus.Ok, "Empty-inbox epA close failed");
            Assert(ShardedLockTable.RevokeBarrierCount == barriersBefore,
                $"Empty-inbox channel close must not take SubtreeRevokeBarrier (before={barriersBefore}, after={ShardedLockTable.RevokeBarrierCount})");
            Assert(SyscallContractCore.DispatchCapRevoke(task, epB, 0UL, 2UL) == KernelStatus.Ok, "Empty-inbox epB close failed");
            Assert(ShardedLockTable.RevokeBarrierCount == barriersBefore,
                $"Empty-inbox epB close must not take SubtreeRevokeBarrier (before={barriersBefore}, after={ShardedLockTable.RevokeBarrierCount})");

            Assert(ChannelStore.CreateChannel(task, ringVmo, 16u, out ulong epC, out ulong epD) == KernelStatus.Ok, "Second ChannelCreate failed");
            Assert(VmoStore.Create(task, PhysicalAllocator.Page4K, 0UL, out ulong payloadVmo) == KernelStatus.Ok, "Payload VMO create failed");
            Assert(ChannelStore.TransferHandle(task, epC, payloadVmo, 3UL, out _) == KernelStatus.Ok, "TransferHandle into epD inbox failed");
            uint barriersBeforeNonEmpty = ShardedLockTable.RevokeBarrierCount;
            Assert(SyscallContractCore.DispatchCapRevoke(task, epD, 0UL, 4UL) == KernelStatus.Ok, "Non-empty-inbox epD close failed");
            Assert(ShardedLockTable.RevokeBarrierCount == barriersBeforeNonEmpty + 1u,
                $"Non-empty-inbox channel close must take SubtreeRevokeBarrier (before={barriersBeforeNonEmpty}, after={ShardedLockTable.RevokeBarrierCount})");

            TaskManager.DestroyHostTask(task);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after empty-inbox channel close test");
        }
    }
}
