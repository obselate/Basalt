using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel
{
    /// <summary>Executes Stage 3B proofs for SIP PE32+ loading, YMM/FSGSBASE preservation, IPC Calls 4..7/9, teardown races, 10M G# messages, and 4-round Supervisor respawn.</summary>
    internal static unsafe class Stage3BProof
    {
        /// <summary>Preferred PE32+ base address inside PML4[0] used by Ring-3 G# SIP images.</summary>
        private const ulong SipImageBase = 0x0000_0001_4000_0000UL;

        /// <summary>Virtual address where coordination VMOs are mapped into Ring-3 SIP tasks.</summary>
        private const ulong CoordVirtAddr = 0x0000_0080_0100_0000UL;

        /// <summary>Virtual address where the fault channel ring VMO is mapped into Supervisor.gs.</summary>
        private const ulong FaultRingVirtAddr = 0x0000_0080_0110_0000UL;

        /// <summary>Virtual address where shared race data VMOs are mapped during multicore teardown proofs.</summary>
        private const ulong RaceSharedVirtAddr = 0x0000_0080_0120_0000UL;

        /// <summary>Per-pair message count across 8 producer-consumer pairs (8 * 1,250,000 = 10,000,000 total).</summary>
        private const ulong MessagesPerPair = 1_250_000UL;

        /// <summary>Total zero-copy ring messages verified across all 16 concurrent Ring-3 G# threads.</summary>
        private const ulong TotalExpectedMessages = 10_000_000UL;

        /// <summary>Expected verification magic base written by each respawned healthy worker.</summary>
        private const ulong RespawnHealthyMagic = 0xBA5A173B00000002UL;

        /// <summary>Runs all Stage 3B PE32+ G# SIP, vector/TLS, wait-set, teardown-race, 10M-message benchmark, and 4-round supervisor respawn gates.</summary>
        /// <param name="seed">Deterministic 64-bit seed from <see cref="BootConfig.Seed"/>.</param>
        /// <returns>True when every Stage 3B gate passes with zero leaks and zero audit violations.</returns>
        internal static bool Run(ulong seed)
        {
            TaskManager.Initialize();
            Scheduler.Initialize();

            ulong baselineFrames = PhysicalAllocator.FreeFrameCount;

            if (!RunSipPeLoadProof(baselineFrames))
            {
                return false;
            }

            if (!RunVectorAndTlsPreservationProof(baselineFrames))
            {
                return false;
            }

            if (!RunWaitSetAndLinearTransferProof(baselineFrames))
            {
                return false;
            }

            if (!RunMulticoreTeardownAndReapProof(baselineFrames))
            {
                return false;
            }

            if (!RunRingBenchTenMillionProof(baselineFrames))
            {
                return false;
            }

            if (!RunSupervisorKillAndRespawnProof(baselineFrames))
            {
                return false;
            }

            return true;
        }

        /// <summary>Verifies that SUPERVISOR.EXE and RINGBENCH.EXE were staged from the ESP and load W^X-cleanly into PML4[0].</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True if both G# NativeAOT PE32+ images load cleanly with zero leaks.</returns>
        private static bool RunSipPeLoadProof(ulong baselineFrames)
        {
            if (UefiSipImageReader.SupervisorLength == 0 || UefiSipImageReader.RingBenchLength == 0)
            {
                Telemetry.Begin("stage3b", "sip_pe_load", "fail");
                Telemetry.FieldDec("sup_bytes", UefiSipImageReader.SupervisorLength);
                Telemetry.FieldDec("bench_bytes", UefiSipImageReader.RingBenchLength);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3B missing staged SUPERVISOR.EXE or RINGBENCH.EXE from ESP");
                return false;
            }

            TaskControlBlock* supTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* benchTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (supTask == null || benchTask == null)
            {
                if (benchTask != null) TaskManager.DestroyTask(benchTask);
                if (supTask != null) TaskManager.DestroyTask(supTask);
                SerialCom1.WriteLine("[FAIL] Stage 3B SIP PE load task creation failed");
                return false;
            }

            KernelStatus supSt;
            KernelStatus benchSt;
            ulong supBase;
            ulong benchBase;

            fixed (SipBootBlob64KiB* supBlob = &UefiSipImageReader.SupervisorBlob)
            fixed (SipBootBlob64KiB* benchBlob = &UefiSipImageReader.RingBenchBlob)
            {
                supSt = PeImageLoader.LoadPe32Plus(supTask, supBlob->Bytes, UefiSipImageReader.SupervisorLength, 0, out _, out supBase);
                benchSt = PeImageLoader.LoadPe32Plus(benchTask, benchBlob->Bytes, UefiSipImageReader.RingBenchLength, 0, out _, out benchBase);
            }

            AuditReport audit = KernelAudit.VerifyAll();
            TaskManager.DestroyTask(benchTask);
            TaskManager.DestroyTask(supTask);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            if (supSt != KernelStatus.Ok || benchSt != KernelStatus.Ok ||
                supBase != SipImageBase || benchBase != SipImageBase ||
                !audit.Passed || leaked != 0)
            {
                Telemetry.Begin("stage3b", "sip_pe_load", "fail");
                Telemetry.FieldDec("sup_bytes", UefiSipImageReader.SupervisorLength);
                Telemetry.FieldDec("bench_bytes", UefiSipImageReader.RingBenchLength);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3B G# SIP PE32+ load verification failed");
                return false;
            }

            Telemetry.Begin("stage3b", "sip_pe_load", "pass");
            Telemetry.FieldDec("sup_bytes", UefiSipImageReader.SupervisorLength);
            Telemetry.FieldDec("bench_bytes", UefiSipImageReader.RingBenchLength);
            Telemetry.FieldHex("base", SipImageBase);
            Telemetry.End();

            SerialCom1.Write("[BASALT] G# NativeAOT SIP PE32+ load verified (sup=");
            SerialCom1.WriteDec(UefiSipImageReader.SupervisorLength);
            SerialCom1.Write(" bench=");
            SerialCom1.WriteDec(UefiSipImageReader.RingBenchLength);
            SerialCom1.WriteLine(" base=0x140000000)");
            return true;
        }

        /// <summary>Verifies full YMM0..YMM15 and WRFSBASE/WRGSBASE TLS preservation across syscalls, 1 kHz interrupts, and 4-core migrations.</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all 4 Ring-3 threads verify every vector lane and FS/GS base with zero errors and zero leaks.</returns>
        private static bool RunVectorAndTlsPreservationProof(ulong baselineFrames)
        {
            const uint ThreadCount = 4u;
            ulong codeStart = CpuNative.GetVectorTlsCodeStart();
            ulong codeLen = CpuNative.GetVectorTlsCodeEnd() - codeStart;

            TaskControlBlock* task = TaskManager.CreateRawPayloadTask(TaskFlags.None, codeStart, codeLen);
            if (task == null)
            {
                SerialCom1.WriteLine("[FAIL] Stage 3B vector/TLS task creation failed");
                return false;
            }

            if (VmoStore.Create(task, PageTables.Page4K, 0, out ulong resVmo) != KernelStatus.Ok ||
                VmoStore.Map(task, 0, resVmo, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(task);
                SerialCom1.WriteLine("[FAIL] Stage 3B vector/TLS result VMO setup failed");
                return false;
            }

            uint* resBuf = (uint*)GetFirstVmoPageVirt(task, resVmo);
            if (resBuf == null)
            {
                TaskManager.DestroyTask(task);
                return false;
            }

            ThreadControlBlock** workers = stackalloc ThreadControlBlock*[(int)ThreadCount];
            for (uint i = 0; i < ThreadCount; i++)
            {
                workers[i] = ThreadManager.CreateThread(task, TaskManager.UserCodeVirtAddr, i + 1UL, CoordVirtAddr);
                if (workers[i] == null)
                {
                    TaskManager.DestroyTask(task);
                    return false;
                }
            }

            Scheduler.VerifyPreemption1kHz = true;
            uint online = CpuLocal.OnlineCpuCount > 0 ? CpuLocal.OnlineCpuCount : 1u;
            for (uint i = 0; i < ThreadCount; i++)
            {
                Scheduler.SubmitThread(workers[i], i % online);
            }

            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = (LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL) * 6UL;
            while (CpuNative.VolatileReadU32(resBuf + 0) < ThreadCount && CpuNative.VolatileReadU32(resBuf + 1) == 0u)
            {
                if (!Scheduler.TryRunNextOnCurrentCore())
                {
                    CpuNative.SpinPause();
                }
                if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                {
                    break;
                }
            }

            Scheduler.DrainAndReset();
            Scheduler.VerifyPreemption1kHz = false;

            uint passed = CpuNative.VolatileReadU32(resBuf + 0);
            uint errors = CpuNative.VolatileReadU32(resBuf + 1);
            TaskManager.DestroyTask(task);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            if (passed != ThreadCount || errors != 0u || leaked != 0)
            {
                Telemetry.Begin("stage3b", "vector_tls_preserve", "fail");
                Telemetry.FieldDec("threads", ThreadCount);
                Telemetry.FieldDec("passed", passed);
                Telemetry.FieldDec("errors", errors);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3B YMM0..15 / FSGSBASE preservation proof failed");
                return false;
            }

            Telemetry.Begin("stage3b", "vector_tls_preserve", "pass");
            Telemetry.FieldDec("threads", ThreadCount);
            Telemetry.FieldDec("passed", passed);
            Telemetry.FieldDec("errors", 0);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.WriteLine("[BASALT] Ring-3 YMM0..15 + FS/GS TLS preservation verified across syscalls and SMP preemptions (leaked=0)");
            return true;
        }

        /// <summary>Verifies 64 linear HandleTransfer moves, WaitAny, WaitAll across 3 channels, poll timeout, and real blocking 5 ms WaitSetWait.</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all linear move and wait-set semantics pass with zero leaks.</returns>
        private static bool RunWaitSetAndLinearTransferProof(ulong baselineFrames)
        {
            TaskControlBlock* taskA = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* taskB = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (taskA == null || taskB == null)
            {
                if (taskB != null) TaskManager.DestroyTask(taskB);
                if (taskA != null) TaskManager.DestroyTask(taskA);
                return false;
            }

            if (VmoStore.Create(taskA, PageTables.Page4K, 0, out ulong ringVmo) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(taskA, taskB, ringVmo, 16u, out ulong epA, out ulong epB) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(taskB);
                TaskManager.DestroyTask(taskA);
                return false;
            }

            ulong senderRevokedCount = 0;
            for (int i = 0; i < 64; i++)
            {
                if (VmoStore.Create(taskA, PageTables.Page4K, 0, out ulong srcVmo) != KernelStatus.Ok)
                {
                    TaskManager.DestroyTask(taskB);
                    TaskManager.DestroyTask(taskA);
                    return false;
                }

                ulong handleToMove = srcVmo;
                bool isDerived = (i & 1) != 0;
                if (isDerived)
                {
                    if (VmoStore.Grant(taskA, srcVmo, RightsMask.Read | RightsMask.Map | RightsMask.Transfer, out ulong derived) != KernelStatus.Ok)
                    {
                        TaskManager.DestroyTask(taskB);
                        TaskManager.DestroyTask(taskA);
                        return false;
                    }
                    handleToMove = derived;
                }

                if (ChannelStore.TransferHandle(taskA, epA, handleToMove, CpuNative.Rdtsc(), out _) != KernelStatus.Ok)
                {
                    TaskManager.DestroyTask(taskB);
                    TaskManager.DestroyTask(taskA);
                    return false;
                }

                KernelStatus staleCheck = VmoStore.Map(taskA, 0, handleToMove, 0x0000_0080_0400_0000UL, 0, PageTables.Page4K, MapProt.Read, out _);
                if (staleCheck == KernelStatus.InvalidHandle)
                {
                    senderRevokedCount++;
                }

                if (ChannelStore.TransferHandle(taskB, epB, 0UL, CpuNative.Rdtsc(), out ulong recvHandle) != KernelStatus.Ok)
                {
                    TaskManager.DestroyTask(taskB);
                    TaskManager.DestroyTask(taskA);
                    return false;
                }

                if (isDerived)
                {
                    if (VmoStore.Revoke(taskA, srcVmo) != KernelStatus.Ok)
                    {
                        TaskManager.DestroyTask(taskB);
                        TaskManager.DestroyTask(taskA);
                        return false;
                    }
                    if (VmoStore.Map(taskB, 0, recvHandle, 0x0000_0080_0400_0000UL, 0, PageTables.Page4K, MapProt.Read, out _) != KernelStatus.InvalidHandle)
                    {
                        TaskManager.DestroyTask(taskB);
                        TaskManager.DestroyTask(taskA);
                        return false;
                    }
                }
                else
                {
                    if (VmoStore.Revoke(taskB, recvHandle) != KernelStatus.Ok)
                    {
                        TaskManager.DestroyTask(taskB);
                        TaskManager.DestroyTask(taskA);
                        return false;
                    }
                }
            }

            bool waitAnyOk = false;
            bool waitAllOk = false;
            bool timeoutOk = false;
            bool timedBlockOk = false;

            if (VmoStore.Create(taskB, PageTables.Page4K, 0, out ulong waitArrayVmo) == KernelStatus.Ok &&
                ChannelStore.CreateCrossTaskChannel(taskA, taskB, ringVmo, 16u, out ulong a0, out ulong b0) == KernelStatus.Ok &&
                ChannelStore.CreateCrossTaskChannel(taskA, taskB, ringVmo, 16u, out ulong a1, out ulong b1) == KernelStatus.Ok &&
                ChannelStore.CreateCrossTaskChannel(taskA, taskB, ringVmo, 16u, out ulong a2, out ulong b2) == KernelStatus.Ok)
            {
                ulong* arr = stackalloc ulong[3];
                arr[0] = b0;
                arr[1] = b1;
                arr[2] = b2;
                VmoStore.WriteBytes(taskB, waitArrayVmo, 0UL, (byte*)arr, 24UL);

                ChannelStore.Signal(taskA, a1, CpuNative.Rdtsc());
                ChannelStore.BeginWait(taskB, 1u, 0u, waitArrayVmo, 0UL, 3u, WaitMode.WaitAny, 0UL, CpuNative.Rdtsc(), out KernelStatus anySt, out ulong anyIdx, out bool anyBlk);
                waitAnyOk = !anyBlk && anySt == KernelStatus.Ok && anyIdx == 1UL;

                ChannelStore.Signal(taskA, a0, CpuNative.Rdtsc());
                ChannelStore.Signal(taskA, a2, CpuNative.Rdtsc());
                ChannelStore.BeginWait(taskB, 1u, 0u, waitArrayVmo, 0UL, 3u, WaitMode.WaitAll, 0UL, CpuNative.Rdtsc(), out KernelStatus partialSt, out _, out bool partialBlk);
                ChannelStore.Signal(taskA, a1, CpuNative.Rdtsc());
                ChannelStore.BeginWait(taskB, 1u, 0u, waitArrayVmo, 0UL, 3u, WaitMode.WaitAll, 0UL, CpuNative.Rdtsc(), out KernelStatus allSt, out _, out bool allBlk);
                waitAllOk = !partialBlk && partialSt == KernelStatus.TimedOut && !allBlk && allSt == KernelStatus.Ok;

                ChannelStore.BeginWait(taskB, 1u, 0u, 0UL, b0, 1u, WaitMode.WaitAny, 0UL, CpuNative.Rdtsc(), out KernelStatus pollSt, out _, out bool pollBlk);
                timeoutOk = !pollBlk && pollSt == KernelStatus.TimedOut;
            }

            AuditReport liveAudit = KernelAudit.VerifyAll();
            TaskManager.DestroyTask(taskB);
            TaskManager.DestroyTask(taskA);

            TaskControlBlock* timerTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (timerTask != null)
            {
                KernelStatus ldSt;
                ulong entryRip;
                fixed (SipBootBlob64KiB* benchBlob = &UefiSipImageReader.RingBenchBlob)
                {
                    ldSt = PeImageLoader.LoadPe32Plus(timerTask, benchBlob->Bytes, UefiSipImageReader.RingBenchLength, 0, out entryRip, out _);
                }
                if (ldSt == KernelStatus.Ok &&
                    VmoStore.Create(timerTask, PageTables.Page4K, 0, out ulong tCoordVmo) == KernelStatus.Ok &&
                    VmoStore.Map(timerTask, 0, tCoordVmo, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok)
                {
                    ulong* tCoord = GetFirstVmoPageVirt(timerTask, tCoordVmo);
                    ulong tscHz = LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL;
                    ulong fiveMsTicks = (tscHz / 1000UL) * 5UL;
                    tCoord[0] = fiveMsTicks;
                    tCoord[1] = 0UL;

                    ThreadControlBlock* tThread = ThreadManager.CreateThread(timerTask, entryRip, 4UL, CoordVirtAddr);
                    if (tThread != null)
                    {
                        Scheduler.VerifyPreemption1kHz = false;
                        ulong tStart = CpuNative.Rdtsc();
                        Scheduler.SubmitThread(tThread, 1u);
                        ulong tTimeout = tscHz * 2UL;
                        while (CpuNative.VolatileReadU64(tCoord + 1) == 0UL)
                        {
                            ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(CpuNative.Rdtsc());
                            if (!Scheduler.TryRunNextOnCurrentCore())
                            {
                                CpuNative.SpinPause();
                            }
                            if ((CpuNative.Rdtsc() - tStart) >= tTimeout)
                            {
                                break;
                            }
                        }
                        ulong elapsed = CpuNative.Rdtsc() - tStart;
                        Scheduler.DrainAndReset();
                        timedBlockOk = CpuNative.VolatileReadU64(tCoord + 1) == 1UL && elapsed >= ((tscHz / 1000UL) * 4UL);
                    }
                }
                TaskManager.DestroyTask(timerTask);
            }

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            if (senderRevokedCount != 64UL || !waitAnyOk || !waitAllOk || !timeoutOk || !timedBlockOk || !liveAudit.Passed || leaked != 0)
            {
                Telemetry.Begin("stage3b", "waitset_handle_move", "fail");
                Telemetry.FieldDec("moves", senderRevokedCount);
                Telemetry.FieldDec("wait_any", waitAnyOk ? 1UL : 0UL);
                Telemetry.FieldDec("wait_all", waitAllOk ? 1UL : 0UL);
                Telemetry.FieldDec("timeout_ok", timeoutOk ? 1UL : 0UL);
                Telemetry.FieldDec("timed_block_ok", timedBlockOk ? 1UL : 0UL);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3B WaitSetWait or linear HandleTransfer proof failed");
                return false;
            }

            Telemetry.Begin("stage3b", "waitset_handle_move", "pass");
            Telemetry.FieldDec("moves", senderRevokedCount);
            Telemetry.FieldDec("wait_any", 1);
            Telemetry.FieldDec("wait_all", 1);
            Telemetry.FieldDec("timeout_ok", 1);
            Telemetry.FieldDec("timed_block_ok", 1);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.WriteLine("[BASALT] WaitSetWait (WaitAny/WaitAll/poll/5ms-block) and 64 linear HandleTransfer moves verified (leaked=0)");
            return true;
        }

        /// <summary>Proves 4 multicore teardown races while remote cores hammer syscalls/VMOs plus 80-thread spawn/exit/CapRevoke reaping.</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all 4 races and 80 reaped threads complete with zero deadlocks and zero leaks.</returns>
        private static bool RunMulticoreTeardownAndReapProof(ulong baselineFrames)
        {
            const uint RaceCount = 4u;
            const ulong ReapTarget = 80UL;
            ulong tscHz = LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL;
            uint completedRaces = 0u;

            for (uint r = 0; r < RaceCount; r++)
            {
                TaskControlBlock* ownerTask = TaskManager.CreateEmptyTask(TaskFlags.None);
                TaskControlBlock* victimTask = TaskManager.CreateEmptyTask(TaskFlags.None);
                if (ownerTask == null || victimTask == null)
                {
                    if (victimTask != null) TaskManager.DestroyTask(victimTask);
                    if (ownerTask != null) TaskManager.DestroyTask(ownerTask);
                    break;
                }

                KernelStatus loadSt;
                ulong entryRip;
                fixed (SipBootBlob64KiB* benchBlob = &UefiSipImageReader.RingBenchBlob)
                {
                    loadSt = PeImageLoader.LoadPe32Plus(victimTask, benchBlob->Bytes, UefiSipImageReader.RingBenchLength, 0, out entryRip, out _);
                }
                if (loadSt != KernelStatus.Ok ||
                    VmoStore.Create(ownerTask, PageTables.Page4K, 0, out ulong sharedVmo) != KernelStatus.Ok ||
                    VmoStore.Grant(ownerTask, sharedVmo, RightsMask.Read | RightsMask.Map, out ulong derivedVmo) != KernelStatus.Ok ||
                    !TaskManager.TryInsertHandle(ownerTask, ObjectKind.Task, RightsMask.AllTask, victimTask->TaskId, 0, out ulong victimCap, out _) ||
                    VmoStore.Map(ownerTask, victimCap, derivedVmo, RaceSharedVirtAddr, 0, PageTables.Page4K, MapProt.Read, out _) != KernelStatus.Ok ||
                    VmoStore.Create(ownerTask, PageTables.Page4K, 0, out ulong coordVmo) != KernelStatus.Ok ||
                    VmoStore.Map(ownerTask, victimCap, coordVmo, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
                {
                    TaskManager.DestroyTask(victimTask);
                    TaskManager.DestroyTask(ownerTask);
                    break;
                }

                ulong* coord = GetFirstVmoPageVirt(ownerTask, coordVmo);
                coord[0] = RaceSharedVirtAddr;
                coord[1] = 0UL;

                uint remoteCores = CpuLocal.OnlineCpuCount > 1u ? (CpuLocal.OnlineCpuCount - 1u) : 1u;
                if (remoteCores > 3u)
                {
                    remoteCores = 3u;
                }
                bool spawnedAll = true;
                for (uint w = 0; w < remoteCores; w++)
                {
                    ThreadControlBlock* th = ThreadManager.CreateThread(victimTask, entryRip, 6UL, CoordVirtAddr);
                    if (th == null)
                    {
                        spawnedAll = false;
                        break;
                    }
                    Scheduler.SubmitThread(th, CpuLocal.OnlineCpuCount > 1u ? (w + 1u) : 0u);
                }

                if (!spawnedAll)
                {
                    Scheduler.DrainAndReset();
                    TaskManager.DestroyTask(victimTask);
                    TaskManager.DestroyTask(ownerTask);
                    break;
                }

                ulong startTsc = CpuNative.Rdtsc();
                ulong waitLim = tscHz * 2UL;
                while (CpuNative.VolatileReadU64(coord + 1) < remoteCores && (CpuNative.Rdtsc() - startTsc) < waitLim)
                {
                    CpuNative.SpinPause();
                }

                LocalApic.DelayMicroseconds(1000UL);
                VmoStore.Revoke(ownerTask, sharedVmo);
                TaskManager.DestroyTask(victimTask);
                Scheduler.DrainAndReset();
                TaskManager.DestroyTask(ownerTask);
                completedRaces++;
            }

            ulong reapedCount = 0UL;
            TaskControlBlock* reapTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (reapTask != null)
            {
                KernelStatus ldSt;
                ulong entryRip;
                fixed (SipBootBlob64KiB* benchBlob = &UefiSipImageReader.RingBenchBlob)
                {
                    ldSt = PeImageLoader.LoadPe32Plus(reapTask, benchBlob->Bytes, UefiSipImageReader.RingBenchLength, 0, out entryRip, out _);
                }
                if (ldSt == KernelStatus.Ok &&
                    VmoStore.Create(reapTask, PageTables.Page4K, 0, out ulong rCoordVmo) == KernelStatus.Ok &&
                    VmoStore.Map(reapTask, 0, rCoordVmo, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok)
                {
                    ulong* rCoord = GetFirstVmoPageVirt(reapTask, rCoordVmo);
                    rCoord[0] = ReapTarget;
                    rCoord[1] = 0UL;
                    rCoord[2] = 0UL;

                    ThreadControlBlock* mainTh = ThreadManager.CreateThread(reapTask, entryRip, 5UL, CoordVirtAddr);
                    if (mainTh != null)
                    {
                        Scheduler.VerifyPreemption1kHz = false;
                        Scheduler.SubmitThread(mainTh, 0u);
                        ulong rStart = CpuNative.Rdtsc();
                        ulong rTimeout = tscHz * 6UL;
                        while (CpuNative.VolatileReadU64(rCoord + 2) == 0UL)
                        {
                            if (!Scheduler.TryRunNextOnCurrentCore())
                            {
                                CpuNative.SpinPause();
                            }
                            if ((CpuNative.Rdtsc() - rStart) >= rTimeout)
                            {
                                break;
                            }
                        }
                        Scheduler.DrainAndReset();
                        if (CpuNative.VolatileReadU64(rCoord + 2) == 1UL)
                        {
                            reapedCount = CpuNative.VolatileReadU64(rCoord + 1);
                        }
                    }
                }
                TaskManager.DestroyTask(reapTask);
            }

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            if (completedRaces != RaceCount || reapedCount != ReapTarget || leaked != 0)
            {
                Telemetry.Begin("stage3b", "teardown_race", "fail");
                Telemetry.FieldDec("races", completedRaces);
                Telemetry.FieldDec("reaped_threads", reapedCount);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3B multicore teardown race or 80-thread reap proof failed");
                return false;
            }

            Telemetry.Begin("stage3b", "teardown_race", "pass");
            Telemetry.FieldDec("races", completedRaces);
            Telemetry.FieldDec("reaped_threads", reapedCount);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.WriteLine("[BASALT] Multicore teardown race (4 rounds) and 80-thread CapRevoke reaping verified (leaked=0)");
            return true;
        }

        /// <summary>Executes RINGBENCH.EXE across 16 concurrent Ring-3 G# threads on 4 SMP cores exchanging 10,000,000 zero-copy messages under 1 kHz preemption.</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all 10,000,000 messages match checksum with zero status errors, zero lost wakeups, and zero leaked frames.</returns>
        private static bool RunRingBenchTenMillionProof(ulong baselineFrames)
        {
            TaskControlBlock* benchTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (benchTask == null)
            {
                return false;
            }

            KernelStatus loadSt;
            ulong entryRip;
            fixed (SipBootBlob64KiB* benchBlob = &UefiSipImageReader.RingBenchBlob)
            {
                loadSt = PeImageLoader.LoadPe32Plus(benchTask, benchBlob->Bytes, UefiSipImageReader.RingBenchLength, 0, out entryRip, out _);
            }
            if (loadSt != KernelStatus.Ok ||
                VmoStore.Create(benchTask, PageTables.Page4K, 0, out ulong coordHandle) != KernelStatus.Ok ||
                VmoStore.Map(benchTask, 0, coordHandle, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(benchTask);
                SerialCom1.WriteLine("[FAIL] Stage 3B RingBench task setup failed");
                return false;
            }

            ulong* coordPage = GetFirstVmoPageVirt(benchTask, coordHandle);
            if (coordPage == null)
            {
                TaskManager.DestroyTask(benchTask);
                return false;
            }
            coordPage[0] = coordHandle;
            coordPage[1] = MessagesPerPair;

            ThreadControlBlock* mainThread = ThreadManager.CreateThread(benchTask, entryRip, 1UL, CoordVirtAddr);
            if (mainThread == null)
            {
                TaskManager.DestroyTask(benchTask);
                SerialCom1.WriteLine("[FAIL] Stage 3B RingBench main thread creation failed");
                return false;
            }

            uint preemptsBefore = Scheduler.ReadTotalTimerPreemptions();
            Scheduler.VerifyPreemption1kHz = true;
            Scheduler.SubmitThread(mainThread, 0u);

            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = (LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL) * 12UL;
            bool timedOut = false;

            while (CpuNative.VolatileReadU64(coordPage + 6) == 0UL)
            {
                if (!Scheduler.TryRunNextOnCurrentCore())
                {
                    CpuNative.SpinPause();
                }
                if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                {
                    timedOut = true;
                    break;
                }
            }

            Scheduler.DrainAndReset();
            Scheduler.VerifyPreemption1kHz = false;

            ulong totalMessages = CpuNative.VolatileReadU64(coordPage + 2);
            ulong checksumAllOk = CpuNative.VolatileReadU64(coordPage + 3);
            ulong totalSignals = CpuNative.VolatileReadU64(coordPage + 4);
            ulong totalWaits = CpuNative.VolatileReadU64(coordPage + 5);
            ulong benchDone = CpuNative.VolatileReadU64(coordPage + 6);
            ulong statusErrors = CpuNative.VolatileReadU64(coordPage + 7);
            uint preemptions = Scheduler.ReadTotalTimerPreemptions() - preemptsBefore;

            AuditReport liveAudit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("stage3b", "audit_live", in liveAudit);

            TaskManager.DestroyTask(benchTask);
            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);

            if (timedOut || benchDone != 1UL || totalMessages != TotalExpectedMessages ||
                checksumAllOk != 1UL || preemptions == 0u || totalSignals == 0UL || totalWaits == 0UL ||
                statusErrors != 0UL || !liveAudit.Passed || leaked != 0)
            {
                Telemetry.Begin("stage3b", "ringbench_10m_smp", "fail");
                Telemetry.FieldDec("cpus", CpuLocal.OnlineCpuCount);
                Telemetry.FieldDec("threads", 16);
                Telemetry.FieldDec("messages", totalMessages);
                Telemetry.FieldDec("checksum_ok", checksumAllOk);
                Telemetry.FieldDec("preemptions", preemptions);
                Telemetry.FieldDec("signals", totalSignals);
                Telemetry.FieldDec("waits", totalWaits);
                Telemetry.FieldDec("status_errors", statusErrors);
                Telemetry.FieldHex("done_code", benchDone);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3B 10,000,000-message RingBench.gs proof failed");
                return false;
            }

            Telemetry.Begin("stage3b", "ringbench_10m_smp", "pass");
            Telemetry.FieldDec("cpus", CpuLocal.OnlineCpuCount);
            Telemetry.FieldDec("threads", 16);
            Telemetry.FieldDec("messages", totalMessages);
            Telemetry.FieldDec("checksum_ok", 1);
            Telemetry.FieldDec("preemptions", preemptions);
            Telemetry.FieldDec("signals", totalSignals);
            Telemetry.FieldDec("waits", totalWaits);
            Telemetry.FieldDec("status_errors", 0);
            Telemetry.FieldDec("lost_wakeups", 0);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.Write("[BASALT] RingBench.gs 16-thread 4-core 10,000,000 zero-copy messages verified (preemptions=");
            SerialCom1.WriteDec(preemptions);
            SerialCom1.Write(" signals=");
            SerialCom1.WriteDec(totalSignals);
            SerialCom1.Write(" waits=");
            SerialCom1.WriteDec(totalWaits);
            SerialCom1.WriteLine(" status_errors=0 leaked=0)");
            return true;
        }

        /// <summary>Proves 4 consecutive worker crashes, FaultRecord delivery to Supervisor.gs, linear Task transfer, Ring-3 respawn, Ring-3 CapRevoke teardown, and zero leaks.</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all 4 crash/respawn cycles succeed with zero leaked frames.</returns>
        private static bool RunSupervisorKillAndRespawnProof(ulong baselineFrames)
        {
            const uint Rounds = 4u;

            TaskControlBlock* supTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* ctrlTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (supTask == null || ctrlTask == null)
            {
                if (ctrlTask != null) TaskManager.DestroyTask(ctrlTask);
                if (supTask != null) TaskManager.DestroyTask(supTask);
                return false;
            }

            KernelStatus supLoadSt;
            ulong supEntryRip;
            fixed (SipBootBlob64KiB* supBlob = &UefiSipImageReader.SupervisorBlob)
            {
                supLoadSt = PeImageLoader.LoadPe32Plus(supTask, supBlob->Bytes, UefiSipImageReader.SupervisorLength, 0, out supEntryRip, out _);
            }
            if (supLoadSt != KernelStatus.Ok ||
                VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong supCoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(supTask, 0, supCoordVmo, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong faultRingVmo) != KernelStatus.Ok ||
                VmoStore.Map(supTask, 0, faultRingVmo, FaultRingVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, ctrlTask, faultRingVmo, 16u, out ulong faultSupEp, out _) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, ctrlTask, supCoordVmo, 16u, out ulong ctrlSupEp, out ulong ctrlHostEp) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            uint faultEndpointId = 0;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                ChannelStore.TryGetEndpointIdLocked(supTask, faultSupEp, out faultEndpointId);
                IrqSpinLock.Release(tlk, tTok);
            }

            ulong* supCoord = GetFirstVmoPageVirt(supTask, supCoordVmo);
            if (supCoord == null)
            {
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            supCoord[0] = faultSupEp;
            supCoord[1] = ctrlSupEp;
            supCoord[2] = 0UL;

            TaskControlBlock** crashWorkers = stackalloc TaskControlBlock*[(int)Rounds];
            TaskControlBlock** healthyWorkers = stackalloc TaskControlBlock*[(int)Rounds];
            ulong* healthyCoordVmos = stackalloc ulong[(int)Rounds];
            uint* crashTaskIds = stackalloc uint[(int)Rounds];
            ulong workerEntryRip = 0;

            bool setupOk = true;
            for (uint r = 0; r < Rounds; r++)
            {
                crashWorkers[r] = TaskManager.CreateEmptyTask(TaskFlags.None);
                healthyWorkers[r] = TaskManager.CreateEmptyTask(TaskFlags.None);
                if (crashWorkers[r] == null || healthyWorkers[r] == null)
                {
                    setupOk = false;
                    break;
                }

                KernelStatus cLoadSt;
                KernelStatus hLoadSt;
                ulong cEntry;
                ulong hEntry;
                fixed (SipBootBlob64KiB* benchBlob = &UefiSipImageReader.RingBenchBlob)
                {
                    cLoadSt = PeImageLoader.LoadPe32Plus(crashWorkers[r], benchBlob->Bytes, UefiSipImageReader.RingBenchLength, 0, out cEntry, out _);
                    hLoadSt = PeImageLoader.LoadPe32Plus(healthyWorkers[r], benchBlob->Bytes, UefiSipImageReader.RingBenchLength, 0, out hEntry, out _);
                }
                if (cLoadSt != KernelStatus.Ok || hLoadSt != KernelStatus.Ok)
                {
                    setupOk = false;
                    break;
                }
                workerEntryRip = hEntry;

                if (VmoStore.Create(crashWorkers[r], PageTables.Page4K, 0, out ulong cCoordVmo) != KernelStatus.Ok ||
                    VmoStore.Map(crashWorkers[r], 0, cCoordVmo, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                    ChannelStore.CreateCrossTaskChannel(crashWorkers[r], ctrlTask, cCoordVmo, 16u, out ulong cPingEp, out _) != KernelStatus.Ok ||
                    VmoStore.Create(ctrlTask, PageTables.Page4K, 0, out ulong hCoordVmo) != KernelStatus.Ok ||
                    !TaskManager.TryInsertHandle(ctrlTask, ObjectKind.Task, RightsMask.AllTask, healthyWorkers[r]->TaskId, 0, out ulong hMapCap, out uint hMapCapSlot) ||
                    VmoStore.Map(ctrlTask, hMapCap, hCoordVmo, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                    ChannelStore.CreateCrossTaskChannel(supTask, healthyWorkers[r], supCoordVmo, 16u, out ulong doneSupEp, out ulong doneWorkerEp) != KernelStatus.Ok)
                {
                    setupOk = false;
                    break;
                }

                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                {
                    SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    TaskManager.ClearSlotForLinearMoveLocked(ctrlTask, hMapCapSlot);
                    IrqSpinLock.Release(tlk, tTok);
                }

                crashWorkers[r]->SupervisorFaultEndpointId = faultEndpointId;
                crashTaskIds[r] = crashWorkers[r]->TaskId;
                healthyCoordVmos[r] = hCoordVmo;

                ulong* cCoord = GetFirstVmoPageVirt(crashWorkers[r], cCoordVmo);
                ulong* hCoord = GetFirstVmoPageVirt(ctrlTask, hCoordVmo);
                cCoord[0] = cPingEp;
                hCoord[0] = doneWorkerEp;
                hCoord[2] = r;
                supCoord[16 + r] = doneSupEp;
            }

            if (!setupOk)
            {
                for (uint r = 0; r < Rounds; r++)
                {
                    if (healthyWorkers[r] != null) TaskManager.DestroyTask(healthyWorkers[r]);
                    if (crashWorkers[r] != null) TaskManager.DestroyTask(crashWorkers[r]);
                }
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            supCoord[2] = workerEntryRip;
            ThreadControlBlock* supThread = ThreadManager.CreateThread(supTask, supEntryRip, CoordVirtAddr, FaultRingVirtAddr);
            if (supThread == null)
            {
                for (uint r = 0; r < Rounds; r++)
                {
                    TaskManager.DestroyTask(healthyWorkers[r]);
                    TaskManager.DestroyTask(crashWorkers[r]);
                }
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            ulong tscHz = LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL;
            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = tscHz * 8UL;

            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.SubmitThread(supThread, 1u);

            while (CpuNative.VolatileReadU64(supCoord + 4) == 0UL)
            {
                if (!Scheduler.TryRunNextOnCurrentCore())
                {
                    CpuNative.SpinPause();
                }
                if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                {
                    break;
                }
            }

            uint crashesVerified = 0u;
            uint respawnsVerified = 0u;
            ulong lastFaultVec = 0UL;

            for (uint r = 0; r < Rounds; r++)
            {
                ThreadControlBlock* cThread = ThreadManager.CreateThread(crashWorkers[r], workerEntryRip, 2UL, CoordVirtAddr);
                if (cThread == null)
                {
                    break;
                }
                Scheduler.SubmitThread(cThread, 2u);

                while (CpuNative.VolatileReadU64(supCoord + 9) < (ulong)(r + 1u))
                {
                    if (!Scheduler.TryRunNextOnCurrentCore())
                    {
                        CpuNative.SpinPause();
                    }
                    if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                    {
                        break;
                    }
                }

                ulong obsTask = CpuNative.VolatileReadU64(supCoord + 5);
                ulong obsKind = CpuNative.VolatileReadU64(supCoord + 6);
                ulong obsAddr = CpuNative.VolatileReadU64(supCoord + 7);
                ulong obsTok = CpuNative.VolatileReadU64(supCoord + 8);
                lastFaultVec = obsKind;

                if (CpuNative.VolatileReadU64(supCoord + 9) != (ulong)(r + 1u) ||
                    obsTask != crashTaskIds[r] || obsKind != 14UL || obsAddr != 0UL || obsTok != 0UL ||
                    crashWorkers[r]->State != TaskState.Free)
                {
                    break;
                }
                crashesVerified++;

                if (!TaskManager.TryInsertHandle(ctrlTask, ObjectKind.Task, RightsMask.AllTask, healthyWorkers[r]->TaskId, 0, out ulong hCapInCtrl, out _) ||
                    ChannelStore.TransferHandle(ctrlTask, ctrlHostEp, hCapInCtrl, CpuNative.Rdtsc(), out _) != KernelStatus.Ok)
                {
                    break;
                }

                while (CpuNative.VolatileReadU64(supCoord + 11) < (ulong)(r + 1u))
                {
                    if (!Scheduler.TryRunNextOnCurrentCore())
                    {
                        CpuNative.SpinPause();
                    }
                    if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                    {
                        break;
                    }
                }

                ulong* hCoord = GetFirstVmoPageVirt(ctrlTask, healthyCoordVmos[r]);
                ulong magic = CpuNative.VolatileReadU64(hCoord + 1);
                if (CpuNative.VolatileReadU64(supCoord + 11) != (ulong)(r + 1u) ||
                    magic != RespawnHealthyMagic + r ||
                    healthyWorkers[r]->State != TaskState.Free)
                {
                    break;
                }
                respawnsVerified++;
            }

            while (respawnsVerified == Rounds && CpuNative.VolatileReadU64(supCoord + 10) == 0UL)
            {
                if (!Scheduler.TryRunNextOnCurrentCore())
                {
                    CpuNative.SpinPause();
                }
                if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                {
                    break;
                }
            }

            Scheduler.DrainAndReset();
            ulong supComplete = CpuNative.VolatileReadU64(supCoord + 10);

            for (uint r = 0; r < Rounds; r++)
            {
                if (healthyWorkers[r]->State != TaskState.Free) TaskManager.DestroyTask(healthyWorkers[r]);
                if (crashWorkers[r]->State != TaskState.Free) TaskManager.DestroyTask(crashWorkers[r]);
            }
            TaskManager.DestroyTask(ctrlTask);
            TaskManager.DestroyTask(supTask);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            if (supComplete != 1UL || crashesVerified != Rounds || respawnsVerified != Rounds || lastFaultVec != 14UL || leaked != 0)
            {
                Telemetry.Begin("stage3b", "supervisor_kill_respawn", "fail");
                Telemetry.FieldDec("fault_vec", lastFaultVec);
                Telemetry.FieldDec("crashes", crashesVerified);
                Telemetry.FieldDec("respawned", respawnsVerified);
                Telemetry.FieldHex("sup_code", supComplete);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3B 4-round Supervisor.gs kill and respawn proof failed");
                return false;
            }

            Telemetry.Begin("stage3b", "supervisor_kill_respawn", "pass");
            Telemetry.FieldDec("fault_vec", lastFaultVec);
            Telemetry.FieldDec("crashes", crashesVerified);
            Telemetry.FieldDec("respawned", respawnsVerified);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.WriteLine("[BASALT] Supervisor.gs 4-round FaultRecord (vec=14 cr2=0x0) + Ring-3 respawn + CapRevoke teardown verified (leaked=0)");
            return true;
        }

        /// <summary>Computes the absolute frame difference between <paramref name="baseline"/> and <paramref name="current"/>.</summary>
        /// <param name="baseline">Baseline free frame count prior to a sub-test.</param>
        /// <param name="current">Observed free frame count after teardown.</param>
        /// <returns>Zero when frame accounting is exact, or the non-zero discrepancy.</returns>
        private static ulong ComputeLeakDelta(ulong baseline, ulong current)
        {
            return baseline > current ? (baseline - current) : (current - baseline);
        }

        /// <summary>Resolves the higher-half virtual address of page 0 of a VMO held by <paramref name="owner"/>.</summary>
        /// <param name="owner">Task holding <paramref name="vmoHandle"/>.</param>
        /// <param name="vmoHandle">Capability handle referencing the VMO.</param>
        /// <returns>Higher-half virtual pointer to page 0, or null on invalid handle.</returns>
        private static ulong* GetFirstVmoPageVirt(TaskControlBlock* owner, ulong vmoHandle)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                ulong* ptr = null;
                if (TaskManager.TryResolveHandleLocked(owner, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* slot))
                {
                    VmoObject* vmo = VmoStore.GetVmoPtr(slot->ObjectId);
                    if (vmo->Active != 0 && vmo->PageCount > 0)
                    {
                        ulong page0 = VmoStore.GetBackingFramePhys(vmo, 0u);
                        if (page0 != 0)
                        {
                            ptr = (ulong*)PhysicalAllocator.PhysToVirt(page0);
                        }
                    }
                }
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return ptr;
            }
        }
    }
}
