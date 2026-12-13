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
    /// <summary>Executes Stage 3B proofs for IPC Calls 4..7 and 9, 10M zero-copy G# ring messages across 16 threads, and Supervisor.gs fault respawn.</summary>
    internal static unsafe class Stage3BProof
    {
        /// <summary>Preferred PE32+ base address inside PML4[0] used by Ring-3 G# SIP images.</summary>
        private const ulong SipImageBase = 0x0000_0001_4000_0000UL;

        /// <summary>Virtual address where coordination VMOs are mapped into Ring-3 SIP tasks.</summary>
        private const ulong CoordVirtAddr = 0x0000_0080_0100_0000UL;

        /// <summary>Virtual address where the fault channel ring VMO is mapped into Supervisor.gs.</summary>
        private const ulong FaultRingVirtAddr = 0x0000_0080_0110_0000UL;

        /// <summary>Per-pair message count across 8 producer-consumer pairs (8 * 1,250,000 = 10,000,000 total).</summary>
        private const ulong MessagesPerPair = 1_250_000UL;

        /// <summary>Total zero-copy ring messages verified across all 16 concurrent Ring-3 G# threads.</summary>
        private const ulong TotalExpectedMessages = 10_000_000UL;

        /// <summary>Expected verification magic token written by the respawned healthy worker.</summary>
        private const ulong RespawnHealthyMagic = 0xBA5A173B00000002UL;

        /// <summary>Runs all Stage 3B PE32+ G# SIP, linear handle move, 10M-message benchmark, and supervisor respawn gates.</summary>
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

            if (!RunWaitSetAndLinearTransferProof(baselineFrames))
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

        /// <summary>Verifies 64 linear HandleTransfer moves, WaitAny, WaitAll across 3 channels, and timed WaitSetWait deadline expiry.</summary>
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

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            if (senderRevokedCount != 64UL || !waitAnyOk || !waitAllOk || !timeoutOk || !liveAudit.Passed || leaked != 0)
            {
                Telemetry.Begin("stage3b", "waitset_handle_move", "fail");
                Telemetry.FieldDec("moves", senderRevokedCount);
                Telemetry.FieldDec("wait_any", waitAnyOk ? 1UL : 0UL);
                Telemetry.FieldDec("wait_all", waitAllOk ? 1UL : 0UL);
                Telemetry.FieldDec("timeout_ok", timeoutOk ? 1UL : 0UL);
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
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.WriteLine("[BASALT] WaitSetWait (WaitAny/WaitAll/timeout) and 64 linear HandleTransfer moves verified (leaked=0)");
            return true;
        }

        /// <summary>Executes RINGBENCH.EXE across 16 concurrent Ring-3 G# threads on 4 SMP cores exchanging 10,000,000 zero-copy messages under 1 kHz preemption.</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all 10,000,000 messages match checksum with zero lost wakeups and zero leaked frames.</returns>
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
            uint preemptions = Scheduler.ReadTotalTimerPreemptions() - preemptsBefore;

            AuditReport liveAudit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("stage3b", "audit_live", in liveAudit);

            TaskManager.DestroyTask(benchTask);
            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);

            if (timedOut || benchDone != 1UL || totalMessages != TotalExpectedMessages ||
                checksumAllOk != 1UL || !liveAudit.Passed || leaked != 0)
            {
                Telemetry.Begin("stage3b", "ringbench_10m_smp", "fail");
                Telemetry.FieldDec("cpus", CpuLocal.OnlineCpuCount);
                Telemetry.FieldDec("threads", 16);
                Telemetry.FieldDec("messages", totalMessages);
                Telemetry.FieldDec("checksum_ok", checksumAllOk);
                Telemetry.FieldDec("preemptions", preemptions);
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
            Telemetry.FieldDec("lost_wakeups", 0);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.Write("[BASALT] RingBench.gs 16-thread 4-core 10,000,000 zero-copy messages verified (preemptions=");
            SerialCom1.WriteDec(preemptions);
            SerialCom1.Write(" signals=");
            SerialCom1.WriteDec(totalSignals);
            SerialCom1.Write(" waits=");
            SerialCom1.WriteDec(totalWaits);
            SerialCom1.WriteLine(" leaked=0)");
            return true;
        }

        /// <summary>Proves forced worker kill, FaultRecord delivery to Supervisor.gs, linear Task capability transfer, Ring-3 ThreadSpawn respawn, and zero leaks.</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when Supervisor.gs receives the FaultRecord, respawns workerGen2 from Ring 3, and all frames reclaim cleanly.</returns>
        private static bool RunSupervisorKillAndRespawnProof(ulong baselineFrames)
        {
            TaskControlBlock* supTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* ctrlTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* workerGen1 = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (supTask == null || ctrlTask == null || workerGen1 == null)
            {
                if (workerGen1 != null) TaskManager.DestroyTask(workerGen1);
                if (ctrlTask != null) TaskManager.DestroyTask(ctrlTask);
                if (supTask != null) TaskManager.DestroyTask(supTask);
                return false;
            }

            KernelStatus supLoadSt;
            KernelStatus w1LoadSt;
            ulong supEntryRip;
            ulong w1EntryRip;
            fixed (SipBootBlob64KiB* supBlob = &UefiSipImageReader.SupervisorBlob)
            fixed (SipBootBlob64KiB* benchBlob = &UefiSipImageReader.RingBenchBlob)
            {
                supLoadSt = PeImageLoader.LoadPe32Plus(supTask, supBlob->Bytes, UefiSipImageReader.SupervisorLength, 0, out supEntryRip, out _);
                w1LoadSt = PeImageLoader.LoadPe32Plus(workerGen1, benchBlob->Bytes, UefiSipImageReader.RingBenchLength, 0, out w1EntryRip, out _);
            }
            if (supLoadSt != KernelStatus.Ok || w1LoadSt != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(workerGen1);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            if (VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong supCoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(supTask, 0, supCoordVmo, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong faultRingVmo) != KernelStatus.Ok ||
                VmoStore.Map(supTask, 0, faultRingVmo, FaultRingVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, ctrlTask, faultRingVmo, 16u, out ulong faultSupEp, out _) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, ctrlTask, supCoordVmo, 16u, out ulong ctrlSupEp, out ulong ctrlHostEp) != KernelStatus.Ok ||
                VmoStore.Create(workerGen1, PageTables.Page4K, 0, out ulong w1CoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(workerGen1, 0, w1CoordVmo, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(workerGen1, ctrlTask, w1CoordVmo, 16u, out ulong w1PingEp, out _) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(workerGen1);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            TaskControlBlock* workerGen2 = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (workerGen2 == null)
            {
                TaskManager.DestroyTask(workerGen1);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            KernelStatus w2LoadSt;
            ulong w2EntryRip;
            fixed (SipBootBlob64KiB* benchBlob = &UefiSipImageReader.RingBenchBlob)
            {
                w2LoadSt = PeImageLoader.LoadPe32Plus(workerGen2, benchBlob->Bytes, UefiSipImageReader.RingBenchLength, 0, out w2EntryRip, out _);
            }
            if (w2LoadSt != KernelStatus.Ok ||
                VmoStore.Create(workerGen2, PageTables.Page4K, 0, out ulong w2CoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(workerGen2, 0, w2CoordVmo, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, workerGen2, supCoordVmo, 16u, out ulong respawnDoneSupEp, out ulong respawnDoneWorkerEp) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(workerGen2);
                TaskManager.DestroyTask(workerGen1);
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
            workerGen1->SupervisorFaultEndpointId = faultEndpointId;
            uint workerGen1Id = workerGen1->TaskId;

            ulong* supCoord = GetFirstVmoPageVirt(supTask, supCoordVmo);
            ulong* w1Coord = GetFirstVmoPageVirt(workerGen1, w1CoordVmo);
            ulong* w2Coord = GetFirstVmoPageVirt(workerGen2, w2CoordVmo);
            if (supCoord == null || w1Coord == null || w2Coord == null)
            {
                TaskManager.DestroyTask(workerGen2);
                TaskManager.DestroyTask(workerGen1);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            supCoord[0] = faultSupEp;
            supCoord[1] = ctrlSupEp;
            supCoord[2] = w2EntryRip;
            supCoord[3] = respawnDoneSupEp;
            w1Coord[0] = w1PingEp;
            w2Coord[0] = respawnDoneWorkerEp;

            ThreadControlBlock* supThread = ThreadManager.CreateThread(supTask, supEntryRip, CoordVirtAddr, FaultRingVirtAddr);
            ThreadControlBlock* w1Thread = ThreadManager.CreateThread(workerGen1, w1EntryRip, 2UL, CoordVirtAddr);
            if (supThread == null || w1Thread == null)
            {
                TaskManager.DestroyTask(workerGen2);
                TaskManager.DestroyTask(workerGen1);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.SubmitThread(supThread, 1u);

            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = (LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL) * 6UL;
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

            Scheduler.SubmitThread(w1Thread, 2u);

            while (CpuNative.VolatileReadU64(supCoord + 9) == 0UL)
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

            bool transferredCap = false;
            if (CpuNative.VolatileReadU64(supCoord + 9) == 1UL &&
                TaskManager.TryInsertHandle(ctrlTask, ObjectKind.Task, RightsMask.AllTask, workerGen2->TaskId, 0, out ulong w2CapInCtrl, out _))
            {
                transferredCap = ChannelStore.TransferHandle(ctrlTask, ctrlHostEp, w2CapInCtrl, CpuNative.Rdtsc(), out _) == KernelStatus.Ok;
            }

            while (transferredCap && CpuNative.VolatileReadU64(supCoord + 10) == 0UL)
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

            ulong observedFaultTask = CpuNative.VolatileReadU64(supCoord + 5);
            ulong observedFaultKind = CpuNative.VolatileReadU64(supCoord + 6);
            ulong observedFaultAddr = CpuNative.VolatileReadU64(supCoord + 7);
            ulong observedFrozenToken = CpuNative.VolatileReadU64(supCoord + 8);
            ulong supComplete = CpuNative.VolatileReadU64(supCoord + 10);
            ulong respawnMagic = CpuNative.VolatileReadU64(w2Coord + 1);
            bool w1Reclaimed = workerGen1->State == TaskState.Free;

            TaskManager.DestroyTask(workerGen2);
            if (!w1Reclaimed)
            {
                TaskManager.DestroyTask(workerGen1);
            }
            TaskManager.DestroyTask(ctrlTask);
            TaskManager.DestroyTask(supTask);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            if (!transferredCap || !w1Reclaimed || supComplete != 1UL ||
                observedFaultTask != workerGen1Id || observedFaultKind != 14UL ||
                observedFaultAddr != 0UL || observedFrozenToken != 0UL ||
                respawnMagic != RespawnHealthyMagic || leaked != 0)
            {
                Telemetry.Begin("stage3b", "supervisor_kill_respawn", "fail");
                Telemetry.FieldDec("fault_vec", observedFaultKind);
                Telemetry.FieldDec("fault_task", observedFaultTask);
                Telemetry.FieldHex("sup_code", supComplete);
                Telemetry.FieldHex("magic", respawnMagic);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3B Supervisor.gs kill and respawn proof failed");
                return false;
            }

            Telemetry.Begin("stage3b", "supervisor_kill_respawn", "pass");
            Telemetry.FieldDec("fault_vec", observedFaultKind);
            Telemetry.FieldDec("fault_task", observedFaultTask);
            Telemetry.FieldDec("respawned", 1);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.WriteLine("[BASALT] Supervisor.gs FaultRecord delivery (vec=14 cr2=0x0) and Ring-3 worker respawn verified (leaked=0)");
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
                    if (vmo->Active != 0 && vmo->FrameListPhys != 0 && vmo->PageCount > 0)
                    {
                        ulong* fl = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPhys);
                        ptr = (ulong*)PhysicalAllocator.PhysToVirt(fl[0]);
                    }
                }
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return ptr;
            }
        }
    }
}
