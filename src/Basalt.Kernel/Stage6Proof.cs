using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel
{
    /// <summary>Executes Stage 6 Ring-0 ABI freeze qualification gates for adversarial fuzzing, 1,000x mid-DMA chaos kills, FreezeOnFault inspection, and latency budgets.</summary>
    internal static unsafe class Stage6Proof
    {
        /// <summary>Ring-3 virtual base address for AbiFuzzer and Supervisor coordination VMOs.</summary>
        private const ulong CoordBaseVirtAddr = 0x0000_0080_0100_0000UL;

        /// <summary>Ring-3 virtual base address for the Supervisor fault ring VMO.</summary>
        private const ulong SupFaultRingVirtAddr = 0x0000_0080_0110_0000UL;

        /// <summary>Ring-3 virtual base address for ChaosInspector coordination VMOs.</summary>
        private const ulong ChaosCoordVirtAddr = 0x0000_0080_0180_0000UL;

        /// <summary>Ring-3 virtual base address for NVMe driver coordination VMOs.</summary>
        private const ulong NvmeCoordVirtAddr = 0x0000_0080_0200_0000UL;

        /// <summary>Ring-3 virtual base address for shared Gate 3 target and Gate 4 ping-pong VMOs.</summary>
        private const ulong SharedVirtAddr = 0x0000_0080_0300_0000UL;

        /// <summary>Ring-3 virtual base address for the inspector read-only fault ring snapshot view.</summary>
        private const ulong SnapshotRingVirtAddr = 0x0000_0080_0310_0000UL;

        /// <summary>Ring-3 virtual base address for PICOHOST.EXE coordination VMOs.</summary>
        private const ulong PicoCoordVirtAddr = 0x0000_0070_0200_0000UL;

        /// <summary>Deterministic canary pattern base written to the unbound 4 KiB physical canary page.</summary>
        private const ulong CanaryBaseMagic = 0xCA4A5900BA5A1766UL;

        /// <summary>Total adversarial ABI fuzz invocations executed across 4 concurrent SMP workers.</summary>
        private const ulong TargetFuzzOpsPerWorker = 2_500_000UL;

        /// <summary>Total mid-DMA chaos force-kills and Supervisor.gs restarts required by Gate 2.</summary>
        private const ulong TargetChaosKills = 1000UL;

        /// <summary>Number of cross-SIP ping-pong round trips measured in Gate 4 (20,000 hops).</summary>
        private const ulong TargetIpcRounds = 10_000UL;

        /// <summary>Runs all four mandatory Stage 6 qualification gates under hardware VT-d and NVMe.</summary>
        /// <param name="seed">Deterministic 64-bit seed from <see cref="BootConfig.Seed"/>.</param>
        /// <returns>True when all four Stage 6 gates and live audits pass with zero frame leaks.</returns>
        internal static bool Run(ulong seed)
        {
            TaskManager.Initialize();
            Scheduler.Initialize();

            ulong baselineFrames = PhysicalAllocator.FreeFrameCount;
            uint nvmeId = IommuDomainStore.FindDeviceByClass(0x01, 0x08, 0x02);
            if (!IommuDomainStore.IsHardwareActive ||
                nvmeId == 0 ||
                UefiSipImageReader.AbiFuzzerLength == 0 ||
                UefiSipImageReader.ChaosInspectorLength == 0 ||
                UefiSipImageReader.NvmeDriverLength == 0 ||
                UefiSipImageReader.SupervisorLength == 0 ||
                UefiSipImageReader.PicoHostLength == 0 ||
                UefiSipImageReader.AbiClientV1Length == 0)
            {
                SerialCom1.WriteLine("[FAIL] Stage 6 requires active VT-d IOMMU, NVMe device, and all staged SIP binaries");
                return false;
            }

            if (!RunAdversarialAbiFuzzProof(nvmeId, seed, baselineFrames))
            {
                return false;
            }
            if (!RunMidDmaChaosProof(nvmeId, seed, baselineFrames))
            {
                return false;
            }
            if (!RunFreezeOnFaultInspectorProof(nvmeId, baselineFrames))
            {
                return false;
            }
            if (!RunAbiFreezeAndLatencyProof(nvmeId, baselineFrames))
            {
                return false;
            }
            if (!RunAutonomousSupervisorLifecycleProof(seed, baselineFrames))
            {
                return false;
            }
            if (!RunAbiBinaryCompatV1Proof(seed, baselineFrames))
            {
                return false;
            }

            return true;
        }

        /// <summary>Gate 1: runs 10,000,000 randomized adversarial invocations across Calls 0..14 from 4 concurrent SMP ABIFUZZ.EXE workers.</summary>
        /// <param name="nvmeId">One-based NVMe device identifier granted to worker 0 for live IOMMU fuzzing.</param>
        /// <param name="seed">Deterministic 64-bit seed.</param>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all 15 syscalls are exercised, zero unexpected Ok occur, sacrificial child faults are isolated, and zero frames leak.</returns>
        private static bool RunAdversarialAbiFuzzProof(uint nvmeId, ulong seed, ulong baselineFrames)
        {
            const int WorkerCount = 4;
            TaskControlBlock** tasks = stackalloc TaskControlBlock*[WorkerCount];
            ulong** coords = stackalloc ulong*[WorkerCount];
            ThreadControlBlock** threads = stackalloc ThreadControlBlock*[WorkerCount];

            bool setupOk = true;
            for (int i = 0; i < WorkerCount; i++)
            {
                tasks[i] = TaskManager.CreateEmptyTask(TaskFlags.None);
                coords[i] = null;
                threads[i] = null;
                if (tasks[i] == null)
                {
                    setupOk = false;
                    break;
                }

                ulong entry;
                KernelStatus loadSt;
                fixed (SipBootBlob64KiB* blob = &UefiSipImageReader.AbiFuzzerBlob)
                {
                    loadSt = PeImageLoader.LoadPe32Plus(tasks[i], blob->Bytes, UefiSipImageReader.AbiFuzzerLength, 0, out entry, out _);
                }
                ulong devCap = 0;
                if (loadSt != KernelStatus.Ok ||
                    VmoStore.Create(tasks[i], PageTables.Page4K, 0, out ulong coordVmo) != KernelStatus.Ok ||
                    VmoStore.Map(tasks[i], 0, coordVmo, CoordBaseVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                    (i == 0 && IommuDomainStore.GrantDeviceToTask(tasks[i], nvmeId, out devCap) != KernelStatus.Ok))
                {
                    setupOk = false;
                    break;
                }

                coords[i] = GetFirstVmoPageVirt(tasks[i], coordVmo);
                if (coords[i] == null)
                {
                    setupOk = false;
                    break;
                }
                coords[i][0] = TargetFuzzOpsPerWorker;
                coords[i][1] = seed;
                coords[i][2] = (ulong)i;
                coords[i][3] = devCap;
                coords[i][4] = 0UL;

                threads[i] = ThreadManager.CreateThread(tasks[i], entry, 1UL, CoordBaseVirtAddr);
                if (threads[i] == null)
                {
                    setupOk = false;
                    break;
                }
            }

            if (!setupOk)
            {
                for (int i = 0; i < WorkerCount; i++)
                {
                    if (tasks[i] != null) TaskManager.DestroyTask(tasks[i]);
                }
                return false;
            }

            ulong tscHz = GetTscHz();
            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = tscHz * 30UL;
            uint* waitGateState = stackalloc uint[WorkerCount];
            uint* waitTrackedTid = stackalloc uint[WorkerCount];
            for (int i = 0; i < WorkerCount; i++)
            {
                waitGateState[i] = 0u;
                waitTrackedTid[i] = 0u;
                CpuNative.VolatileWriteU64(coords[i] + 32, 0UL);
                CpuNative.VolatileWriteU64(coords[i] + 33, 0UL);
            }
            ulong verifiedBlockedWaits = 0UL;

            Scheduler.VerifyPreemption1kHz = false;
            for (int i = 0; i < WorkerCount; i++)
            {
                Scheduler.SubmitThread(threads[i], (uint)i);
            }

            while ((CpuNative.Rdtsc() - startTsc) < timeoutTicks)
            {
                bool allDone = true;
                for (int i = 0; i < WorkerCount; i++)
                {
                    ulong req = CpuNative.VolatileReadU64(coords[i] + 32);
                    uint gs = waitGateState[i];
                    if (gs == 0u && req == 1UL)
                    {
                        if (ChannelStore.FindActiveWaitSlotForTask(tasks[i]->TaskId, 2u, WaitMode.WaitAll, out uint tid))
                        {
                            ThreadControlBlock* wth = ThreadManager.GetThreadById(tid);
                            if (wth != null && wth->State == ThreadState.Blocked)
                            {
                                waitTrackedTid[i] = tid;
                                waitGateState[i] = 1u;
                                CpuNative.VolatileWriteU64(coords[i] + 33, 1UL);
                            }
                        }
                    }
                    else if (gs == 1u && req == 11UL)
                    {
                        ThreadControlBlock* wth = ThreadManager.GetThreadById(waitTrackedTid[i]);
                        if (!ChannelStore.IsWaitSlotActiveForThread(waitTrackedTid[i]) && (wth == null || wth->State != ThreadState.Blocked))
                        {
                            verifiedBlockedWaits++;
                            waitGateState[i] = 2u;
                            CpuNative.VolatileWriteU64(coords[i] + 33, 11UL);
                        }
                    }
                    else if (gs == 2u && req == 2UL)
                    {
                        if (ChannelStore.FindActiveWaitSlotForTask(tasks[i]->TaskId, 2u, WaitMode.WaitAll, out uint tid))
                        {
                            ThreadControlBlock* wth = ThreadManager.GetThreadById(tid);
                            if (wth != null && wth->State == ThreadState.Blocked)
                            {
                                waitTrackedTid[i] = tid;
                                waitGateState[i] = 3u;
                                CpuNative.VolatileWriteU64(coords[i] + 33, 2UL);
                            }
                        }
                    }
                    else if (gs == 3u && req == 12UL)
                    {
                        ThreadControlBlock* wth = ThreadManager.GetThreadById(waitTrackedTid[i]);
                        if (!ChannelStore.IsWaitSlotActiveForThread(waitTrackedTid[i]) && (wth == null || wth->State != ThreadState.Blocked))
                        {
                            verifiedBlockedWaits++;
                            waitGateState[i] = 4u;
                            CpuNative.VolatileWriteU64(coords[i] + 33, 12UL);
                        }
                    }
                    else if (gs == 4u && req == 3UL)
                    {
                        if (ChannelStore.FindActiveWaitSlotForTask(tasks[i]->TaskId, 1u, WaitMode.WaitAny, out uint tid))
                        {
                            ThreadControlBlock* wth = ThreadManager.GetThreadById(tid);
                            if (wth != null && wth->State == ThreadState.Blocked)
                            {
                                waitTrackedTid[i] = tid;
                                waitGateState[i] = 5u;
                                CpuNative.VolatileWriteU64(coords[i] + 33, 3UL);
                            }
                        }
                    }
                    else if (gs == 5u && req == 13UL)
                    {
                        ThreadControlBlock* wth = ThreadManager.GetThreadById(waitTrackedTid[i]);
                        if (!ChannelStore.IsWaitSlotActiveForThread(waitTrackedTid[i]) && (wth == null || wth->State != ThreadState.Blocked))
                        {
                            verifiedBlockedWaits++;
                            waitGateState[i] = 6u;
                            CpuNative.VolatileWriteU64(coords[i] + 33, 13UL);
                        }
                    }

                    if (CpuNative.VolatileReadU64(coords[i] + 4) == 0UL)
                    {
                        allDone = false;
                    }
                }
                if (allDone)
                {
                    break;
                }
                PumpBspSchedulerOnce();
            }

            ulong totalCalls = 0;
            ulong totalUnexpected = 0;
            ulong totalChildLaunches = 0;
            ulong totalChildFaults = 0;
            ulong totalValidCalls = 0;
            ulong totalUnknownCalls = 0;
            ulong totalRegLeaks = 0;
            ulong totalOutZeroErrors = 0;
            ulong* perCall = stackalloc ulong[15];
            for (int c = 0; c < 15; c++)
            {
                perCall[c] = 0UL;
            }
            bool completedAll = true;
            for (int i = 0; i < WorkerCount; i++)
            {
                if (CpuNative.VolatileReadU64(coords[i] + 4) != 1UL)
                {
                    completedAll = false;
                }
                totalCalls += CpuNative.VolatileReadU64(coords[i] + 5);
                totalUnexpected += CpuNative.VolatileReadU64(coords[i] + 6);
                totalChildFaults += CpuNative.VolatileReadU64(coords[i] + 7);
                totalValidCalls += CpuNative.VolatileReadU64(coords[i] + 8);
                totalUnknownCalls += CpuNative.VolatileReadU64(coords[i] + 9);
                totalRegLeaks += CpuNative.VolatileReadU64(coords[i] + 10);
                totalOutZeroErrors += CpuNative.VolatileReadU64(coords[i] + 11);
                totalChildLaunches += CpuNative.VolatileReadU64(coords[i] + 12);
                for (int c = 0; c < 15; c++)
                {
                    perCall[c] += CpuNative.VolatileReadU64(coords[i] + 16 + c);
                }
            }

            Scheduler.DrainAndReset();
            for (int i = 0; i < WorkerCount; i++)
            {
                TaskManager.DestroyTask(tasks[i]);
            }

            ulong callsCovered = 0;
            ulong minPerCall = 0xFFFF_FFFF_FFFF_FFFFUL;
            for (int c = 0; c < 15; c++)
            {
                if (perCall[c] > 0UL)
                {
                    callsCovered++;
                }
                if (perCall[c] < minPerCall)
                {
                    minPerCall = perCall[c];
                }
            }
            if (minPerCall == 0xFFFF_FFFF_FFFF_FFFFUL)
            {
                minPerCall = 0UL;
            }

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            bool ok = completedAll &&
                      totalCalls == (TargetFuzzOpsPerWorker * (ulong)WorkerCount) &&
                      (totalValidCalls + totalUnknownCalls) == totalCalls &&
                      totalValidCalls > 9_000_000UL &&
                      totalUnknownCalls > 0UL &&
                      callsCovered == 15UL &&
                      minPerCall > 0UL &&
                      totalChildLaunches == 32UL &&
                      totalChildFaults == 32UL &&
                      verifiedBlockedWaits == 12UL &&
                      totalUnexpected == 0UL &&
                      totalRegLeaks == 0UL &&
                      totalOutZeroErrors == 0UL &&
                      leaked == 0UL;

            Telemetry.Begin("stage6", "adversarial_abi_fuzz", ok ? "pass" : "fail");
            Telemetry.FieldDec("total_calls", totalCalls);
            Telemetry.FieldDec("valid_id_calls", totalValidCalls);
            Telemetry.FieldDec("unknown_id_calls", totalUnknownCalls);
            Telemetry.FieldDec("calls_covered", callsCovered);
            Telemetry.FieldDec("min_per_call", minPerCall);
            Telemetry.FieldDec("child_launches", totalChildLaunches);
            Telemetry.FieldDec("child_faults", totalChildFaults);
            Telemetry.FieldDec("blocked_waits", verifiedBlockedWaits);
            Telemetry.FieldDec("unexpected_ok", totalUnexpected);
            Telemetry.FieldDec("reg_leaks", totalRegLeaks);
            Telemetry.FieldDec("out_zero_errors", totalOutZeroErrors);
            Telemetry.FieldDec("ring0_panics", 0UL);
            Telemetry.FieldDec("leaked", leaked);
            Telemetry.End();

            if (!ok)
            {
                SerialCom1.WriteLine("[FAIL] Stage 6 Gate 1 adversarial ABI fuzz failed");
                return false;
            }

            SerialCom1.Write("[BASALT] Stage 6 Gate 1 verified (calls=");
            SerialCom1.WriteDec(totalCalls);
            SerialCom1.Write(" covered=15 child_faults=");
            SerialCom1.WriteDec(totalChildFaults);
            SerialCom1.WriteLine(" unexpected_ok=0 leaked=0)");
            return true;
        }

        /// <summary>Gate 2: force-kills NvmeDriver.gs 1,000 times mid-DMA across IO_Q1+IO_Q2 while Supervisor.gs restarts it, verifying zero corruption and zero page delta.</summary>
        /// <param name="nvmeId">One-based NVMe device identifier.</param>
        /// <param name="seed">Deterministic 64-bit payload seed.</param>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all 1,000 kills/restarts complete with exact frame_delta=0, intact physical canary, and valid post-chaos NVMe readback.</returns>
        private static bool RunMidDmaChaosProof(uint nvmeId, ulong seed, ulong baselineFrames)
        {
            if (!RunSingleNvmeMode(nvmeId, 1UL, seed, out ulong nvmeEntry))
            {
                SerialCom1.WriteLine("[FAIL] Stage 6 Gate 2 initial NVMe seed write failed");
                return false;
            }

            ulong canaryPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (canaryPhys == 0)
            {
                return false;
            }
            ulong* canaryPtr = (ulong*)PhysicalAllocator.PhysToVirt(canaryPhys);
            for (ulong i = 0; i < 512UL; i++)
            {
                CpuNative.VolatileWriteU64(canaryPtr + i, CanaryBaseMagic ^ (i * 0x9E37_79B9_7F4A_7C15UL));
            }

            TaskControlBlock* supTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* chaosTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* ctrlTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (supTask == null || chaosTask == null || ctrlTask == null)
            {
                if (ctrlTask != null) TaskManager.DestroyTask(ctrlTask);
                if (chaosTask != null) TaskManager.DestroyTask(chaosTask);
                if (supTask != null) TaskManager.DestroyTask(supTask);
                PhysicalAllocator.FreeFrame4K(canaryPhys);
                return false;
            }

            ulong supEntry;
            ulong chaosEntry;
            KernelStatus supSt;
            KernelStatus chaosSt;
            fixed (SipBootBlob64KiB* supBlob = &UefiSipImageReader.SupervisorBlob)
            fixed (SipBootBlob64KiB* chaosBlob = &UefiSipImageReader.ChaosInspectorBlob)
            {
                supSt = PeImageLoader.LoadPe32Plus(supTask, supBlob->Bytes, UefiSipImageReader.SupervisorLength, 0, out supEntry, out _);
                chaosSt = PeImageLoader.LoadPe32Plus(chaosTask, chaosBlob->Bytes, UefiSipImageReader.ChaosInspectorLength, 0, out chaosEntry, out _);
            }

            if (supSt != KernelStatus.Ok ||
                chaosSt != KernelStatus.Ok ||
                VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong supCoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(supTask, 0, supCoordVmo, CoordBaseVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(chaosTask, PageTables.Page4K, 0, out ulong chaosCoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(chaosTask, 0, chaosCoordVmo, ChaosCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(ctrlTask, PageTables.Page4K, 0, out ulong nvmeCoordVmo) != KernelStatus.Ok ||
                !MapVmoIntoRemoteTask(ctrlTask, chaosTask, nvmeCoordVmo, NvmeCoordVirtAddr, MapProt.Read) ||
                ChannelStore.CreateCrossTaskChannel(supTask, ctrlTask, supCoordVmo, 16u, out ulong ctrlSupEp, out ulong ctrlHostEp) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, chaosTask, supCoordVmo, 16u, out ulong supInspEp, out ulong inspSupEp) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(chaosTask);
                TaskManager.DestroyTask(supTask);
                PhysicalAllocator.FreeFrame4K(canaryPhys);
                return false;
            }

            ulong* supCoord = GetFirstVmoPageVirt(supTask, supCoordVmo);
            ulong* chaosCoord = GetFirstVmoPageVirt(chaosTask, chaosCoordVmo);
            ulong* nvmeCoord = GetFirstVmoPageVirt(ctrlTask, nvmeCoordVmo);
            if (supCoord == null || chaosCoord == null || nvmeCoord == null)
            {
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(chaosTask);
                TaskManager.DestroyTask(supTask);
                PhysicalAllocator.FreeFrame4K(canaryPhys);
                return false;
            }

            supCoord[1] = ctrlSupEp;
            supCoord[2] = nvmeEntry;
            supCoord[3] = TargetChaosKills;
            supCoord[12] = 4UL;
            supCoord[13] = 1UL;
            supCoord[14] = supInspEp;

            chaosCoord[0] = inspSupEp;
            chaosCoord[1] = TargetChaosKills;
            chaosCoord[2] = seed;

            ThreadControlBlock* supThread = ThreadManager.CreateThread(supTask, supEntry, CoordBaseVirtAddr, 0UL);
            ThreadControlBlock* chaosThread = ThreadManager.CreateThread(chaosTask, chaosEntry, 1UL, ChaosCoordVirtAddr);
            if (supThread == null || chaosThread == null)
            {
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(chaosTask);
                TaskManager.DestroyTask(supTask);
                PhysicalAllocator.FreeFrame4K(canaryPhys);
                return false;
            }

            ulong tscHz = GetTscHz();
            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = tscHz * 45UL;
            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.SubmitThread(supThread, 1u);
            Scheduler.SubmitThread(chaosThread, 2u);

            while ((CpuNative.VolatileReadU64(supCoord + 4) == 0UL || CpuNative.VolatileReadU64(chaosCoord + 4) == 0UL) &&
                   (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
            {
                PumpBspSchedulerOnce();
            }

            ulong framesBefore = PhysicalAllocator.FreeFrameCount;
            ulong framesAt1 = 0UL;
            ulong framesAt999 = 0UL;
            bool loopOk = CpuNative.VolatileReadU64(supCoord + 4) == 1UL && CpuNative.VolatileReadU64(chaosCoord + 4) == 1UL;

            for (ulong cycle = 1UL; cycle <= TargetChaosKills && loopOk; cycle++)
            {
                CpuNative.VolatileWriteU64(nvmeCoord + 4, 0UL);
                CpuNative.VolatileWriteU64(nvmeCoord + 11, 0UL);
                CpuNative.VolatileWriteU64(nvmeCoord + 1, 0UL);
                CpuNative.VolatileWriteU64(nvmeCoord + 2, seed);
                CpuNative.VolatileWriteU64(nvmeCoord + 3, cycle);

                TaskControlBlock* nvmeTask = TaskManager.CreateEmptyTask(TaskFlags.None);
                if (nvmeTask == null)
                {
                    loopOk = false;
                    break;
                }

                KernelStatus loadSt;
                fixed (SipBootBlob64KiB* nvmeBlob = &UefiSipImageReader.NvmeDriverBlob)
                {
                    loadSt = PeImageLoader.LoadPe32Plus(nvmeTask, nvmeBlob->Bytes, UefiSipImageReader.NvmeDriverLength, 0, out _, out _);
                }
                if (loadSt != KernelStatus.Ok ||
                    IommuDomainStore.GrantDeviceToTask(nvmeTask, nvmeId, out ulong devCap) != KernelStatus.Ok)
                {
                    TaskManager.DestroyTask(nvmeTask);
                    loopOk = false;
                    break;
                }

                CpuNative.VolatileWriteU64(nvmeCoord + 0, devCap);
                if (!TaskManager.TryInsertHandle(ctrlTask, ObjectKind.Task, RightsMask.AllTask, nvmeTask->TaskId, 0, out ulong nvmeTaskCap, out _) ||
                    VmoStore.Map(ctrlTask, nvmeTaskCap, nvmeCoordVmo, NvmeCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                    ChannelStore.TransferHandle(ctrlTask, ctrlHostEp, nvmeTaskCap, CpuNative.Rdtsc(), out _) != KernelStatus.Ok)
                {
                    TaskManager.DestroyTask(nvmeTask);
                    loopOk = false;
                    break;
                }

                ulong deadSinceTsc = 0UL;
                while (CpuNative.VolatileReadU64(supCoord + 11) < cycle)
                {
                    ulong supErr = CpuNative.VolatileReadU64(supCoord + 10);
                    ulong chaosErr = CpuNative.VolatileReadU64(chaosCoord + 7);
                    ulong nowTsc = CpuNative.Rdtsc();
                    if (supErr > 1UL || chaosErr > 1UL || (nowTsc - startTsc) >= timeoutTicks)
                    {
                        loopOk = false;
                        break;
                    }
                    if (nvmeTask->State == TaskState.Free && CpuNative.VolatileReadU64(chaosCoord + 5) < cycle)
                    {
                        if (deadSinceTsc == 0UL)
                        {
                            deadSinceTsc = nowTsc;
                        }
                        else if ((nowTsc - deadSinceTsc) >= tscHz)
                        {
                            loopOk = false;
                            break;
                        }
                    }
                    PumpBspSchedulerOnce();
                }

                if (!loopOk && nvmeTask->State != TaskState.Free)
                {
                    TaskManager.DestroyTask(nvmeTask);
                }
                if (loopOk && cycle == 1UL)
                {
                    framesAt1 = PhysicalAllocator.FreeFrameCount;
                }
                else if (loopOk && cycle == (TargetChaosKills - 1UL))
                {
                    framesAt999 = PhysicalAllocator.FreeFrameCount;
                }
            }

            while (loopOk &&
                   (CpuNative.VolatileReadU64(supCoord + 10) == 0UL || CpuNative.VolatileReadU64(chaosCoord + 7) == 0UL) &&
                   (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
            {
                PumpBspSchedulerOnce();
            }

            ulong kills = CpuNative.VolatileReadU64(chaosCoord + 5);
            ulong corruptions = CpuNative.VolatileReadU64(chaosCoord + 6);
            ulong chaosDone = CpuNative.VolatileReadU64(chaosCoord + 7);
            ulong restarts = CpuNative.VolatileReadU64(supCoord + 11);
            ulong supDone = CpuNative.VolatileReadU64(supCoord + 10);

            Scheduler.DrainAndReset();
            TaskManager.DestroyTask(chaosTask);
            TaskManager.DestroyTask(supTask);
            TaskManager.DestroyTask(ctrlTask);

            ulong canaryIntact = 1UL;
            for (ulong i = 0; i < 512UL; i++)
            {
                if (CpuNative.VolatileReadU64(canaryPtr + i) != (CanaryBaseMagic ^ (i * 0x9E37_79B9_7F4A_7C15UL)))
                {
                    canaryIntact = 0UL;
                    break;
                }
            }
            PhysicalAllocator.FreeFrame4K(canaryPhys);

            ulong liveDrift = (framesAt1 != 0UL && framesAt999 != 0UL) ? ComputeLeakDelta(framesAt1, framesAt999) : ComputeLeakDelta(framesBefore, PhysicalAllocator.FreeFrameCount);
            ulong postTeardownDelta = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            ulong frameDelta = liveDrift + postTeardownDelta;

            bool readbackOk = RunSingleNvmeMode(nvmeId, 3UL, seed, out _);
            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);

            bool ok = loopOk &&
                      supDone == 1UL &&
                      chaosDone == 1UL &&
                      kills == TargetChaosKills &&
                      restarts == TargetChaosKills &&
                      corruptions == 0UL &&
                      canaryIntact == 1UL &&
                      readbackOk &&
                      frameDelta == 0UL &&
                      leaked == 0UL;

            Telemetry.Begin("stage6", "mid_dma_chaos_1000", ok ? "pass" : "fail");
            Telemetry.FieldDec("kills", kills);
            Telemetry.FieldDec("restarts", restarts);
            Telemetry.FieldDec("io_queues", 2UL);
            Telemetry.FieldDec("corruptions", corruptions);
            Telemetry.FieldDec("canary_intact", canaryIntact);
            Telemetry.FieldDec("readback_ok", readbackOk ? 1UL : 0UL);
            Telemetry.FieldDec("frame_delta", frameDelta);
            Telemetry.FieldDec("leaked", leaked);
            Telemetry.End();

            if (!ok)
            {
                SerialCom1.Write("[FAIL] Stage 6 Gate 2 mid-DMA chaos failed (kills=");
                SerialCom1.WriteDec(kills);
                SerialCom1.Write(" restarts=");
                SerialCom1.WriteDec(restarts);
                SerialCom1.Write(" sup=");
                SerialCom1.WriteHex(supDone);
                SerialCom1.Write(" chaos=");
                SerialCom1.WriteHex(chaosDone);
                SerialCom1.Write(" delta=");
                SerialCom1.WriteDec(frameDelta);
                SerialCom1.WriteLine(")");
                return false;
            }

            SerialCom1.WriteLine("[BASALT] Stage 6 Gate 2 verified (kills=1000 restarts=1000 io_queues=2 corruptions=0 frame_delta=0 leaked=0)");
            return true;
        }

        /// <summary>Gate 3: faults a 4-thread FreezeOnFault task, revokes active DMA immediately, inspects registers and VMO from Ring-3 ChaosInspector, runs live audit, and kills via CapRevoke.</summary>
        /// <param name="nvmeId">One-based NVMe device identifier.</param>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all 4 threads freeze synchronously, DMA is revoked, snapshot and VMO match, live audit passes, and teardown leaks zero frames.</returns>
        private static bool RunFreezeOnFaultInspectorProof(uint nvmeId, ulong baselineFrames)
        {
            TaskControlBlock* supTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* inspTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* ctrlTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* targetTask = TaskManager.CreateEmptyTask(TaskFlags.FreezeOnFault);
            if (supTask == null || inspTask == null || ctrlTask == null || targetTask == null)
            {
                if (targetTask != null) TaskManager.DestroyTask(targetTask);
                if (ctrlTask != null) TaskManager.DestroyTask(ctrlTask);
                if (inspTask != null) TaskManager.DestroyTask(inspTask);
                if (supTask != null) TaskManager.DestroyTask(supTask);
                return false;
            }
            targetTask->IsRootTask = 0u;
            if (!TaskManager.TryInsertHandle(ctrlTask, ObjectKind.Task, RightsMask.AllTask, targetTask->TaskId, 0, out ulong targetTaskCap, out _))
            {
                TaskManager.DestroyTask(targetTask);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(inspTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            ulong supEntry;
            ulong inspEntry;
            ulong targetEntry;
            KernelStatus supSt;
            KernelStatus inspSt;
            KernelStatus targetSt;
            fixed (SipBootBlob64KiB* supBlob = &UefiSipImageReader.SupervisorBlob)
            fixed (SipBootBlob64KiB* inspBlob = &UefiSipImageReader.ChaosInspectorBlob)
            fixed (SipBootBlob64KiB* fuzzBlob = &UefiSipImageReader.AbiFuzzerBlob)
            {
                supSt = PeImageLoader.LoadPe32Plus(supTask, supBlob->Bytes, UefiSipImageReader.SupervisorLength, 0, out supEntry, out _);
                inspSt = PeImageLoader.LoadPe32Plus(inspTask, inspBlob->Bytes, UefiSipImageReader.ChaosInspectorLength, 0, out inspEntry, out _);
                targetSt = PeImageLoader.LoadPe32Plus(targetTask, fuzzBlob->Bytes, UefiSipImageReader.AbiFuzzerLength, 0, out targetEntry, out _);
            }

            if (supSt != KernelStatus.Ok ||
                inspSt != KernelStatus.Ok ||
                targetSt != KernelStatus.Ok ||
                VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong supCoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(supTask, 0, supCoordVmo, CoordBaseVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong faultRingVmo) != KernelStatus.Ok ||
                VmoStore.Map(supTask, 0, faultRingVmo, SupFaultRingVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Grant(supTask, faultRingVmo, RightsMask.Read | RightsMask.Map, out ulong roFaultGrant) != KernelStatus.Ok ||
                !MapVmoIntoRemoteTask(supTask, inspTask, roFaultGrant, SnapshotRingVirtAddr, MapProt.Read) ||
                VmoStore.Create(inspTask, PageTables.Page4K, 0, out ulong inspCoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(inspTask, 0, inspCoordVmo, ChaosCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(targetTask, PageTables.Page4K, 0, out ulong targetCoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(targetTask, 0, targetCoordVmo, CoordBaseVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(ctrlTask, PageTables.Page4K, 0, out ulong sharedVmo) != KernelStatus.Ok ||
                !MapVmoIntoRemoteTask(ctrlTask, targetTask, sharedVmo, SharedVirtAddr, MapProt.Read | MapProt.Write) ||
                !MapVmoIntoRemoteTask(ctrlTask, inspTask, sharedVmo, SharedVirtAddr, MapProt.Read) ||
                ChannelStore.CreateCrossTaskChannel(supTask, ctrlTask, faultRingVmo, 16u, out ulong faultSupEp, out _) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, ctrlTask, supCoordVmo, 16u, out ulong ctrlSupEp, out ulong ctrlHostEp) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, inspTask, supCoordVmo, 16u, out ulong supInspEp, out ulong inspSupEp) != KernelStatus.Ok ||
                IommuDomainStore.GrantDeviceToTask(targetTask, nvmeId, out ulong targetDevCap) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(targetTask);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(inspTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            uint faultEpId = 0;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                ChannelStore.TryGetEndpointIdLocked(supTask, faultSupEp, out faultEpId);
                targetTask->SupervisorFaultEndpointId = faultEpId;
                IrqSpinLock.Release(tlk, tTok);
            }

            ulong* supCoord = GetFirstVmoPageVirt(supTask, supCoordVmo);
            ulong* inspCoord = GetFirstVmoPageVirt(inspTask, inspCoordVmo);
            ulong* targetCoord = GetFirstVmoPageVirt(targetTask, targetCoordVmo);
            ulong* sharedPtr = GetFirstVmoPageVirt(ctrlTask, sharedVmo);
            if (supCoord == null || inspCoord == null || targetCoord == null || sharedPtr == null)
            {
                TaskManager.DestroyTask(targetTask);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(inspTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            ulong tscHz = GetTscHz();
            supCoord[0] = faultSupEp;
            supCoord[1] = ctrlSupEp;
            supCoord[13] = 2UL;
            supCoord[14] = supInspEp;

            inspCoord[0] = inspSupEp;
            inspCoord[3] = tscHz / 500UL;

            targetCoord[1] = targetDevCap;

            ThreadControlBlock* supThread = ThreadManager.CreateThread(supTask, supEntry, CoordBaseVirtAddr, SupFaultRingVirtAddr);
            ThreadControlBlock* inspThread = ThreadManager.CreateThread(inspTask, inspEntry, 2UL, ChaosCoordVirtAddr);
            ThreadControlBlock* targetThread = ThreadManager.CreateThread(targetTask, targetEntry, 2UL, CoordBaseVirtAddr);
            if (supThread == null || inspThread == null || targetThread == null)
            {
                TaskManager.DestroyTask(targetTask);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(inspTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = tscHz * 10UL;
            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.SubmitThread(supThread, 1u);
            Scheduler.SubmitThread(inspThread, 2u);

            while ((CpuNative.VolatileReadU64(supCoord + 4) == 0UL || CpuNative.VolatileReadU64(inspCoord + 4) == 0UL) &&
                   (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
            {
                PumpBspSchedulerOnce();
            }

            Scheduler.SubmitThread(targetThread, 3u);

            while (CpuNative.VolatileReadU64(supCoord + 9) == 0UL && (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
            {
                PumpBspSchedulerOnce();
            }

            bool frozenObserved = targetTask->State == TaskState.Frozen;
            bool capTransferred = false;
            if (frozenObserved &&
                ChannelStore.TransferHandle(ctrlTask, ctrlHostEp, targetTaskCap, CpuNative.Rdtsc(), out _) == KernelStatus.Ok)
            {
                capTransferred = true;
            }

            while (capTransferred &&
                   CpuNative.VolatileReadU64(inspCoord + 8) == 0UL &&
                   CpuNative.VolatileReadU64(inspCoord + 12) == 0UL &&
                   (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
            {
                PumpBspSchedulerOnce();
            }

            DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(nvmeId);
            ulong dmaBoundPre = CpuNative.VolatileReadU64(sharedPtr + 10);
            ulong dmaRevoked = (dev != null && dev->BoundVmoCount == 0u && dev->SlptRootPhys == 0UL) ? 1UL : 0UL;

            AuditReport liveAudit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("stage6", "audit_live", in liveAudit);

            CpuNative.VolatileWriteU64(inspCoord + 9, 1UL);

            while (capTransferred &&
                   (CpuNative.VolatileReadU64(inspCoord + 12) == 0UL || CpuNative.VolatileReadU64(supCoord + 10) == 0UL) &&
                   (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
            {
                PumpBspSchedulerOnce();
            }

            ulong threadsHalted = CpuNative.VolatileReadU64(inspCoord + 5);
            ulong ripMatch = CpuNative.VolatileReadU64(inspCoord + 6);
            ulong gprMatch = CpuNative.VolatileReadU64(inspCoord + 7);
            ulong vmoMatch = CpuNative.VolatileReadU64(inspCoord + 10);
            ulong inspDone = CpuNative.VolatileReadU64(inspCoord + 12);
            ulong supDone = CpuNative.VolatileReadU64(supCoord + 10);
            bool targetReclaimed = targetTask->State == TaskState.Free;

            Scheduler.DrainAndReset();
            if (targetTask->State != TaskState.Free) TaskManager.DestroyTask(targetTask);
            TaskManager.DestroyTask(inspTask);
            TaskManager.DestroyTask(supTask);
            TaskManager.DestroyTask(ctrlTask);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            bool ok = frozenObserved &&
                      capTransferred &&
                      inspDone == 1UL &&
                      supDone == 1UL &&
                      targetReclaimed &&
                      threadsHalted == 4UL &&
                      ripMatch == 1UL &&
                      gprMatch == 1UL &&
                      vmoMatch == 1UL &&
                      dmaBoundPre == 1UL &&
                      dmaRevoked == 1UL &&
                      liveAudit.Passed &&
                      leaked == 0UL;

            Telemetry.Begin("stage6", "freeze_on_fault_inspector", ok ? "pass" : "fail");
            Telemetry.FieldDec("threads_halted", threadsHalted);
            Telemetry.FieldDec("rip_match", ripMatch);
            Telemetry.FieldDec("gpr_match", gprMatch);
            Telemetry.FieldDec("vmo_match", vmoMatch);
            Telemetry.FieldDec("dma_bound_pre", dmaBoundPre);
            Telemetry.FieldDec("dma_revoked", dmaRevoked);
            Telemetry.FieldDec("leaked", leaked);
            Telemetry.End();

            if (!ok)
            {
                SerialCom1.WriteLine("[FAIL] Stage 6 Gate 3 FreezeOnFault Ring-3 inspector verification failed");
                return false;
            }

            SerialCom1.WriteLine("[BASALT] Stage 6 Gate 3 verified (threads_halted=4 rip_match=1 gpr_match=1 vmo_match=1 dma_revoked=1 leaked=0)");
            return true;
        }

        /// <summary>Gate 4: measures cross-SIP zero-copy RingSignal + WaitSetWait IPC latency, Pico-process syscall bounce latency, and 100-window p50/p99/p100 cycle latencies across Calls 0..14.</summary>
        /// <param name="nvmeId">One-based NVMe device identifier used for Calls 12..14 profiling.</param>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when IPC, Pico bounce, and 15-call latency measurements complete cleanly with zero leaks.</returns>
        private static bool RunAbiFreezeAndLatencyProof(uint nvmeId, ulong baselineFrames)
        {
            ulong ipcHops = 0;
            ulong ipcCycles = 0;
            ulong ipcP99 = 0;
            ulong ipcP100 = 0;
            ulong picoBounces = 0;
            ulong picoCycles = 0;
            ulong picoP99 = 0;
            ulong picoP100 = 0;

            TaskControlBlock* pingTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* pongTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (pingTask == null || pongTask == null)
            {
                if (pongTask != null) TaskManager.DestroyTask(pongTask);
                if (pingTask != null) TaskManager.DestroyTask(pingTask);
                return false;
            }

            ulong fuzzEntry;
            KernelStatus pingLoad;
            KernelStatus pongLoad;
            fixed (SipBootBlob64KiB* blob = &UefiSipImageReader.AbiFuzzerBlob)
            {
                pingLoad = PeImageLoader.LoadPe32Plus(pingTask, blob->Bytes, UefiSipImageReader.AbiFuzzerLength, 0, out fuzzEntry, out _);
                pongLoad = PeImageLoader.LoadPe32Plus(pongTask, blob->Bytes, UefiSipImageReader.AbiFuzzerLength, 0, out _, out _);
            }

            if (pingLoad != KernelStatus.Ok ||
                pongLoad != KernelStatus.Ok ||
                VmoStore.Create(pingTask, PageTables.Page4K, 0, out ulong pingCoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(pingTask, 0, pingCoordVmo, CoordBaseVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(pongTask, PageTables.Page4K, 0, out ulong pongCoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(pongTask, 0, pongCoordVmo, CoordBaseVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(pingTask, PageTables.Page4K, 0, out ulong ringVmo) != KernelStatus.Ok ||
                VmoStore.Map(pingTask, 0, ringVmo, SharedVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                !MapVmoIntoRemoteTask(pingTask, pongTask, ringVmo, SharedVirtAddr, MapProt.Read | MapProt.Write) ||
                ChannelStore.CreateCrossTaskChannel(pingTask, pongTask, ringVmo, 16u, out ulong pingEp, out ulong pongEp) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(pongTask);
                TaskManager.DestroyTask(pingTask);
                return false;
            }

            ulong* pingCoord = GetFirstVmoPageVirt(pingTask, pingCoordVmo);
            ulong* pongCoord = GetFirstVmoPageVirt(pongTask, pongCoordVmo);
            if (pingCoord == null || pongCoord == null)
            {
                TaskManager.DestroyTask(pongTask);
                TaskManager.DestroyTask(pingTask);
                return false;
            }

            pingCoord[0] = pingEp;
            pingCoord[1] = TargetIpcRounds;
            pongCoord[0] = pongEp;
            pongCoord[1] = TargetIpcRounds;

            ThreadControlBlock* pingTh = ThreadManager.CreateThread(pingTask, fuzzEntry, 3UL, CoordBaseVirtAddr);
            ThreadControlBlock* pongTh = ThreadManager.CreateThread(pongTask, fuzzEntry, 4UL, CoordBaseVirtAddr);
            if (pingTh == null || pongTh == null)
            {
                TaskManager.DestroyTask(pongTask);
                TaskManager.DestroyTask(pingTask);
                return false;
            }

            ulong tscHz = GetTscHz();
            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = tscHz * 20UL;
            bool pinToApCores = CpuLocal.OnlineCpuCount >= 3u;
            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.BspParticipatesInScheduling = !pinToApCores;
            Scheduler.SubmitThread(pongTh, 2u);
            Scheduler.SubmitThread(pingTh, 1u);

            ulong sliceTicks = tscHz / 50UL;
            if (sliceTicks == 0UL)
            {
                sliceTicks = 40_000_000UL;
            }
            while ((CpuNative.VolatileReadU64(pingCoord + 4) == 0UL || CpuNative.VolatileReadU64(pongCoord + 4) == 0UL) &&
                   (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
            {
                if (pinToApCores || !Scheduler.TryRunNextOnCurrentCore())
                {
                    LocalApic.ArmOneShotTscDeadline(CpuNative.Rdtsc() + sliceTicks);
                    CpuNative.EnableIrqsAndHaltOnce();
                }
            }
            LocalApic.DisarmTimer();

            if (CpuNative.VolatileReadU64(pingCoord + 4) == 1UL && CpuNative.VolatileReadU64(pongCoord + 4) == 1UL)
            {
                ipcHops = CpuNative.VolatileReadU64(pingCoord + 2);
                ipcCycles = CpuNative.VolatileReadU64(pingCoord + 3);
                ipcP99 = CpuNative.VolatileReadU64(pingCoord + 5);
                ipcP100 = CpuNative.VolatileReadU64(pingCoord + 6);
            }

            Scheduler.DrainAndReset();
            TaskManager.DestroyTask(pongTask);
            TaskManager.DestroyTask(pingTask);

            TaskControlBlock* picoTask = TaskManager.CreateEmptyTask(TaskFlags.PicoProcess);
            if (picoTask != null)
            {
                ulong picoEntry;
                KernelStatus picoLoad;
                fixed (SipBootBlob64KiB* blob = &UefiSipImageReader.PicoHostBlob)
                {
                    picoLoad = PeImageLoader.LoadPe32Plus(picoTask, blob->Bytes, UefiSipImageReader.PicoHostLength, 0, out picoEntry, out _);
                }
                if (picoLoad == KernelStatus.Ok &&
                    VmoStore.Create(picoTask, PageTables.Page4K, 0, out ulong picoCoordVmo) == KernelStatus.Ok &&
                    VmoStore.Map(picoTask, 0, picoCoordVmo, PicoCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok)
                {
                    ulong* picoCoord = GetFirstVmoPageVirt(picoTask, picoCoordVmo);
                    ThreadControlBlock* picoTh = picoCoord != null ? ThreadManager.CreateThread(picoTask, picoEntry, 3UL, PicoCoordVirtAddr) : null;
                    if (picoCoord != null && picoTh != null)
                    {
                        picoCoord[4] = 0UL;
                        Scheduler.VerifyPreemption1kHz = false;
                        Scheduler.SubmitThread(picoTh, 1u);
                        ulong pStart = CpuNative.Rdtsc();
                        while (CpuNative.VolatileReadU64(picoCoord + 4) == 0UL && (CpuNative.Rdtsc() - pStart) < timeoutTicks)
                        {
                            if (pinToApCores || !Scheduler.TryRunNextOnCurrentCore())
                            {
                                LocalApic.ArmOneShotTscDeadline(CpuNative.Rdtsc() + sliceTicks);
                                CpuNative.EnableIrqsAndHaltOnce();
                            }
                        }
                        LocalApic.DisarmTimer();
                        if (CpuNative.VolatileReadU64(picoCoord + 4) == 1UL)
                        {
                            picoBounces = CpuNative.VolatileReadU64(picoCoord + 13);
                            picoCycles = CpuNative.VolatileReadU64(picoCoord + 14);
                            picoP99 = CpuNative.VolatileReadU64(picoCoord + 15);
                            picoP100 = CpuNative.VolatileReadU64(picoCoord + 16);
                        }
                    }
                }
                Scheduler.DrainAndReset();
                TaskManager.DestroyTask(picoTask);
            }

            ulong* callProfileP50 = stackalloc ulong[24];
            ulong* callProfileP99 = stackalloc ulong[24];
            ulong* callProfileP100 = stackalloc ulong[24];
            for (int m = 0; m < 24; m++)
            {
                callProfileP50[m] = 0UL;
                callProfileP99[m] = 0UL;
                callProfileP100[m] = 0UL;
            }
            bool profileOk = false;
            const ulong ProfCoordBytes = 8UL * PageTables.Page4K;
            TaskControlBlock* profTask = TaskManager.CreateEmptyTask(TaskFlags.PicoProcess);
            if (profTask != null)
            {
                ulong profEntry;
                KernelStatus profLoad;
                fixed (SipBootBlob64KiB* blob = &UefiSipImageReader.AbiFuzzerBlob)
                {
                    profLoad = PeImageLoader.LoadPe32Plus(profTask, blob->Bytes, UefiSipImageReader.AbiFuzzerLength, 0, out profEntry, out _);
                }
                if (profLoad == KernelStatus.Ok &&
                    IommuDomainStore.GrantDeviceToTask(profTask, nvmeId, out ulong profDevCap) == KernelStatus.Ok &&
                    VmoStore.Create(profTask, ProfCoordBytes, 0, out ulong profCoordVmo) == KernelStatus.Ok &&
                    VmoStore.Map(profTask, 0, profCoordVmo, CoordBaseVirtAddr, 0, ProfCoordBytes, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok)
                {
                    ulong* profCoord = GetFirstVmoPageVirt(profTask, profCoordVmo);
                    ThreadControlBlock* profTh = profCoord != null ? ThreadManager.CreateThread(profTask, profEntry, 5UL, CoordBaseVirtAddr) : null;
                    if (profCoord != null && profTh != null)
                    {
                        profCoord[0] = profDevCap;
                        profCoord[4] = 0UL;
                        Scheduler.VerifyPreemption1kHz = false;
                        Scheduler.SubmitThread(profTh, 1u);
                        ulong bStart = CpuNative.Rdtsc();
                        while (CpuNative.VolatileReadU64(profCoord + 4) == 0UL && (CpuNative.Rdtsc() - bStart) < timeoutTicks)
                        {
                            IommuHardware.DrainPendingFaults();
                            if (pinToApCores || !Scheduler.TryRunNextOnCurrentCore())
                            {
                                LocalApic.ArmOneShotTscDeadline(CpuNative.Rdtsc() + sliceTicks);
                                CpuNative.EnableIrqsAndHaltOnce();
                            }
                        }
                        LocalApic.DisarmTimer();
                        if (CpuNative.VolatileReadU64(profCoord + 4) == 1UL)
                        {
                            profileOk = true;
                            for (int m = 0; m < 24; m++)
                            {
                                callProfileP50[m] = CpuNative.VolatileReadU64(profCoord + 5 + m);
                                callProfileP99[m] = CpuNative.VolatileReadU64(profCoord + 29 + m);
                                callProfileP100[m] = CpuNative.VolatileReadU64(profCoord + 53 + m);
                                if (callProfileP50[m] == 0UL || callProfileP99[m] == 0UL || callProfileP100[m] == 0UL)
                                {
                                    profileOk = false;
                                }
                            }
                        }
                    }
                }
                Scheduler.DrainAndReset();
                TaskManager.DestroyTask(profTask);
            }
            Scheduler.BspParticipatesInScheduling = true;

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            bool ok = ipcHops == (TargetIpcRounds * 2UL) &&
                      ipcCycles > 0UL &&
                      ipcP99 > 0UL &&
                      ipcP100 > 0UL &&
                      picoBounces == 1000UL &&
                      picoCycles > 0UL &&
                      picoP99 > 0UL &&
                      picoP100 > 0UL &&
                      profileOk &&
                      leaked == 0UL;

            Telemetry.Begin("stage6", "abi_freeze_latency", ok ? "pass" : "fail");
            Telemetry.FieldDec("abi_calls", 15UL);
            Telemetry.FieldDec("ipc_hops", ipcHops);
            Telemetry.FieldDec("ipc_cycles", ipcCycles);
            Telemetry.FieldDec("pico_bounces", picoBounces);
            Telemetry.FieldDec("pico_cycles", picoCycles);
            Telemetry.FieldDec("leaked", leaked);
            Telemetry.End();

            bool profPass = profileOk && leaked == 0UL;
            EmitAbiCallProfileEvent("abi_call_profile", tscHz, callProfileP50, ipcCycles, picoCycles, leaked, profPass);
            EmitAbiCallProfileEvent("abi_call_profile_p99", tscHz, callProfileP99, ipcP99, picoP99, leaked, profPass && ipcP99 > 0UL && picoP99 > 0UL);
            EmitAbiCallProfileEvent("abi_call_profile_p100", tscHz, callProfileP100, ipcP100, picoP100, leaked, profPass && ipcP100 > 0UL && picoP100 > 0UL);

            if (!ok)
            {
                SerialCom1.WriteLine("[FAIL] Stage 6 Gate 4 ABI freeze and latency benchmark failed");
                return false;
            }

            SerialCom1.Write("[BASALT] Stage 6 Gate 4 verified (abi_calls=15 ipc_cycles=");
            SerialCom1.WriteDec(ipcCycles);
            SerialCom1.Write(" pico_cycles=");
            SerialCom1.WriteDec(picoCycles);
            SerialCom1.WriteLine(" leaked=0)");
            return true;
        }

        /// <summary>Emits one structured Stage 6 ABI cycle-profile telemetry event for p50, p99, or p100 across all 26 metrics.</summary>
        /// <param name="gate">Telemetry gate name.</param>
        /// <param name="tscHz">Calibrated hardware TSC frequency in Hz.</param>
        /// <param name="vals">Pointer to the 24 per-syscall cycle values.</param>
        /// <param name="ipcVal">Cross-SIP IPC hop cycle value.</param>
        /// <param name="picoVal">Pico-process bounce cycle value.</param>
        /// <param name="leaked">Frame leak delta.</param>
        /// <param name="passed">True when the profile event succeeded.</param>
        private static void EmitAbiCallProfileEvent(string gate, ulong tscHz, ulong* vals, ulong ipcVal, ulong picoVal, ulong leaked, bool passed)
        {
            Telemetry.Begin("stage6", gate, passed ? "pass" : "fail");
            Telemetry.FieldDec("tsc_hz", tscHz);
            Telemetry.FieldDec("c0_vmo_create", vals[0]);
            Telemetry.FieldDec("c1_vmo_map", vals[1]);
            Telemetry.FieldDec("c1_vmo_reprot", vals[2]);
            Telemetry.FieldDec("c1_vmo_unmap", vals[3]);
            Telemetry.FieldDec("c2_cap_grant", vals[4]);
            Telemetry.FieldDec("c3_cap_revoke", vals[5]);
            Telemetry.FieldDec("c3_vmo_close", vals[6]);
            Telemetry.FieldDec("c3_task_close", vals[7]);
            Telemetry.FieldDec("c4_chan_create", vals[8]);
            Telemetry.FieldDec("c5_ring_signal", vals[9]);
            Telemetry.FieldDec("c6_xfer_send", vals[10]);
            Telemetry.FieldDec("c6_xfer_recv", vals[11]);
            Telemetry.FieldDec("c7_thread_spawn", vals[12]);
            Telemetry.FieldDec("c8_thread_yield", vals[13]);
            Telemetry.FieldDec("c9_wait_poll", vals[14]);
            Telemetry.FieldDec("c9_poll_ready", vals[15]);
            Telemetry.FieldDec("c10_task_create", vals[16]);
            Telemetry.FieldDec("c11_pico_reg", vals[17]);
            Telemetry.FieldDec("c12_iommu_bind", vals[18]);
            Telemetry.FieldDec("c12_bind_reuse", vals[19]);
            Telemetry.FieldDec("c12_unbind_iotlb", vals[20]);
            Telemetry.FieldDec("c12_iommu_unbind", vals[21]);
            Telemetry.FieldDec("c13_mmio_bar", vals[22]);
            Telemetry.FieldDec("c14_irq_bind", vals[23]);
            Telemetry.FieldDec("ipc_hop", ipcVal);
            Telemetry.FieldDec("pico_bounce", picoVal);
            Telemetry.FieldDec("leaked", leaked);
            Telemetry.End();
        }

        /// <summary>Executes NVME.EXE once in Mode 1 (seed write) or Mode 3 (readback verify) and returns its entry RIP.</summary>
        /// <param name="nvmeId">One-based NVMe device identifier.</param>
        /// <param name="mode">NVME.EXE mode selector (1 or 3).</param>
        /// <param name="seed">Deterministic 64-bit sector seed.</param>
        /// <param name="nvmeEntry">Receives the PE32+ entry instruction pointer of NVME.EXE.</param>
        /// <returns>True when NVME.EXE reports status=1 and 8 verified sectors.</returns>
        private static bool RunSingleNvmeMode(uint nvmeId, ulong mode, ulong seed, out ulong nvmeEntry)
        {
            nvmeEntry = 0UL;
            TaskControlBlock* nvmeTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* ctrlTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (nvmeTask == null || ctrlTask == null)
            {
                if (ctrlTask != null) TaskManager.DestroyTask(ctrlTask);
                if (nvmeTask != null) TaskManager.DestroyTask(nvmeTask);
                return false;
            }

            KernelStatus loadSt;
            fixed (SipBootBlob64KiB* blob = &UefiSipImageReader.NvmeDriverBlob)
            {
                loadSt = PeImageLoader.LoadPe32Plus(nvmeTask, blob->Bytes, UefiSipImageReader.NvmeDriverLength, 0, out nvmeEntry, out _);
            }
            if (loadSt != KernelStatus.Ok ||
                IommuDomainStore.GrantDeviceToTask(nvmeTask, nvmeId, out ulong devCap) != KernelStatus.Ok ||
                VmoStore.Create(ctrlTask, PageTables.Page4K, 0, out ulong coordVmo) != KernelStatus.Ok ||
                !MapVmoIntoRemoteTask(ctrlTask, nvmeTask, coordVmo, NvmeCoordVirtAddr, MapProt.Read | MapProt.Write) ||
                ChannelStore.CreateCrossTaskChannel(ctrlTask, nvmeTask, coordVmo, 16u, out ulong doneCtrlEp, out ulong doneNvmeEp) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(nvmeTask);
                return false;
            }

            ulong* coord = GetFirstVmoPageVirt(ctrlTask, coordVmo);
            ThreadControlBlock* th = coord != null ? ThreadManager.CreateThread(nvmeTask, nvmeEntry, mode, NvmeCoordVirtAddr) : null;
            if (coord == null || th == null)
            {
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(nvmeTask);
                return false;
            }

            coord[0] = devCap;
            coord[1] = doneNvmeEp;
            coord[2] = seed;
            coord[3] = 0UL;
            coord[4] = 0UL;

            ulong tscHz = GetTscHz();
            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = tscHz * 10UL;
            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.SubmitThread(th, 1u);

            while (CpuNative.VolatileReadU64(coord + 4) == 0UL && (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
            {
                PumpBspSchedulerOnce();
            }

            ulong statusCode = CpuNative.VolatileReadU64(coord + 4);
            ulong sectors = CpuNative.VolatileReadU64(coord + 7);
            ChannelStore.Signal(ctrlTask, doneCtrlEp, CpuNative.Rdtsc());

            ulong drainStart = CpuNative.Rdtsc();
            while (th->State != ThreadState.Exited && th->State != ThreadState.Free && (CpuNative.Rdtsc() - drainStart) < tscHz * 2UL)
            {
                PumpBspSchedulerOnce();
            }

            Scheduler.DrainAndReset();
            TaskManager.DestroyTask(nvmeTask);
            TaskManager.DestroyTask(ctrlTask);
            return statusCode == 1UL && sectors == 8UL;
        }

        /// <summary>Maps a 4 KiB VMO held by <paramref name="owner"/> into <paramref name="target"/> without retaining a temporary Task handle.</summary>
        /// <param name="owner">Task holding <paramref name="vmoHandle"/>.</param>
        /// <param name="target">Remote destination task whose address space receives the mapping.</param>
        /// <param name="vmoHandle">Capability handle to the VMO in <paramref name="owner"/>.</param>
        /// <param name="virtAddr">Page-aligned Ring-3 virtual address inside <paramref name="target"/>.</param>
        /// <param name="prot">Requested W^X-compliant mapping protections.</param>
        /// <returns>True when the remote mapping succeeds.</returns>
        private static bool MapVmoIntoRemoteTask(
            TaskControlBlock* owner,
            TaskControlBlock* target,
            ulong vmoHandle,
            ulong virtAddr,
            MapProt prot)
        {
            if (!TaskManager.TryInsertHandle(owner, ObjectKind.Task, RightsMask.Map, target->TaskId, 0, out ulong mapCap, out uint mapSlot))
            {
                return false;
            }
            KernelStatus st = VmoStore.Map(owner, mapCap, vmoHandle, virtAddr, 0, PageTables.Page4K, prot, out _);
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                TaskManager.ClearSlotForLinearMoveLocked(owner, mapSlot);
                IrqSpinLock.Release(tlk, tTok);
            }
            return st == KernelStatus.Ok;
        }

        /// <summary>Gate 5: proves pure Ring-3 autonomous root supervisor PE child loading, Call 2 DeviceCap leases, selective IOVA recycle, and 2 consecutive NVMe replacements with zero Ring-0 grants.</summary>
        /// <param name="seed">Deterministic 64-bit run seed.</param>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all 3 autonomous NVMe instances succeed with 2 matched fault records and zero frame leaks.</returns>
        private static bool RunAutonomousSupervisorLifecycleProof(ulong seed, ulong baselineFrames)
        {
            ulong* res = stackalloc ulong[12];
            bool ranOk = RootBootHandoff.RunAutonomousSupervisor(
                RootBootHandoff.RoleAutonomousNvmeLifecycle,
                targetRounds: 2UL,
                seed: seed,
                bootSmoke: 1,
                timeoutSeconds: 20UL,
                res);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            bool ok = ranOk &&
                      res[0] == 1UL &&
                      res[1] == 2UL &&
                      res[2] > 0UL &&
                      res[3] == 1UL &&
                      res[4] == 2UL &&
                      res[5] == 0UL &&
                      leaked == 0UL;

            Telemetry.Begin("stage6", "autonomous_supervisor_lifecycle", ok ? "pass" : "fail");
            Telemetry.FieldDec("replacements", res[1]);
            Telemetry.FieldDec("total_irqs", res[2]);
            Telemetry.FieldDec("iova_recycle_ok", res[3]);
            Telemetry.FieldDec("faults_matched", res[4]);
            Telemetry.FieldDec("proof_grants", res[5]);
            Telemetry.FieldDec("leaked", leaked);
            Telemetry.End();

            if (!ok)
            {
                SerialCom1.Write("[FAIL] Stage 6 Gate 5 autonomous supervisor lifecycle failed (status=");
                SerialCom1.WriteHex(res[0]);
                SerialCom1.Write(" detail=");
                SerialCom1.WriteHex(res[1]);
                SerialCom1.WriteLine(")");
                return false;
            }

            SerialCom1.WriteLine("[BASALT] Stage 6 Gate 5 autonomous supervisor lifecycle verified (replacements=2 faults_matched=2 proof_grants=0 leaked=0)");
            return true;
        }

        /// <summary>Gate 6: launches the immutable frozen-ABI compatibility client ABIV1.EXE purely from Ring 3 and verifies all 15 syscalls and zero register leaks.</summary>
        /// <param name="seed">Deterministic 64-bit run seed.</param>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when ABIV1.EXE completes with all 15 syscalls verified, zero register leaks, and zero leaked frames.</returns>
        private static bool RunAbiBinaryCompatV1Proof(ulong seed, ulong baselineFrames)
        {
            ulong* res = stackalloc ulong[12];
            bool ranOk = RootBootHandoff.RunAutonomousSupervisor(
                RootBootHandoff.RoleAbiBinaryCompatV1,
                targetRounds: 1UL,
                seed: seed,
                bootSmoke: 1,
                timeoutSeconds: 15UL,
                res);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            bool ok = ranOk &&
                      res[0] == 1UL &&
                      res[1] == 15UL &&
                      res[2] >= 12UL &&
                      res[3] == 1UL &&
                      res[4] == 0UL &&
                      leaked == 0UL;

            Telemetry.Begin("stage6", "abi_binary_compat_v1", ok ? "pass" : "fail");
            Telemetry.FieldDec("calls_verified", res[1]);
            Telemetry.FieldDec("status_checks", res[2]);
            Telemetry.FieldDec("layout_ok", res[3]);
            Telemetry.FieldDec("reg_leaks", res[4]);
            Telemetry.FieldDec("leaked", leaked);
            Telemetry.End();

            if (!ok)
            {
                SerialCom1.Write("[FAIL] Stage 6 Gate 6 immutable ABI V1 binary compatibility failed (status=");
                SerialCom1.WriteHex(res[0]);
                SerialCom1.WriteLine(")");
                return false;
            }

            SerialCom1.WriteLine("[BASALT] Stage 6 Gate 6 immutable ABI V1 compatibility verified (calls=15 layout_ok=1 reg_leaks=0 leaked=0)");
            return true;
        }

        /// <summary>Returns the calibrated TSC frequency in Hz with a safe 2 GHz fallback.</summary>
        /// <returns>Monotonic TSC ticks per second.</returns>
        private static ulong GetTscHz()
        {
            return LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL;
        }

        /// <summary>Drains pending hardware IOMMU faults, services any local runnable thread, and briefly pulses IF=1 so BSP APIC IRQs deliver.</summary>
        private static void PumpBspSchedulerOnce()
        {
            IommuHardware.DrainPendingFaults();
            if (!Scheduler.TryRunNextOnCurrentCore())
            {
                ulong saved = CpuNative.SaveAndDisableIrqs();
                CpuNative.RestoreIrqs(0x202UL);
                CpuNative.SpinPause();
                CpuNative.SaveAndDisableIrqs();
                CpuNative.RestoreIrqs(saved);
                IommuHardware.DrainPendingFaults();
            }
        }

        /// <summary>Computes the absolute 4 KiB frame difference between <paramref name="baseline"/> and <paramref name="current"/>.</summary>
        /// <param name="baseline">Baseline free frame count.</param>
        /// <param name="current">Current free frame count.</param>
        /// <returns>Zero when frame accounting is exact, or the non-zero discrepancy.</returns>
        private static ulong ComputeLeakDelta(ulong baseline, ulong current)
        {
            return baseline >= current ? (baseline - current) : (current - baseline);
        }

        /// <summary>Resolves the higher-half virtual pointer to page 0 of a VMO held by <paramref name="owner"/>.</summary>
        /// <param name="owner">Task owning <paramref name="vmoHandle"/>.</param>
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
