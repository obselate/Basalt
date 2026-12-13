using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel
{
    /// <summary>Executes Stage 3A proofs for SCHED-01 tickless policy, 16-thread 4-core AVX2 preemption, and MEM-05 cross-core IPI TLB shootdowns.</summary>
    internal static unsafe class Stage3AProof
    {
        /// <summary>Preferred PE32+ image load base inside PML4[0] used by all Stage 3A Ring-3 tasks.</summary>
        private const ulong PeImageBase = 0x0000_0001_4000_0000UL;

        /// <summary>Shared RW coordination VMO virtual address mapped into Stage 3A worker tasks.</summary>
        private const ulong CoordVirtAddr = 0x0000_0080_0050_0000UL;

        /// <summary>Derived RO shared data VMO virtual address used by the cross-core TLB shootdown test.</summary>
        private const ulong SharedDataVirtAddr = 0x0000_0080_0060_0000UL;

        /// <summary>64-bit magic pattern placed in the shared VMO to confirm remote hardware TLB caching.</summary>
        private const ulong TlbCanaryMagic = 0xBA5A173ACAFEBEEFUL;

        /// <summary>Runs all Stage 3A SMP, tickless deadline, AVX2 preemption, and IPI TLB shootdown gates.</summary>
        /// <param name="seed">Deterministic seed from <see cref="BootConfig.Seed"/>.</param>
        /// <returns>True when every Stage 3A gate passes with zero leaks and zero audit violations.</returns>
        internal static bool Run(ulong seed)
        {
            TaskManager.Initialize();
            Scheduler.Initialize();

            ulong baselineFrames = PhysicalAllocator.FreeFrameCount;

            if (!RunTicklessPolicyProof(baselineFrames))
            {
                return false;
            }

            if (!RunPreemptiveAvx2SmpProof(baselineFrames))
            {
                return false;
            }

            if (!RunIpiTlbShootdownProof(baselineFrames))
            {
                return false;
            }

            return true;
        }

        /// <summary>Builds a 2-section PE32+ image (.text RX + .data RW+NX) in a temporary 16 KiB physical buffer and loads it into <paramref name="task"/>.</summary>
        /// <param name="task">Target task receiving the loaded PE32+ sections.</param>
        /// <param name="codeStart">Start address of Ring-3 machine-code payload bytes.</param>
        /// <param name="codeLength">Byte length of the machine-code payload.</param>
        /// <param name="entryRip">Receives the resolved entry point address on success.</param>
        /// <returns>True when the PE32+ image loaded cleanly and the temporary buffer was reclaimed.</returns>
        private static bool LoadPayloadAsPe32Plus(TaskControlBlock* task, ulong codeStart, ulong codeLength, out ulong entryRip)
        {
            entryRip = 0;
            if (codeLength == 0 || codeLength > 0x1000UL)
            {
                return false;
            }

            const int imageSize = 0x3000;
            ulong pePhys = PhysicalAllocator.AllocZeroContiguous4K(3u);
            if (pePhys == 0)
            {
                return false;
            }

            byte* pe = (byte*)PhysicalAllocator.PhysToVirt(pePhys);
            *(ushort*)(pe + 0x00) = 0x5A4D;
            *(uint*)(pe + 0x3C) = 0x80u;

            byte* hdr = pe + 0x80;
            *(uint*)(hdr + 0) = 0x00004550u;
            *(ushort*)(hdr + 4) = 0x8664;
            *(ushort*)(hdr + 6) = 2;
            *(ushort*)(hdr + 20) = 0xF0;
            *(ushort*)(hdr + 22) = 0x0022;
            *(ushort*)(hdr + 24) = 0x020B;
            *(uint*)(hdr + 40) = 0x1000u;
            *(ulong*)(hdr + 48) = PeImageBase;
            *(uint*)(hdr + 56) = 0x1000u;
            *(uint*)(hdr + 60) = 0x1000u;
            *(uint*)(hdr + 80) = 0x3000u;
            *(uint*)(hdr + 84) = 0x1000u;
            *(uint*)(hdr + 132) = 16u;

            byte* secs = hdr + 24 + 0xF0;
            *(ulong*)(secs + 0) = 0x747865742EUL;
            *(uint*)(secs + 8) = (uint)codeLength;
            *(uint*)(secs + 12) = 0x1000u;
            *(uint*)(secs + 16) = 0x1000u;
            *(uint*)(secs + 20) = 0x1000u;
            *(uint*)(secs + 36) = 0x60000020u;

            *(ulong*)(secs + 40) = 0x617461642EUL;
            *(uint*)(secs + 48) = 0x1000u;
            *(uint*)(secs + 52) = 0x2000u;
            *(uint*)(secs + 56) = 0x1000u;
            *(uint*)(secs + 60) = 0x2000u;
            *(uint*)(secs + 76) = 0xC0000040u;

            byte* src = (byte*)codeStart;
            for (ulong i = 0; i < codeLength; i++)
            {
                pe[0x1000UL + i] = src[i];
            }

            KernelStatus st = PeImageLoader.LoadPe32Plus(task, pe, (nuint)imageSize, 0, out entryRip, out ulong loadedBase);
            for (ulong f = 0; f < 3UL; f++)
            {
                PhysicalAllocator.FreeFrame4K(pePhys + (f * PhysicalAllocator.Page4K));
            }
            return st == KernelStatus.Ok && loadedBase == PeImageBase;
        }

        /// <summary>Proves SCHED-01: zero timer ticks when idle, zero timer ticks for 1 sole Ring-3 thread, and exact 1 tick for an explicit one-shot deadline.</summary>
        /// <param name="baselineFrames">Expected free frame count after teardown.</param>
        /// <returns>True when all tickless policy checks pass with zero leaks.</returns>
        private static bool RunTicklessPolicyProof(ulong baselineFrames)
        {
            if (!Scheduler.VerifyIdleZeroTicks(5_000UL, out uint idleIrqs))
            {
                Telemetry.Begin("stage3a", "tickless_policy", "fail");
                Telemetry.FieldDec("idle_irqs", idleIrqs);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3A tickless idle observed unexpected timer IRQs");
                return false;
            }

            TaskControlBlock* task = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (task == null ||
                !LoadPayloadAsPe32Plus(task, CpuNative.GetSmpAvx2CodeStart(), CpuNative.GetSmpAvx2CodeEnd() - CpuNative.GetSmpAvx2CodeStart(), out ulong entryRip))
            {
                if (task != null) TaskManager.DestroyTask(task);
                SerialCom1.WriteLine("[FAIL] Stage 3A tickless PE32+ task creation failed");
                return false;
            }

            if (VmoStore.Create(task, PageTables.Page4K, 0, out ulong coordHandle) != KernelStatus.Ok ||
                VmoStore.Map(task, 0, coordHandle, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(task);
                SerialCom1.WriteLine("[FAIL] Stage 3A tickless coord VMO setup failed");
                return false;
            }

            ThreadControlBlock* soleThread = ThreadManager.CreateThread(task, entryRip, 0x8000_0000UL, CoordVirtAddr);
            if (soleThread == null)
            {
                TaskManager.DestroyTask(task);
                SerialCom1.WriteLine("[FAIL] Stage 3A tickless sole thread creation failed");
                return false;
            }
            soleThread->ParkOnYield = 1u;

            uint irqsBeforeSole = Scheduler.ReadTotalTimerIrqs();
            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.SubmitThread(soleThread, 0u);
            while (Scheduler.TryRunNextOnCurrentCore())
            {
            }
            uint soleIrqs = Scheduler.ReadTotalTimerIrqs() - irqsBeforeSole;

            uint doneFlag = 0;
            VmoStore.ReadBytes(task, coordHandle, 8UL, (byte*)&doneFlag, 4UL);
            TaskManager.DestroyTask(task);

            if (doneFlag != 1u || soleIrqs != 0u)
            {
                Telemetry.Begin("stage3a", "tickless_policy", "fail");
                Telemetry.FieldDec("done", doneFlag);
                Telemetry.FieldDec("sole_thread_irqs", soleIrqs);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3A sole-thread tickless check failed");
                return false;
            }

            uint irqsBeforeOneShot = Scheduler.ReadTotalTimerIrqs();
            ulong twoMsTicks = (LocalApic.TscHz / 1000UL) * 2UL;
            LocalApic.ArmOneShotTscDeadline(CpuNative.Rdtsc() + twoMsTicks);
            CpuNative.EnableIrqsAndHaltOnce();
            uint oneShotIrqs = Scheduler.ReadTotalTimerIrqs() - irqsBeforeOneShot;

            bool afterAutoDisarmClean = Scheduler.VerifyIdleZeroTicks(5_000UL, out uint followUpIrqs);

            ulong leaked = baselineFrames > PhysicalAllocator.FreeFrameCount
                ? (baselineFrames - PhysicalAllocator.FreeFrameCount)
                : (PhysicalAllocator.FreeFrameCount - baselineFrames);

            if (oneShotIrqs != 1u || !afterAutoDisarmClean || leaked != 0)
            {
                Telemetry.Begin("stage3a", "tickless_policy", "fail");
                Telemetry.FieldDec("oneshot_irqs", oneShotIrqs);
                Telemetry.FieldDec("followup_irqs", followUpIrqs);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3A one-shot deadline or auto-disarm check failed");
                return false;
            }

            Telemetry.Begin("stage3a", "tickless_policy", "pass");
            Telemetry.FieldDec("idle_irqs", idleIrqs);
            Telemetry.FieldDec("sole_thread_irqs", soleIrqs);
            Telemetry.FieldDec("oneshot_irqs", oneShotIrqs);
            Telemetry.End();

            SerialCom1.WriteLine("[BASALT] SCHED-01 tickless policy verified (idle=0, sole_thread=0, oneshot=1, auto-disarm=ok)");
            return true;
        }

        /// <summary>Runs 16 Ring-3 PE32+ AVX2 compute threads across 4 SMP cores under 1 kHz hardware preemption with zero YMM/GPR corruption.</summary>
        /// <param name="baselineFrames">Expected free frame count after teardown.</param>
        /// <returns>True when all 16 threads complete cleanly with live audit and zero leaked frames.</returns>
        private static bool RunPreemptiveAvx2SmpProof(ulong baselineFrames)
        {
            const int TaskCount = 4;
            const int ThreadsPerTask = 4;
            const int TotalThreads = TaskCount * ThreadsPerTask;

            TaskControlBlock** tasks = stackalloc TaskControlBlock*[TaskCount];
            for (int i = 0; i < TaskCount; i++)
            {
                tasks[i] = null;
            }

            ulong codeStart = CpuNative.GetSmpAvx2CodeStart();
            ulong codeLen = CpuNative.GetSmpAvx2CodeEnd() - codeStart;

            for (int i = 0; i < TaskCount; i++)
            {
                tasks[i] = TaskManager.CreateEmptyTask(TaskFlags.None);
                if (tasks[i] == null || !LoadPayloadAsPe32Plus(tasks[i], codeStart, codeLen, out _))
                {
                    for (int k = i; k >= 0; k--)
                    {
                        if (tasks[k] != null) TaskManager.DestroyTask(tasks[k]);
                    }
                    SerialCom1.WriteLine("[FAIL] Stage 3A AVX2 PE32+ task setup failed");
                    return false;
                }
            }

            if (VmoStore.Create(tasks[0], PageTables.Page4K, 0, out ulong coordHandle) != KernelStatus.Ok ||
                VmoStore.Map(tasks[0], 0, coordHandle, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
            {
                for (int k = TaskCount - 1; k >= 0; k--) TaskManager.DestroyTask(tasks[k]);
                SerialCom1.WriteLine("[FAIL] Stage 3A shared coord VMO create/map failed");
                return false;
            }

            for (int i = 1; i < TaskCount; i++)
            {
                if (!TaskManager.TryInsertHandle(tasks[0], ObjectKind.Task, RightsMask.AllTask, tasks[i]->TaskId, 0, out ulong tCap, out _) ||
                    VmoStore.Map(tasks[0], tCap, coordHandle, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
                {
                    for (int k = TaskCount - 1; k >= 0; k--) TaskManager.DestroyTask(tasks[k]);
                    SerialCom1.WriteLine("[FAIL] Stage 3A shared coord VMO cross-task map failed");
                    return false;
                }
            }

            ulong* coordFramePtr = GetFirstVmoPageVirt(tasks[0], coordHandle);
            if (coordFramePtr == null)
            {
                for (int k = TaskCount - 1; k >= 0; k--) TaskManager.DestroyTask(tasks[k]);
                SerialCom1.WriteLine("[FAIL] Stage 3A failed to resolve coord VMO physical page");
                return false;
            }
            byte* coordBytes = (byte*)coordFramePtr;
            uint* gateSatisfiedPtr = (uint*)(coordBytes + 0);
            uint* completedCountPtr = (uint*)(coordBytes + 4);

            uint onlineCpus = CpuLocal.OnlineCpuCount;
            ulong* preemptsBefore = stackalloc ulong[32];
            for (uint c = 0; c < onlineCpus; c++)
            {
                preemptsBefore[c] = CpuLocal.GetCpuSlot(c)->PreemptCount;
            }
            uint totalPreemptsBefore = Scheduler.ReadTotalTimerPreemptions();

            ulong entryRip = PeImageBase + 0x1000UL;
            ThreadControlBlock** threads = stackalloc ThreadControlBlock*[TotalThreads];
            for (int t = 0; t < TotalThreads; t++)
            {
                int taskIdx = t / ThreadsPerTask;
                threads[t] = ThreadManager.CreateThread(tasks[taskIdx], entryRip, (ulong)t, CoordVirtAddr);
                if (threads[t] == null)
                {
                    for (int k = TaskCount - 1; k >= 0; k--) TaskManager.DestroyTask(tasks[k]);
                    SerialCom1.WriteLine("[FAIL] Stage 3A AVX2 thread creation failed");
                    return false;
                }
                threads[t]->ParkOnYield = 1u;
            }

            Scheduler.VerifyPreemption1kHz = true;
            for (int t = 0; t < TotalThreads; t++)
            {
                Scheduler.SubmitThread(threads[t], (uint)(t % (int)onlineCpus));
            }

            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = (LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL) * 8UL;
            bool gateOpened = false;
            bool timedOut = false;

            while (CpuNative.VolatileReadU32(completedCountPtr) < (uint)TotalThreads)
            {
                if (!gateOpened)
                {
                    uint deltaPreempts = Scheduler.ReadTotalTimerPreemptions() - totalPreemptsBefore;
                    bool allCoresPreempted = true;
                    for (uint c = 0; c < onlineCpus; c++)
                    {
                        if (CpuLocal.GetCpuSlot(c)->PreemptCount - preemptsBefore[c] == 0)
                        {
                            allCoresPreempted = false;
                            break;
                        }
                    }
                    if (deltaPreempts >= 24u && allCoresPreempted)
                    {
                        CpuNative.VolatileWriteU32(gateSatisfiedPtr, 1u);
                        gateOpened = true;
                    }
                }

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

            uint completed = CpuNative.VolatileReadU32(completedCountPtr);
            uint totalPreemptions = Scheduler.ReadTotalTimerPreemptions() - totalPreemptsBefore;
            int verifiedThreads = 0;
            for (int t = 0; t < TotalThreads; t++)
            {
                if (coordBytes[64 + t] == 1)
                {
                    verifiedThreads++;
                }
            }

            AuditReport liveAudit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("stage3a", "audit_live", in liveAudit);

            for (int k = TaskCount - 1; k >= 0; k--)
            {
                TaskManager.DestroyTask(tasks[k]);
            }

            ulong leaked = baselineFrames > PhysicalAllocator.FreeFrameCount
                ? (baselineFrames - PhysicalAllocator.FreeFrameCount)
                : (PhysicalAllocator.FreeFrameCount - baselineFrames);

            if (timedOut || !gateOpened || completed != (uint)TotalThreads || verifiedThreads != TotalThreads ||
                !liveAudit.Passed || leaked != 0)
            {
                Telemetry.Begin("stage3a", "preempt_avx2_smp", "fail");
                Telemetry.FieldDec("cpus", onlineCpus);
                Telemetry.FieldDec("threads", (ulong)verifiedThreads);
                Telemetry.FieldDec("preemptions", totalPreemptions);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3A 16-thread 4-core AVX2 preemption proof failed");
                return false;
            }

            Telemetry.Begin("stage3a", "preempt_avx2_smp", "pass");
            Telemetry.FieldDec("cpus", onlineCpus);
            Telemetry.FieldDec("threads", (ulong)verifiedThreads);
            Telemetry.FieldDec("preemptions", totalPreemptions);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.Write("[BASALT] 16-thread 4-core AVX2 preemption verified (preemptions=");
            SerialCom1.WriteDec(totalPreemptions);
            SerialCom1.WriteLine(" ymm_corrupt=0 leaked=0)");
            return true;
        }

        /// <summary>Proves MEM-05: synchronous cross-core IPI TLB shootdowns across 3 remote APs on VmoRevoke followed by immediate remote #PF.</summary>
        /// <param name="baselineFrames">Expected free frame count after teardown.</param>
        /// <returns>True when all remote APs acknowledge shootdown IPIs synchronously and AP 1 faults immediately on post-revoke load.</returns>
        private static bool RunIpiTlbShootdownProof(ulong baselineFrames)
        {
            uint onlineCpus = CpuLocal.OnlineCpuCount;
            uint remoteReaders = onlineCpus > 1u ? (onlineCpus - 1u) : 1u;

            TaskControlBlock* ownerTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* readerTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (ownerTask == null || readerTask == null)
            {
                if (readerTask != null) TaskManager.DestroyTask(readerTask);
                if (ownerTask != null) TaskManager.DestroyTask(ownerTask);
                SerialCom1.WriteLine("[FAIL] Stage 3A TLB shootdown task creation failed");
                return false;
            }

            if (!LoadPayloadAsPe32Plus(readerTask, CpuNative.GetSmpTlbCodeStart(), CpuNative.GetSmpTlbCodeEnd() - CpuNative.GetSmpTlbCodeStart(), out ulong entryRip))
            {
                TaskManager.DestroyTask(readerTask);
                TaskManager.DestroyTask(ownerTask);
                SerialCom1.WriteLine("[FAIL] Stage 3A TLB shootdown PE32+ load failed");
                return false;
            }

            ulong magic = TlbCanaryMagic;
            if (!TaskManager.TryInsertHandle(ownerTask, ObjectKind.Task, RightsMask.AllTask, readerTask->TaskId, 0, out ulong readerCap, out _) ||
                VmoStore.Create(ownerTask, PageTables.Page4K, 0, out ulong dataVmo) != KernelStatus.Ok ||
                VmoStore.WriteBytes(ownerTask, dataVmo, 0, (byte*)&magic, 8UL) != KernelStatus.Ok ||
                VmoStore.Grant(ownerTask, dataVmo, RightsMask.Read | RightsMask.Map, out ulong roCap) != KernelStatus.Ok ||
                VmoStore.Map(ownerTask, readerCap, roCap, SharedDataVirtAddr, 0, PageTables.Page4K, MapProt.Read, out _) != KernelStatus.Ok ||
                VmoStore.Create(ownerTask, PageTables.Page4K, 0, out ulong coordVmo) != KernelStatus.Ok ||
                VmoStore.Map(ownerTask, readerCap, coordVmo, CoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(readerTask);
                TaskManager.DestroyTask(ownerTask);
                SerialCom1.WriteLine("[FAIL] Stage 3A TLB shootdown VMO setup failed");
                return false;
            }

            ulong* coordPage = GetFirstVmoPageVirt(ownerTask, coordVmo);
            if (coordPage == null)
            {
                TaskManager.DestroyTask(readerTask);
                TaskManager.DestroyTask(ownerTask);
                return false;
            }
            byte* coordBytes = (byte*)coordPage;
            uint* cachedReadyPtr = (uint*)(coordBytes + 0);
            uint* revokeDonePtr = (uint*)(coordBytes + 4);
            uint* siblingsParkPtr = (uint*)(coordBytes + 8);
            uint* triggerFaultPtr = (uint*)(coordBytes + 12);

            Scheduler.VerifyPreemption1kHz = false;
            ThreadControlBlock** workers = stackalloc ThreadControlBlock*[32];
            for (uint w = 0; w < remoteReaders; w++)
            {
                workers[w] = ThreadManager.CreateThread(readerTask, entryRip, w, CoordVirtAddr);
                if (workers[w] == null)
                {
                    TaskManager.DestroyTask(readerTask);
                    TaskManager.DestroyTask(ownerTask);
                    SerialCom1.WriteLine("[FAIL] Stage 3A TLB reader thread creation failed");
                    return false;
                }
                workers[w]->ParkOnYield = 1u;
            }
            for (uint w = 0; w < remoteReaders; w++)
            {
                uint targetCpu = onlineCpus > 1u ? (w + 1u) : 0u;
                Scheduler.SubmitThread(workers[w], targetCpu);
            }

            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = (LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL) * 5UL;
            while (CpuNative.VolatileReadU32(cachedReadyPtr) < remoteReaders)
            {
                if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                {
                    Scheduler.DrainAndReset();
                    TaskManager.DestroyTask(readerTask);
                    TaskManager.DestroyTask(ownerTask);
                    SerialCom1.WriteLine("[FAIL] Stage 3A TLB readers timed out before caching VMO");
                    return false;
                }
                CpuNative.SpinPause();
            }

            ulong acksBefore = TlbShootdown.CompletedIpiAcks;
            KernelStatus revokeSt = VmoStore.Revoke(ownerTask, dataVmo);
            ulong remoteAcks = TlbShootdown.CompletedIpiAcks - acksBefore;

            CpuNative.VolatileWriteU32(revokeDonePtr, 1u);

            ulong expectedSiblings = remoteReaders > 1u ? (remoteReaders - 1u) : 0UL;
            while (CpuNative.VolatileReadU32(siblingsParkPtr) < expectedSiblings ||
                   !IsSingleFaultWorkerMask(CpuNative.VolatileReadU64(&readerTask->ActiveCpuMask), onlineCpus))
            {
                if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                {
                    Scheduler.DrainAndReset();
                    TaskManager.DestroyTask(readerTask);
                    TaskManager.DestroyTask(ownerTask);
                    SerialCom1.WriteLine("[FAIL] Stage 3A TLB sibling readers timed out while parking");
                    return false;
                }
                CpuNative.SpinPause();
            }

            TaskManager.LastFault = default;
            CpuNative.VolatileWriteU32(triggerFaultPtr, 1u);

            while (readerTask->State != TaskState.Free)
            {
                if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                {
                    Scheduler.DrainAndReset();
                    TaskManager.DestroyTask(readerTask);
                    TaskManager.DestroyTask(ownerTask);
                    SerialCom1.WriteLine("[FAIL] Stage 3A AP1 post-shootdown #PF timed out");
                    return false;
                }
                CpuNative.SpinPause();
            }

            Scheduler.DrainAndReset();
            TaskManager.DestroyTask(ownerTask);

            ulong leaked = baselineFrames > PhysicalAllocator.FreeFrameCount
                ? (baselineFrames - PhysicalAllocator.FreeFrameCount)
                : (PhysicalAllocator.FreeFrameCount - baselineFrames);

            if (revokeSt != KernelStatus.Ok ||
                remoteAcks != remoteReaders ||
                TaskManager.LastFault.FaultKind != 14u ||
                TaskManager.LastFault.FaultAddress != SharedDataVirtAddr ||
                leaked != 0)
            {
                Telemetry.Begin("stage3a", "ipi_tlb_shootdown", "fail");
                Telemetry.FieldDec("remote_acks", remoteAcks);
                Telemetry.FieldDec("vec", TaskManager.LastFault.FaultKind);
                Telemetry.FieldHex("cr2", TaskManager.LastFault.FaultAddress);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 3A cross-core IPI TLB shootdown verification failed");
                return false;
            }

            Telemetry.Begin("stage3a", "ipi_tlb_shootdown", "pass");
            Telemetry.FieldDec("remote_acks", remoteAcks);
            Telemetry.FieldDec("vec", TaskManager.LastFault.FaultKind);
            Telemetry.FieldHex("cr2", TaskManager.LastFault.FaultAddress);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.Write("[BASALT] Cross-core IPI TLB shootdown verified (remote_acks=");
            SerialCom1.WriteDec(remoteAcks);
            SerialCom1.WriteLine(" post_revoke_pf=14 leaked=0)");
            return true;
        }

        /// <summary>Returns true when <paramref name="activeMask"/> indicates exactly one active core for the post-revoke fault worker.</summary>
        /// <param name="activeMask">Current <see cref="TaskControlBlock.ActiveCpuMask"/> bitmask.</param>
        /// <param name="onlineCpus">Count of online logical processors.</param>
        /// <returns>True if exactly one bit is set and, on multicore runs, that bit is a remote Application Processor.</returns>
        private static bool IsSingleFaultWorkerMask(ulong activeMask, uint onlineCpus)
        {
            if (activeMask == 0UL || (activeMask & (activeMask - 1UL)) != 0UL)
            {
                return false;
            }
            return onlineCpus <= 1u || (activeMask & 1UL) == 0UL;
        }

        /// <summary>Resolves the higher-half virtual address of page 0 of a VMO held by <paramref name="owner"/>.</summary>
        /// <param name="owner">Task holding <paramref name="vmoHandle"/>.</param>
        /// <param name="vmoHandle">Capability handle referencing the VMO.</param>
        /// <returns>Higher-half virtual pointer to page 0, or null on invalid handle.</returns>
        private static ulong* GetFirstVmoPageVirt(TaskControlBlock* owner, ulong vmoHandle)
        {
            fixed (Basalt.Kernel.Sync.TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (Basalt.Kernel.Sync.TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                Basalt.Kernel.Sync.SpinLockToken tTok = Basalt.Kernel.Sync.IrqSpinLock.Acquire(tlk, Basalt.Kernel.Sync.LockRank.TaskTable);
                Basalt.Kernel.Sync.SpinLockToken vTok = Basalt.Kernel.Sync.IrqSpinLock.Acquire(vlk, Basalt.Kernel.Sync.LockRank.VmoTable);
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
                Basalt.Kernel.Sync.IrqSpinLock.Release(vlk, vTok);
                Basalt.Kernel.Sync.IrqSpinLock.Release(tlk, tTok);
                return ptr;
            }
        }
    }
}
