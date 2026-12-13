using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel
{
    /// <summary>Executes Stage 2 Ring-3 capability, VMO zero-copy, revocation, fault-policy, and seeded fuzz proofs.</summary>
    internal static unsafe class Stage2Proof
    {
        /// <summary>Fixed Ring-3 virtual address where Task A maps the shared read-only VMO into peer tasks.</summary>
        private const ulong SharedReadVirt = 0x0000_0080_0020_0000UL;

        /// <summary>Base Ring-3 virtual address range used during the deterministic in-kernel seeded fuzz test.</summary>
        private const ulong FuzzVirtBase = 0x0000_0080_0200_0000UL;

        /// <summary>Number of deterministic in-kernel operations executed by <see cref="RunSeededFuzz"/>.</summary>
        private const int KernelFuzzOps = 128;

        /// <summary>Advances a 64-bit XorShift PRNG state deterministically.</summary>
        /// <param name="state">Mutable non-zero 64-bit PRNG state.</param>
        /// <returns>The next pseudo-random 64-bit unsigned integer.</returns>
        private static ulong NextRand(ref ulong state)
        {
            ulong x = state == 0 ? BootOptions.DefaultSeed : state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            state = x;
            return x;
        }

        /// <summary>Runs the complete Stage 2 verification suite including live double-entry audits and seeded fuzzing.</summary>
        /// <param name="seed">Deterministic 64-bit seed from <see cref="BootConfig.Seed"/>.</param>
        /// <returns>True when every Stage 2 gate and frame accounting check passes.</returns>
        internal static bool Run(ulong seed)
        {
            TaskManager.Initialize();

            ulong baselineFrames = PhysicalAllocator.FreeFrameCount;

            ulong block2M = PhysicalAllocator.AllocZeroFrame2M();
            if (block2M == 0 || (block2M & 0x1F_FFFFUL) != 0)
            {
                Telemetry.Begin("stage2", "alloc_2m", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] 2MiB frame allocation failed");
                return false;
            }
            ulong* block2MVirt = (ulong*)PhysicalAllocator.PhysToVirt(block2M);
            if (block2MVirt[0] != 0 || block2MVirt[(0x20_0000 / 8) - 1] != 0)
            {
                Telemetry.Begin("stage2", "alloc_2m", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] 2MiB frame not zeroed");
                return false;
            }
            PhysicalAllocator.FreeFrame2M(block2M);
            if (PhysicalAllocator.FreeFrameCount != baselineFrames)
            {
                Telemetry.Begin("stage2", "alloc_2m", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] 2MiB free accounting mismatch");
                return false;
            }
            Telemetry.Begin("stage2", "alloc_2m", "pass");
            Telemetry.FieldHex("phys", block2M);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] 2MiB frame alloc/free verified");

            TaskControlBlock* taskA = TaskManager.CreateRing3Task(
                TaskFlags.None,
                CpuNative.GetTaskAPayloadStart(),
                CpuNative.GetTaskAPayloadEnd() - CpuNative.GetTaskAPayloadStart());

            TaskControlBlock* taskB1 = TaskManager.CreateRing3Task(
                TaskFlags.None,
                CpuNative.GetTaskBWritePayloadStart(),
                CpuNative.GetTaskBWritePayloadEnd() - CpuNative.GetTaskBWritePayloadStart());

            TaskControlBlock* taskB2 = TaskManager.CreateRing3Task(
                TaskFlags.None,
                CpuNative.GetTaskBRevokePayloadStart(),
                CpuNative.GetTaskBRevokePayloadEnd() - CpuNative.GetTaskBRevokePayloadStart());

            TaskControlBlock* taskB3 = TaskManager.CreateRing3Task(
                TaskFlags.FreezeOnFault,
                CpuNative.GetTaskBRevokePayloadStart(),
                CpuNative.GetTaskBRevokePayloadEnd() - CpuNative.GetTaskBRevokePayloadStart());

            if (taskA == null || taskB1 == null || taskB2 == null || taskB3 == null)
            {
                SerialCom1.WriteLine("[FAIL] Failed to allocate Ring-3 Stage 2 tasks");
                return false;
            }

            if (!TaskManager.TryInsertHandle(taskA, ObjectKind.Task, RightsMask.AllTask, taskB1->TaskId, 0, out ulong capB1, out _) ||
                !TaskManager.TryInsertHandle(taskA, ObjectKind.Task, RightsMask.AllTask, taskB2->TaskId, 0, out ulong capB2, out _) ||
                !TaskManager.TryInsertHandle(taskA, ObjectKind.Task, RightsMask.AllTask, taskB3->TaskId, 0, out ulong capB3, out _))
            {
                SerialCom1.WriteLine("[FAIL] Failed to seed Task A handles");
                return false;
            }

            taskA->Context.Rdi = capB1;
            taskA->Context.Rsi = capB2;
            taskA->Context.R14 = capB3;

            TaskRunOutcome outA1 = TaskManager.RunTask(taskA);
            if (outA1 != TaskRunOutcome.Yielded)
            {
                Telemetry.Begin("stage2", "task_a_phase1", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Task A phase 1 did not yield cleanly");
                return false;
            }
            Telemetry.Begin("stage2", "task_a_phase1", "pass");
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] Ring-3 Task A VMO write + W^X/attenuation/trampoline checks ok");

            TaskRunOutcome outB1 = TaskManager.RunTask(taskB1);
            if (outB1 != TaskRunOutcome.KilledOnFault ||
                TaskManager.LastFault.FaultKind != 14 ||
                (TaskManager.LastFault.ExtraCode & 0x7u) != 0x7u ||
                TaskManager.LastFault.FaultAddress != SharedReadVirt ||
                TaskManager.LastFault.FrozenStateHandle != 0 ||
                taskB1->State != TaskState.Free)
            {
                Telemetry.Begin("stage2", "task_b1_ro_pf", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Task B1 read-only write #PF -> KillAndNotify check failed");
                return false;
            }
            Telemetry.Begin("stage2", "task_b1_ro_pf", "pass");
            Telemetry.FieldDec("vec", TaskManager.LastFault.FaultKind);
            Telemetry.FieldHex("err", TaskManager.LastFault.ExtraCode);
            Telemetry.FieldHex("cr2", TaskManager.LastFault.FaultAddress);
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] Ring-3 Task B1 zero-copy read + RO write #PF -> KillAndNotify");

            if (TaskManager.RunTask(taskB2) != TaskRunOutcome.Yielded ||
                TaskManager.RunTask(taskB3) != TaskRunOutcome.Yielded)
            {
                SerialCom1.WriteLine("[FAIL] Task B2/B3 pre-revoke zero-copy read failed");
                return false;
            }

            if (TaskManager.RunTask(taskA) != TaskRunOutcome.Yielded)
            {
                SerialCom1.WriteLine("[FAIL] Task A phase 2 VmoRevoke failed");
                return false;
            }

            TaskRunOutcome outB2 = TaskManager.RunTask(taskB2);
            if (outB2 != TaskRunOutcome.KilledOnFault ||
                TaskManager.LastFault.FaultKind != 14 ||
                (TaskManager.LastFault.ExtraCode & 0x7u) != 0x4u ||
                TaskManager.LastFault.FaultAddress != SharedReadVirt ||
                TaskManager.LastFault.FrozenStateHandle != 0 ||
                taskB2->State != TaskState.Free)
            {
                Telemetry.Begin("stage2", "task_b2_revoke_pf", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Task B2 post-VmoRevoke #PF -> KillAndNotify failed");
                return false;
            }
            Telemetry.Begin("stage2", "task_b2_revoke_pf", "pass");
            Telemetry.FieldDec("vec", TaskManager.LastFault.FaultKind);
            Telemetry.FieldHex("err", TaskManager.LastFault.ExtraCode);
            Telemetry.FieldHex("cr2", TaskManager.LastFault.FaultAddress);
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] Ring-3 Task B2 post-VmoRevoke read #PF -> KillAndNotify");

            ulong expectedFaultRip = TaskManager.UserCodeVirtAddr + CpuNative.GetTaskBRevokeFaultOffset();
            TaskRunOutcome outB3 = TaskManager.RunTask(taskB3);
            if (outB3 != TaskRunOutcome.FrozenOnFault ||
                taskB3->State != TaskState.Frozen ||
                TaskManager.LastFault.FrozenStateHandle == 0 ||
                TaskManager.LastFault.FaultKind != 14 ||
                TaskManager.LastFault.FaultAddress != SharedReadVirt ||
                TaskManager.LastFault.FaultRip != expectedFaultRip ||
                taskB3->FrozenTrapFrame.Rip != expectedFaultRip)
            {
                Telemetry.Begin("stage2", "task_b3_freeze", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Task B3 FreezeOnFault verification failed");
                return false;
            }

            Telemetry.Begin("stage2", "task_b3_freeze", "pass");
            Telemetry.FieldHex("rip", taskB3->FrozenTrapFrame.Rip);
            Telemetry.FieldHex("token", TaskManager.LastFault.FrozenStateHandle);
            Telemetry.End();

            SerialCom1.Write("[BASALT] Ring-3 Task B3 FreezeOnFault suspended at rip=");
            SerialCom1.WriteHex(taskB3->FrozenTrapFrame.Rip);
            SerialCom1.Write(" token=");
            SerialCom1.WriteHex(TaskManager.LastFault.FrozenStateHandle);
            SerialCom1.WriteLine("");

            AuditReport liveAudit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("stage2", "audit_live", in liveAudit);
            if (!liveAudit.Passed)
            {
                SerialCom1.WriteLine("[FAIL] Stage 2 live double-entry audit failed");
                return false;
            }

            TaskManager.DestroyTask(taskB3);
            TaskManager.DestroyTask(taskA);

            ulong leaked = baselineFrames > PhysicalAllocator.FreeFrameCount
                ? (baselineFrames - PhysicalAllocator.FreeFrameCount)
                : (PhysicalAllocator.FreeFrameCount - baselineFrames);

            if (leaked != 0)
            {
                Telemetry.Begin("stage2", "teardown", "fail");
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.Write("[FAIL] Stage 2 frame leak detected: ");
                SerialCom1.WriteDec(leaked);
                SerialCom1.WriteLine(" frames");
                return false;
            }

            Telemetry.Begin("stage2", "teardown", "pass");
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] Stage 2 frame accounting exact (leaked=0)");

            if (!RunSeededFuzz(seed, baselineFrames))
            {
                return false;
            }

            return true;
        }

        /// <summary>Executes a deterministic seeded in-kernel VMO and capability fuzz workload verified by <see cref="KernelAudit"/>.</summary>
        /// <param name="seed">Initial 64-bit PRNG seed.</param>
        /// <param name="baselineFrames">Expected free frame count after teardown.</param>
        /// <returns>True if all fuzz invariants and post-teardown leak checks pass.</returns>
        private static bool RunSeededFuzz(ulong seed, ulong baselineFrames)
        {
            ulong prng = seed == 0 ? BootOptions.DefaultSeed : seed;
            TaskControlBlock* owner = TaskManager.CreateRing3Task(
                TaskFlags.None,
                CpuNative.GetTaskAPayloadStart(),
                CpuNative.GetTaskAPayloadEnd() - CpuNative.GetTaskAPayloadStart());
            TaskControlBlock* peer = TaskManager.CreateRing3Task(
                TaskFlags.None,
                CpuNative.GetTaskAPayloadStart(),
                CpuNative.GetTaskAPayloadEnd() - CpuNative.GetTaskAPayloadStart());

            if (owner == null || peer == null)
            {
                SerialCom1.WriteLine("[FAIL] Seeded fuzz task allocation failed");
                return false;
            }

            if (!TaskManager.TryInsertHandle(owner, ObjectKind.Task, RightsMask.AllTask, peer->TaskId, 0, out ulong peerCap, out _))
            {
                TaskManager.DestroyTask(peer);
                TaskManager.DestroyTask(owner);
                return false;
            }

            ulong* vmoHandles = stackalloc ulong[12];
            ulong* derivedHandles = stackalloc ulong[12];
            int vmoCount = 0;
            int derivedCount = 0;

            for (int op = 0; op < KernelFuzzOps; op++)
            {
                ulong r = NextRand(ref prng);
                uint action = (uint)(r % 6UL);

                if (action == 0 && vmoCount < 12)
                {
                    ulong pages = (r >> 8) % 4UL + 1UL;
                    KernelStatus st = VmoStore.Create(owner, pages * PageTables.Page4K, 0, out ulong h);
                    if (st == KernelStatus.Ok)
                    {
                        vmoHandles[vmoCount++] = h;
                    }
                }
                else if (action == 1 && vmoCount > 0 && derivedCount < 12)
                {
                    ulong src = vmoHandles[(int)((r >> 8) % (ulong)vmoCount)];
                    RightsMask rights = ((r >> 16) & 1UL) == 0
                        ? (RightsMask.Read | RightsMask.Map)
                        : (RightsMask.Read | RightsMask.Write | RightsMask.Map);
                    KernelStatus st = VmoStore.Grant(owner, src, rights, out ulong dh);
                    if (st == KernelStatus.Ok)
                    {
                        derivedHandles[derivedCount++] = dh;
                        if (VmoStore.Grant(owner, dh, RightsMask.AllVmo, out _) != KernelStatus.AccessDenied)
                        {
                            TaskManager.DestroyTask(peer);
                            TaskManager.DestroyTask(owner);
                            return false;
                        }
                    }
                }
                else if (action == 2 && (vmoCount > 0 || derivedCount > 0))
                {
                    bool useDerived = derivedCount > 0 && ((r >> 8) & 1UL) != 0;
                    ulong h = useDerived
                        ? derivedHandles[(int)((r >> 12) % (ulong)derivedCount)]
                        : vmoHandles[(int)((r >> 12) % (ulong)vmoCount)];
                    ulong targetTask = ((r >> 16) & 1UL) == 0 ? 0UL : peerCap;
                    ulong vaddr = FuzzVirtBase + (((ulong)op) * 0x10_0000UL);
                    VmoStore.Map(owner, targetTask, h, vaddr, 0, PageTables.Page4K, MapProt.Read, out _);
                }
                else if (action == 3 && vmoCount > 0)
                {
                    ulong h = vmoHandles[(int)((r >> 8) % (ulong)vmoCount)];
                    ulong vaddr = FuzzVirtBase + (((ulong)op) * 0x10_0000UL);
                    if (VmoStore.Map(owner, 0, h, vaddr, 0, PageTables.Page4K, MapProt.Write | MapProt.Execute, out _) != KernelStatus.WxViolation)
                    {
                        TaskManager.DestroyTask(peer);
                        TaskManager.DestroyTask(owner);
                        return false;
                    }
                }
                else if (action == 4 && vmoCount > 0)
                {
                    ulong h = vmoHandles[(int)((r >> 8) % (ulong)vmoCount)];
                    VmoStore.Revoke(owner, h);
                }
                else if (action == 5 && vmoCount > 0)
                {
                    ulong h = vmoHandles[(int)((r >> 8) % (ulong)vmoCount)];
                    if (VmoStore.Map(owner, 0, h, FuzzVirtBase + 1UL, 0, PageTables.Page4K, MapProt.Read, out _) != KernelStatus.InvalidArgument)
                    {
                        TaskManager.DestroyTask(peer);
                        TaskManager.DestroyTask(owner);
                        return false;
                    }
                }

                if (((op + 1) & 31) == 0)
                {
                    AuditReport stepAudit = KernelAudit.VerifyAll();
                    if (!stepAudit.Passed)
                    {
                        Telemetry.EmitAudit("stage2", "seed_fuzz_step", in stepAudit);
                        TaskManager.DestroyTask(peer);
                        TaskManager.DestroyTask(owner);
                        return false;
                    }
                }
            }

            TaskManager.DestroyTask(peer);
            TaskManager.DestroyTask(owner);

            ulong leaked = baselineFrames > PhysicalAllocator.FreeFrameCount
                ? (baselineFrames - PhysicalAllocator.FreeFrameCount)
                : (PhysicalAllocator.FreeFrameCount - baselineFrames);

            AuditReport postAudit = KernelAudit.VerifyAll();
            if (leaked != 0 || !postAudit.Passed)
            {
                Telemetry.Begin("stage2", "seed_fuzz", "fail");
                Telemetry.FieldHex("seed", seed);
                Telemetry.FieldDec("ops", KernelFuzzOps);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 2 seeded fuzz audit failed");
                return false;
            }

            Telemetry.Begin("stage2", "seed_fuzz", "pass");
            Telemetry.FieldHex("seed", seed);
            Telemetry.FieldDec("ops", KernelFuzzOps);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();
            return true;
        }
    }
}
