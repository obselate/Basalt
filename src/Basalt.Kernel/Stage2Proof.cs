using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel
{
    /// <summary>Executes Stage 2 Ring-3 capability, VMO zero-copy, revocation, fault-policy, PE32+ PML4[0], XSAVEOPT, and seeded fuzz proofs.</summary>
    internal static unsafe class Stage2Proof
    {
        /// <summary>Fixed Ring-3 virtual address where Task A maps the shared read-only VMO into peer tasks.</summary>
        private const ulong SharedReadVirt = 0x0000_0080_0020_0000UL;

        /// <summary>Base Ring-3 virtual address range used during the deterministic in-kernel seeded fuzz test.</summary>
        private const ulong FuzzVirtBase = 0x0000_0080_0200_0000UL;

        /// <summary>Standard Windows/PE32+ Ring-3 preferred load base inside PML4[0] proven accessible after higher-half transition.</summary>
        private const ulong PeProofImageBase = 0x0000_0001_4000_0000UL;

        /// <summary>Expected 64-bit constant placed in the PE32+ .rdata section.</summary>
        private const ulong PeRdataMagic = 0x5445535450453332UL;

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

        /// <summary>Runs the complete Stage 2 verification suite including live double-entry audits, PE32+ PML4[0], XSAVEOPT, and seeded fuzzing.</summary>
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

            TaskControlBlock* taskA = TaskManager.CreateRawPayloadTask(
                TaskFlags.None,
                CpuNative.GetTaskAPayloadStart(),
                CpuNative.GetTaskAPayloadEnd() - CpuNative.GetTaskAPayloadStart());

            TaskControlBlock* taskB1 = TaskManager.CreateRawPayloadTask(
                TaskFlags.None,
                CpuNative.GetTaskBWritePayloadStart(),
                CpuNative.GetTaskBWritePayloadEnd() - CpuNative.GetTaskBWritePayloadStart());

            TaskControlBlock* taskB2 = TaskManager.CreateRawPayloadTask(
                TaskFlags.None,
                CpuNative.GetTaskBRevokePayloadStart(),
                CpuNative.GetTaskBRevokePayloadEnd() - CpuNative.GetTaskBRevokePayloadStart());

            TaskControlBlock* taskB3 = TaskManager.CreateRawPayloadTask(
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

            ThreadControlBlock* threadA = ThreadManager.CreateThread(taskA, TaskManager.UserCodeVirtAddr, capB1, capB2, capB3);
            ThreadControlBlock* threadB1 = ThreadManager.CreateThread(taskB1, TaskManager.UserCodeVirtAddr);
            ThreadControlBlock* threadB2 = ThreadManager.CreateThread(taskB2, TaskManager.UserCodeVirtAddr);
            ThreadControlBlock* threadB3 = ThreadManager.CreateThread(taskB3, TaskManager.UserCodeVirtAddr);

            if (threadA == null || threadB1 == null || threadB2 == null || threadB3 == null)
            {
                SerialCom1.WriteLine("[FAIL] Failed to allocate Ring-3 Stage 2 threads");
                return false;
            }

            ThreadRunOutcome outA1 = ThreadManager.RunThread(threadA);
            if (outA1 != ThreadRunOutcome.Yielded || (threadA->Context.Rflags & 0x200UL) == 0)
            {
                Telemetry.Begin("stage2", "task_a_phase1", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Task A phase 1 did not yield cleanly with IF=1");
                return false;
            }
            Telemetry.Begin("stage2", "task_a_phase1", "pass");
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] Ring-3 Task A VMO write + W^X/attenuation/trampoline/IF=1 checks ok");

            ThreadRunOutcome outB1 = ThreadManager.RunThread(threadB1);
            if (outB1 != ThreadRunOutcome.KilledOnFault ||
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

            if (ThreadManager.RunThread(threadB2) != ThreadRunOutcome.Yielded ||
                ThreadManager.RunThread(threadB3) != ThreadRunOutcome.Yielded)
            {
                SerialCom1.WriteLine("[FAIL] Task B2/B3 pre-revoke zero-copy read failed");
                return false;
            }

            if (ThreadManager.RunThread(threadA) != ThreadRunOutcome.Yielded)
            {
                SerialCom1.WriteLine("[FAIL] Task A phase 2 VmoRevoke failed");
                return false;
            }

            ThreadRunOutcome outB2 = ThreadManager.RunThread(threadB2);
            if (outB2 != ThreadRunOutcome.KilledOnFault ||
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
            ThreadRunOutcome outB3 = ThreadManager.RunThread(threadB3);
            if (outB3 != ThreadRunOutcome.FrozenOnFault ||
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

            if (!RunPeLoaderAndFoundationProof(baselineFrames))
            {
                return false;
            }

            if (!RunSeededFuzz(seed, baselineFrames))
            {
                return false;
            }

            return true;
        }

        /// <summary>Builds a 3-section PE32+ image at 0x1_4000_0000 inside PML4[0] and proves W^X, IF=1, XSAVEOPT XMM3, null-guard #PF, and stack-guard #PF.</summary>
        /// <param name="baselineFrames">Expected free frame count after teardown.</param>
        /// <returns>True if all PE32+ and Step 0 foundation hardware checks pass with zero leaks.</returns>
        private static bool RunPeLoaderAndFoundationProof(ulong baselineFrames)
        {
            const int imageSize = 0x4000;
            ulong pePhys = PhysicalAllocator.AllocZeroContiguous4K(4u);
            if (pePhys == 0)
            {
                SerialCom1.WriteLine("[FAIL] Failed to allocate temporary PE32+ image buffer");
                return false;
            }
            byte* pe = (byte*)PhysicalAllocator.PhysToVirt(pePhys);

            *(ushort*)(pe + 0x00) = 0x5A4D;
            *(uint*)(pe + 0x3C) = 0x80u;

            byte* hdr = pe + 0x80;
            *(uint*)(hdr + 0) = 0x00004550u;
            *(ushort*)(hdr + 4) = 0x8664;
            *(ushort*)(hdr + 6) = 3;
            *(ushort*)(hdr + 20) = 0xF0;
            *(ushort*)(hdr + 22) = 0x0022;

            *(ushort*)(hdr + 24) = 0x020B;
            *(uint*)(hdr + 40) = 0x1000u;
            *(ulong*)(hdr + 48) = PeProofImageBase;
            *(uint*)(hdr + 56) = 0x1000u;
            *(uint*)(hdr + 60) = 0x1000u;
            *(uint*)(hdr + 80) = 0x5000u;
            *(uint*)(hdr + 84) = 0x1000u;
            *(uint*)(hdr + 132) = 16u;

            byte* secs = hdr + 24 + 0xF0;

            ulong codeSrc = CpuNative.GetPeTestCodeStart();
            ulong codeLen = CpuNative.GetPeTestCodeEnd() - codeSrc;
            if (codeLen == 0 || codeLen > 0x1000UL)
            {
                for (ulong f = 0; f < 4UL; f++)
                {
                    PhysicalAllocator.FreeFrame4K(pePhys + (f * PhysicalAllocator.Page4K));
                }
                SerialCom1.WriteLine("[FAIL] PE test payload size out of bounds");
                return false;
            }

            WriteSectionHeader(secs + 0, 0x747865742EUL, (uint)codeLen, 0x1000u, 0x1000u, 0x1000u, 0x60000020u);
            WriteSectionHeader(secs + 40, 0x61746164722EUL, 0x1000u, 0x2000u, 0x1000u, 0x2000u, 0x40000040u);
            WriteSectionHeader(secs + 80, 0x617461642EUL, 0x2000u, 0x3000u, 0x1000u, 0x3000u, 0xC0000040u);

            byte* codeSrcPtr = (byte*)codeSrc;
            for (ulong i = 0; i < codeLen; i++)
            {
                pe[0x1000UL + i] = codeSrcPtr[i];
            }
            *(ulong*)(pe + 0x2000) = PeRdataMagic;

            TaskControlBlock* task1 = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* task2 = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (task1 == null || task2 == null)
            {
                for (ulong f = 0; f < 4UL; f++)
                {
                    PhysicalAllocator.FreeFrame4K(pePhys + (f * PhysicalAllocator.Page4K));
                }
                if (task2 != null) TaskManager.DestroyTask(task2);
                if (task1 != null) TaskManager.DestroyTask(task1);
                SerialCom1.WriteLine("[FAIL] Failed to allocate PE32+ proof tasks");
                return false;
            }

            KernelStatus load1 = PeImageLoader.LoadPe32Plus(task1, pe, (nuint)imageSize, 0, out ulong entry1, out ulong base1);
            KernelStatus load2 = PeImageLoader.LoadPe32Plus(task2, pe, (nuint)imageSize, 0, out ulong entry2, out ulong base2);
            for (ulong f = 0; f < 4UL; f++)
            {
                PhysicalAllocator.FreeFrame4K(pePhys + (f * PhysicalAllocator.Page4K));
            }
            if (load1 != KernelStatus.Ok || load2 != KernelStatus.Ok || base1 != PeProofImageBase || base2 != PeProofImageBase)
            {
                TaskManager.DestroyTask(task2);
                TaskManager.DestroyTask(task1);
                SerialCom1.WriteLine("[FAIL] PeImageLoader failed to load 3-section PE32+ at 0x140000000");
                return false;
            }

            ThreadControlBlock* th1 = ThreadManager.CreateThread(task1, entry1, 1UL, 0UL);
            ThreadControlBlock* th2 = ThreadManager.CreateThread(task2, entry2, 2UL, 0UL);
            if (th1 == null || th2 == null)
            {
                TaskManager.DestroyTask(task2);
                TaskManager.DestroyTask(task1);
                SerialCom1.WriteLine("[FAIL] Failed to create PE32+ proof threads");
                return false;
            }
            ulong guardAddr = th2->StackGuardBottomVirt;
            th2->Context.Rsi = guardAddr;

            if (ThreadManager.RunThread(th1) != ThreadRunOutcome.Yielded || (th1->Context.Rflags & 0x200UL) == 0)
            {
                TaskManager.DestroyTask(task2);
                TaskManager.DestroyTask(task1);
                SerialCom1.WriteLine("[FAIL] PE32+ thread 1 phase 1 yield or IF=1 check failed");
                return false;
            }

            if (ThreadManager.RunThread(th2) != ThreadRunOutcome.Yielded || (th2->Context.Rflags & 0x200UL) == 0)
            {
                TaskManager.DestroyTask(task2);
                TaskManager.DestroyTask(task1);
                SerialCom1.WriteLine("[FAIL] PE32+ thread 2 phase 1 yield or IF=1 check failed");
                return false;
            }

            if (ThreadManager.RunThread(th1) != ThreadRunOutcome.Yielded ||
                ThreadManager.RunThread(th2) != ThreadRunOutcome.Yielded)
            {
                TaskManager.DestroyTask(task2);
                TaskManager.DestroyTask(task1);
                SerialCom1.WriteLine("[FAIL] PE32+ XSAVEOPT XMM3 preservation across thread switch failed");
                return false;
            }

            ThreadRunOutcome nullOut = ThreadManager.RunThread(th1);
            if (nullOut != ThreadRunOutcome.KilledOnFault ||
                TaskManager.LastFault.FaultKind != 14 ||
                TaskManager.LastFault.FaultAddress != 0UL ||
                task1->State != TaskState.Free)
            {
                TaskManager.DestroyTask(task2);
                TaskManager.DestroyTask(task1);
                SerialCom1.WriteLine("[FAIL] PE32+ null-guard #PF at CR2=0 check failed");
                return false;
            }

            ThreadRunOutcome guardOut = ThreadManager.RunThread(th2);
            if (guardOut != ThreadRunOutcome.KilledOnFault ||
                TaskManager.LastFault.FaultKind != 14 ||
                TaskManager.LastFault.FaultAddress != guardAddr ||
                task2->State != TaskState.Free)
            {
                TaskManager.DestroyTask(task2);
                SerialCom1.WriteLine("[FAIL] PE32+ lower stack-guard #PF check failed");
                return false;
            }

            ulong leaked = baselineFrames > PhysicalAllocator.FreeFrameCount
                ? (baselineFrames - PhysicalAllocator.FreeFrameCount)
                : (PhysicalAllocator.FreeFrameCount - baselineFrames);

            AuditReport audit = KernelAudit.VerifyAll();
            if (leaked != 0 || !audit.Passed)
            {
                Telemetry.Begin("stage2", "pe_loader_pml4_zero", "fail");
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] PE32+ proof post-teardown audit or leak check failed");
                return false;
            }

            Telemetry.Begin("stage2", "pe_loader_pml4_zero", "pass");
            Telemetry.FieldHex("base", PeProofImageBase);
            Telemetry.FieldDec("if_bit", 1);
            Telemetry.FieldDec("xmm_ok", 1);
            Telemetry.FieldDec("null_pf", 1);
            Telemetry.FieldDec("guard_pf", 1);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.WriteLine("[BASALT] PE32+ PML4[0] (0x140000000) + XSAVEOPT XMM3 + null/stack guard #PF verified (leaked=0)");
            return true;
        }

        /// <summary>Writes one 40-byte PE32+ section header into an in-memory test image buffer.</summary>
        /// <param name="dst">Pointer to the 40-byte section header slot.</param>
        /// <param name="name8">Little-endian 8-byte ASCII section name.</param>
        /// <param name="virtualSize">Virtual size in bytes.</param>
        /// <param name="virtualAddress">Page-aligned section RVA.</param>
        /// <param name="rawSize">Size of raw data in the file buffer.</param>
        /// <param name="rawPtr">Offset of raw data in the file buffer.</param>
        /// <param name="characteristics">COFF section characteristic flags.</param>
        private static void WriteSectionHeader(
            byte* dst,
            ulong name8,
            uint virtualSize,
            uint virtualAddress,
            uint rawSize,
            uint rawPtr,
            uint characteristics)
        {
            *(ulong*)(dst + 0) = name8;
            *(uint*)(dst + 8) = virtualSize;
            *(uint*)(dst + 12) = virtualAddress;
            *(uint*)(dst + 16) = rawSize;
            *(uint*)(dst + 20) = rawPtr;
            *(uint*)(dst + 36) = characteristics;
        }

        /// <summary>Executes a deterministic seeded in-kernel VMO and capability fuzz workload verified by <see cref="KernelAudit"/>.</summary>
        /// <param name="seed">Initial 64-bit PRNG seed.</param>
        /// <param name="baselineFrames">Expected free frame count after teardown.</param>
        /// <returns>True if all fuzz invariants and post-teardown leak checks pass.</returns>
        private static bool RunSeededFuzz(ulong seed, ulong baselineFrames)
        {
            ulong prng = seed == 0 ? BootOptions.DefaultSeed : seed;
            TaskControlBlock* owner = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* peer = TaskManager.CreateEmptyTask(TaskFlags.None);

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
