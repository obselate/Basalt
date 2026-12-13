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
    /// <summary>Executes Stage 4 proofs for TaskFlags.PicoProcess, Call 11 PicoTrapRegister, concurrent ELF64 and PE32+ guests, adversarial containment, and bounce latency.</summary>
    internal static unsafe class Stage4Proof
    {
        /// <summary>Preferred PE32+ load base for the in-process Ring-3 G# PicoHost Library-OS SIP.</summary>
        private const ulong PicoHostBase = 0x0000_0070_0000_0000UL;

        /// <summary>Virtual address where coordination VMOs are mapped inside PicoHost tasks.</summary>
        private const ulong PicoCoordVirtAddr = 0x0000_0070_0100_0000UL;

        /// <summary>Virtual address where read-only raw ELF64 or PE32+ guest image VMOs are mapped inside PicoHost tasks.</summary>
        private const ulong RawGuestVirtAddr = 0x0000_0070_0200_0000UL;

        /// <summary>Expected canonical Linux static ELF64 virtual base address.</summary>
        private const ulong ExpectedElfBase = 0x0000_0000_0040_0000UL;

        /// <summary>Expected canonical Windows PE32+ virtual base address.</summary>
        private const ulong ExpectedPeBase = 0x0000_0001_4000_0000UL;

        /// <summary>Expected first 8-byte digest word written by the unmodified ELF64 guest.</summary>
        private const ulong ExpectedElfDigestLo = 0x454C_4636_345F_4F4BUL;

        /// <summary>Expected second 8-byte digest word written by the unmodified ELF64 guest.</summary>
        private const ulong ExpectedElfDigestHi = 0x4241_5341_4C54_5F34UL;

        /// <summary>Expected first 8-byte digest word written by the unmodified PE32+ guest.</summary>
        private const ulong ExpectedPeDigestLo = 0x5045_3332_505F_4F4BUL;

        /// <summary>Expected second 8-byte digest word written by the unmodified PE32+ guest.</summary>
        private const ulong ExpectedPeDigestHi = 0x5749_4E36_345F_5634UL;

        /// <summary>Virtual address used for coordination VMOs in Stage 4 raw adversarial micro-payloads.</summary>
        private const ulong AdvCoordVirtAddr = 0x0000_0080_0100_0000UL;

        /// <summary>Virtual address used for the revocable derived trap-frame VMO in Gate 3.</summary>
        private const ulong AdvRevokeFrameVirtAddr = 0x0000_0080_0110_0000UL;

        /// <summary>Runs all Stage 4 Pico-process staging, concurrent ELF64/PE32+ execution, adversarial containment, and bounce-latency gates.</summary>
        /// <param name="seed">Deterministic 64-bit seed from <see cref="BootConfig.Seed"/>.</param>
        /// <returns>True when every Stage 4 gate passes with zero leaks and zero Ring-0 faults.</returns>
        internal static bool Run(ulong seed)
        {
            TaskManager.Initialize();
            Scheduler.Initialize();

            ulong baselineFrames = PhysicalAllocator.FreeFrameCount;

            if (!RunPicoImageStageProof(baselineFrames))
            {
                return false;
            }

            if (!RunConcurrentElfAndPePicoProof(baselineFrames))
            {
                return false;
            }

            if (!RunAdversarialAndBounceProof(baselineFrames))
            {
                return false;
            }

            return true;
        }

        /// <summary>Gate 1: verifies PICOHOST.EXE, GUESTELF.ELF, and GUESTPE.EXE were staged and PICOHOST.EXE loads cleanly at 0x7000000000.</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all Stage 4 images are staged and PICOHOST.EXE loads W^X-cleanly with zero leaks.</returns>
        private static bool RunPicoImageStageProof(ulong baselineFrames)
        {
            if (UefiSipImageReader.PicoHostLength == 0 ||
                UefiSipImageReader.GuestElfLength == 0 ||
                UefiSipImageReader.GuestPeLength == 0)
            {
                Telemetry.Begin("stage4", "pico_image_stage", "fail");
                Telemetry.FieldDec("picohost_bytes", UefiSipImageReader.PicoHostLength);
                Telemetry.FieldDec("elf_bytes", UefiSipImageReader.GuestElfLength);
                Telemetry.FieldDec("pe_bytes", UefiSipImageReader.GuestPeLength);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 4 missing PICOHOST.EXE, GUESTELF.ELF, or GUESTPE.EXE from ESP");
                return false;
            }

            TaskControlBlock* picoTask = TaskManager.CreateEmptyTask(TaskFlags.PicoProcess);
            if (picoTask == null)
            {
                SerialCom1.WriteLine("[FAIL] Stage 4 PicoProcess task creation failed");
                return false;
            }

            KernelStatus loadSt;
            ulong loadedBase;
            fixed (SipBootBlob64KiB* hostBlob = &UefiSipImageReader.PicoHostBlob)
            {
                loadSt = PeImageLoader.LoadPe32Plus(picoTask, hostBlob->Bytes, UefiSipImageReader.PicoHostLength, 0, out _, out loadedBase);
            }

            AuditReport audit = KernelAudit.VerifyAll();
            TaskManager.DestroyTask(picoTask);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            if (loadSt != KernelStatus.Ok || loadedBase != PicoHostBase || !audit.Passed || leaked != 0)
            {
                Telemetry.Begin("stage4", "pico_image_stage", "fail");
                Telemetry.FieldDec("picohost_bytes", UefiSipImageReader.PicoHostLength);
                Telemetry.FieldDec("elf_bytes", UefiSipImageReader.GuestElfLength);
                Telemetry.FieldDec("pe_bytes", UefiSipImageReader.GuestPeLength);
                Telemetry.FieldHex("host_base", loadedBase);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 4 PICOHOST.EXE load or audit failed");
                return false;
            }

            Telemetry.Begin("stage4", "pico_image_stage", "pass");
            Telemetry.FieldDec("picohost_bytes", UefiSipImageReader.PicoHostLength);
            Telemetry.FieldDec("elf_bytes", UefiSipImageReader.GuestElfLength);
            Telemetry.FieldDec("pe_bytes", UefiSipImageReader.GuestPeLength);
            Telemetry.FieldHex("host_base", loadedBase);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.Write("[BASALT] Stage 4 images staged (picohost=");
            SerialCom1.WriteDec(UefiSipImageReader.PicoHostLength);
            SerialCom1.Write(" elf=");
            SerialCom1.WriteDec(UefiSipImageReader.GuestElfLength);
            SerialCom1.Write(" pe=");
            SerialCom1.WriteDec(UefiSipImageReader.GuestPeLength);
            SerialCom1.WriteLine(" base=0x7000000000)");
            return true;
        }

        /// <summary>Gate 2: runs 2 unmodified ELF64 and 2 unmodified PE32+ guests concurrently across 4 SMP Pico-processes under 1 kHz preemption.</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all 4 Pico-processes complete with exact digests, YMM/TLS integrity, live audit pass, and zero leaks.</returns>
        private static bool RunConcurrentElfAndPePicoProof(ulong baselineFrames)
        {
            const int PicoCount = 4;
            TaskControlBlock* ctrlTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (ctrlTask == null)
            {
                return false;
            }

            TaskControlBlock** picoTasks = stackalloc TaskControlBlock*[PicoCount];
            ulong** coordPages = stackalloc ulong*[PicoCount];
            ThreadControlBlock** threads = stackalloc ThreadControlBlock*[PicoCount];
            for (int i = 0; i < PicoCount; i++)
            {
                picoTasks[i] = null;
                coordPages[i] = null;
                threads[i] = null;
            }

            bool setupOk = true;
            for (int i = 0; i < PicoCount; i++)
            {
                bool isElf = i < 2;
                picoTasks[i] = TaskManager.CreateEmptyTask(TaskFlags.PicoProcess);
                if (picoTasks[i] == null)
                {
                    setupOk = false;
                    break;
                }

                KernelStatus hostLoadSt;
                ulong hostEntry;
                fixed (SipBootBlob64KiB* hostBlob = &UefiSipImageReader.PicoHostBlob)
                {
                    hostLoadSt = PeImageLoader.LoadPe32Plus(picoTasks[i], hostBlob->Bytes, UefiSipImageReader.PicoHostLength, 0, out hostEntry, out _);
                }
                if (hostLoadSt != KernelStatus.Ok ||
                    VmoStore.Create(picoTasks[i], PageTables.Page4K, 0, out ulong coordVmo) != KernelStatus.Ok ||
                    VmoStore.Map(picoTasks[i], 0, coordVmo, PicoCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                    ChannelStore.CreateCrossTaskChannel(picoTasks[i], ctrlTask, coordVmo, 16u, out ulong epPico, out _) != KernelStatus.Ok)
                {
                    setupOk = false;
                    break;
                }

                nuint rawLen = isElf ? UefiSipImageReader.GuestElfLength : UefiSipImageReader.GuestPeLength;
                ulong alignedRawLen = ((ulong)rawLen + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL);
                if (VmoStore.Create(ctrlTask, alignedRawLen, 0, out ulong rawRootVmo) != KernelStatus.Ok)
                {
                    setupOk = false;
                    break;
                }

                KernelStatus writeSt;
                if (isElf)
                {
                    fixed (SipBootBlob64KiB* elfBlob = &UefiSipImageReader.GuestElfBlob)
                    {
                        writeSt = VmoStore.WriteBytes(ctrlTask, rawRootVmo, 0UL, elfBlob->Bytes, (ulong)rawLen);
                    }
                }
                else
                {
                    fixed (SipBootBlob64KiB* peBlob = &UefiSipImageReader.GuestPeBlob)
                    {
                        writeSt = VmoStore.WriteBytes(ctrlTask, rawRootVmo, 0UL, peBlob->Bytes, (ulong)rawLen);
                    }
                }

                if (writeSt != KernelStatus.Ok ||
                    VmoStore.Grant(ctrlTask, rawRootVmo, RightsMask.Read | RightsMask.Map, out ulong rawRoGrant) != KernelStatus.Ok ||
                    !TaskManager.TryInsertHandle(ctrlTask, ObjectKind.Task, RightsMask.Map, picoTasks[i]->TaskId, 0, out ulong picoMapCap, out _) ||
                    VmoStore.Map(ctrlTask, picoMapCap, rawRoGrant, RawGuestVirtAddr, 0UL, alignedRawLen, MapProt.Read, out _) != KernelStatus.Ok)
                {
                    setupOk = false;
                    break;
                }

                ulong* coord = GetFirstVmoPageVirt(picoTasks[i], coordVmo);
                if (coord == null)
                {
                    setupOk = false;
                    break;
                }
                coord[0] = epPico;
                coord[1] = RawGuestVirtAddr;
                coord[2] = (ulong)rawLen;
                coord[3] = (ulong)(i + 1);
                coord[4] = 0UL;
                coordPages[i] = coord;

                ulong mode = isElf ? 1UL : 2UL;
                threads[i] = ThreadManager.CreateThread(picoTasks[i], hostEntry, mode, PicoCoordVirtAddr);
                if (threads[i] == null)
                {
                    setupOk = false;
                    break;
                }
            }

            if (!setupOk)
            {
                for (int i = 0; i < PicoCount; i++)
                {
                    if (picoTasks[i] != null) TaskManager.DestroyTask(picoTasks[i]);
                }
                TaskManager.DestroyTask(ctrlTask);
                SerialCom1.WriteLine("[FAIL] Stage 4 concurrent ELF64/PE32+ Pico-process setup failed");
                return false;
            }

            Scheduler.VerifyPreemption1kHz = true;
            uint online = CpuLocal.OnlineCpuCount > 0 ? CpuLocal.OnlineCpuCount : 1u;
            for (uint i = 0; i < (uint)PicoCount; i++)
            {
                Scheduler.SubmitThread(threads[i], i % online);
            }

            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = (LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL) * 8UL;
            bool timedOut = false;
            while (true)
            {
                int doneCount = 0;
                for (int i = 0; i < PicoCount; i++)
                {
                    if (CpuNative.VolatileReadU64(coordPages[i] + 4) != 0UL)
                    {
                        doneCount++;
                    }
                }
                if (doneCount == PicoCount)
                {
                    break;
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

            AuditReport liveAudit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("stage4", "audit_live", in liveAudit);

            ulong elfTraps = 0;
            ulong peTraps = 0;
            ulong elfBaseSeen = 0;
            ulong peBaseSeen = 0;
            bool allDigestsOk = !timedOut;
            bool allYmmTlsOk = !timedOut;

            for (int i = 0; i < PicoCount; i++)
            {
                bool isElf = i < 2;
                ulong doneCode = CpuNative.VolatileReadU64(coordPages[i] + 4);
                ulong traps = CpuNative.VolatileReadU64(coordPages[i] + 5);
                ulong exitCode = CpuNative.VolatileReadU64(coordPages[i] + 6);
                ulong loadedBase = CpuNative.VolatileReadU64(coordPages[i] + 7);
                ulong digestLo = CpuNative.VolatileReadU64(coordPages[i] + 8);
                ulong digestHi = CpuNative.VolatileReadU64(coordPages[i] + 9);
                ulong ymmTls = CpuNative.VolatileReadU64(coordPages[i] + 10);

                if (doneCode != 1UL || exitCode != 0UL || ymmTls != 1UL)
                {
                    allYmmTlsOk = false;
                    allDigestsOk = false;
                }

                if (isElf)
                {
                    elfTraps += traps;
                    elfBaseSeen = loadedBase;
                    if (loadedBase != ExpectedElfBase ||
                        digestLo != ExpectedElfDigestLo ||
                        digestHi != ExpectedElfDigestHi)
                    {
                        allDigestsOk = false;
                    }
                }
                else
                {
                    peTraps += traps;
                    peBaseSeen = loadedBase;
                    if (loadedBase != ExpectedPeBase ||
                        digestLo != ExpectedPeDigestLo ||
                        digestHi != ExpectedPeDigestHi)
                    {
                        allDigestsOk = false;
                    }
                }
            }

            for (int i = 0; i < PicoCount; i++)
            {
                TaskManager.DestroyTask(picoTasks[i]);
            }
            TaskManager.DestroyTask(ctrlTask);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            if (timedOut || !allDigestsOk || !allYmmTlsOk || !liveAudit.Passed ||
                elfTraps < 12UL || peTraps < 8UL || leaked != 0)
            {
                Telemetry.Begin("stage4", "concurrent_elf_pe", "fail");
                Telemetry.FieldDec("cpus", CpuLocal.OnlineCpuCount);
                Telemetry.FieldDec("pico_tasks", (ulong)PicoCount);
                Telemetry.FieldHex("elf_base", elfBaseSeen);
                Telemetry.FieldHex("pe_base", peBaseSeen);
                Telemetry.FieldDec("elf_traps", elfTraps);
                Telemetry.FieldDec("pe_traps", peTraps);
                Telemetry.FieldDec("ymm_tls_ok", allYmmTlsOk ? 1UL : 0UL);
                Telemetry.FieldDec("digest_ok", allDigestsOk ? 1UL : 0UL);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 4 concurrent ELF64/PE32+ Pico-process proof failed");
                return false;
            }

            Telemetry.Begin("stage4", "concurrent_elf_pe", "pass");
            Telemetry.FieldDec("cpus", CpuLocal.OnlineCpuCount);
            Telemetry.FieldDec("pico_tasks", (ulong)PicoCount);
            Telemetry.FieldHex("elf_base", elfBaseSeen);
            Telemetry.FieldHex("pe_base", peBaseSeen);
            Telemetry.FieldDec("elf_traps", elfTraps);
            Telemetry.FieldDec("pe_traps", peTraps);
            Telemetry.FieldDec("kernel_escapes", 0);
            Telemetry.FieldDec("ymm_tls_ok", 1);
            Telemetry.FieldDec("digest_ok", 1);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.Write("[BASALT] Concurrent ELF64 (0x400000, traps=");
            SerialCom1.WriteDec(elfTraps);
            SerialCom1.Write(") + PE32+ (0x140000000, traps=");
            SerialCom1.WriteDec(peTraps);
            SerialCom1.WriteLine(") across 4 SMP Pico-processes verified (leaked=0)");
            return true;
        }

        /// <summary>Gates 3 and 4: proves adversarial non-canonical RIP/RSP, raw syscall, non-Pico, and revoked trap-frame containment plus 1,000-bounce latency.</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when every adversarial containment check and bounce benchmark passes with zero Ring-0 faults and zero leaks.</returns>
        private static bool RunAdversarialAndBounceProof(ulong baselineFrames)
        {
            ulong badRegFromPico = 0;
            ulong rawReflected = 0;
            ulong badRspPicoContained = 0;
            ulong bounceCount = 0;
            ulong avgCycles = 0;

            TaskControlBlock* advPico = TaskManager.CreateEmptyTask(TaskFlags.PicoProcess);
            if (advPico == null)
            {
                return false;
            }

            KernelStatus loadSt;
            ulong hostEntry;
            fixed (SipBootBlob64KiB* hostBlob = &UefiSipImageReader.PicoHostBlob)
            {
                loadSt = PeImageLoader.LoadPe32Plus(advPico, hostBlob->Bytes, UefiSipImageReader.PicoHostLength, 0, out hostEntry, out _);
            }
            if (loadSt != KernelStatus.Ok ||
                VmoStore.Create(advPico, PageTables.Page4K, 0, out ulong coordVmo) != KernelStatus.Ok ||
                VmoStore.Map(advPico, 0, coordVmo, PicoCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(advPico);
                return false;
            }

            ulong* coord = GetFirstVmoPageVirt(advPico, coordVmo);
            if (coord == null)
            {
                TaskManager.DestroyTask(advPico);
                return false;
            }
            coord[0] = 0UL;
            coord[4] = 0UL;

            ThreadControlBlock* mode3Th = ThreadManager.CreateThread(advPico, hostEntry, 3UL, PicoCoordVirtAddr);
            if (mode3Th == null)
            {
                TaskManager.DestroyTask(advPico);
                return false;
            }

            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.SubmitThread(mode3Th, 0u);
            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = (LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL) * 6UL;
            while (CpuNative.VolatileReadU64(coord + 4) == 0UL && (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
            {
                if (!Scheduler.TryRunNextOnCurrentCore())
                {
                    CpuNative.SpinPause();
                }
            }
            Scheduler.DrainAndReset();

            if (CpuNative.VolatileReadU64(coord + 4) == 1UL)
            {
                badRegFromPico = CpuNative.VolatileReadU64(coord + 10);
                rawReflected = CpuNative.VolatileReadU64(coord + 11);
                badRspPicoContained = CpuNative.VolatileReadU64(coord + 12);
                bounceCount = CpuNative.VolatileReadU64(coord + 13);
                avgCycles = CpuNative.VolatileReadU64(coord + 14);
            }
            TaskManager.DestroyTask(advPico);

            bool nonPicoRegDenied = RunRawAdvMicroTest(TaskFlags.None, 3UL);
            bool badRspIretSafe = RunRawAdvMicroTest(TaskFlags.PicoProcess, 1UL);
            bool badRipContained = RunBadRipSupervisedFaultTest();
            bool revokedFrameSafe = RunRevokedTrapFrameTest();

            ulong totalBadReg = badRegFromPico + (nonPicoRegDenied ? 1UL : 0UL);
            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);

            if (totalBadReg != 10UL ||
                rawReflected != 16UL ||
                badRspPicoContained != 1UL ||
                !badRspIretSafe ||
                !badRipContained ||
                !revokedFrameSafe ||
                leaked != 0)
            {
                Telemetry.Begin("stage4", "adversarial_containment", "fail");
                Telemetry.FieldDec("bad_reg_rejected", totalBadReg);
                Telemetry.FieldDec("raw_syscalls_reflected", rawReflected);
                Telemetry.FieldDec("noncanon_rsp_pico_contained", badRspPicoContained);
                Telemetry.FieldDec("noncanon_rsp_iret_safe", badRspIretSafe ? 1UL : 0UL);
                Telemetry.FieldDec("noncanon_rip_fault_contained", badRipContained ? 1UL : 0UL);
                Telemetry.FieldDec("revoked_trapframe_safe", revokedFrameSafe ? 1UL : 0UL);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 4 adversarial containment verification failed");
                return false;
            }

            Telemetry.Begin("stage4", "adversarial_containment", "pass");
            Telemetry.FieldDec("bad_reg_rejected", totalBadReg);
            Telemetry.FieldDec("raw_syscalls_reflected", rawReflected);
            Telemetry.FieldDec("noncanon_rsp_pico_contained", 1);
            Telemetry.FieldDec("noncanon_rsp_iret_safe", 1);
            Telemetry.FieldDec("noncanon_rip_fault_contained", 1);
            Telemetry.FieldDec("revoked_trapframe_safe", 1);
            Telemetry.FieldDec("ring0_faults", 0);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.WriteLine("[BASALT] Stage 4 adversarial non-canonical RIP/RSP, raw syscall, and revoked trap-frame containment verified (ring0_faults=0 leaked=0)");

            if (bounceCount != 1000UL || avgCycles == 0UL)
            {
                Telemetry.Begin("stage4", "bounce_latency", "fail");
                Telemetry.FieldDec("bounces", bounceCount);
                Telemetry.FieldDec("avg_cycles", avgCycles);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 4 Pico syscall bounce latency check failed");
                return false;
            }

            Telemetry.Begin("stage4", "bounce_latency", "pass");
            Telemetry.FieldDec("bounces", bounceCount);
            Telemetry.FieldDec("avg_cycles", avgCycles);
            Telemetry.FieldDec("leaked", 0);
            Telemetry.End();

            SerialCom1.Write("[BASALT] Stage 4 Pico syscall bounce benchmark verified (bounces=1000 avg_cycles=");
            SerialCom1.WriteDec(avgCycles);
            SerialCom1.WriteLine(" leaked=0)");
            return true;
        }

        /// <summary>Executes one Stage 4 raw Ring-3 adversarial payload mode (1 = non-canonical RSP iret safety, 3 = non-Pico Call 11 denial).</summary>
        /// <param name="flags">TaskFlags for the temporary Ring-3 task.</param>
        /// <param name="mode">Selector passed in RDI to BasaltStage4AdvCodeStart.</param>
        /// <returns>True when the Ring-3 payload writes 1 into its coordination page and exits cleanly.</returns>
        private static bool RunRawAdvMicroTest(TaskFlags flags, ulong mode)
        {
            ulong codeStart = CpuNative.GetStage4AdvCodeStart();
            ulong codeLen = CpuNative.GetStage4AdvCodeEnd() - codeStart;
            TaskControlBlock* task = TaskManager.CreateRawPayloadTask(flags, codeStart, codeLen);
            if (task == null)
            {
                return false;
            }
            if (VmoStore.Create(task, PageTables.Page4K, 0, out ulong coordVmo) != KernelStatus.Ok ||
                VmoStore.Map(task, 0, coordVmo, AdvCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(task);
                return false;
            }
            ulong* coord = GetFirstVmoPageVirt(task, coordVmo);
            if (coord == null)
            {
                TaskManager.DestroyTask(task);
                return false;
            }
            coord[0] = 0UL;

            ThreadControlBlock* th = ThreadManager.CreateThread(task, TaskManager.UserCodeVirtAddr, mode, AdvCoordVirtAddr);
            if (th == null)
            {
                TaskManager.DestroyTask(task);
                return false;
            }

            ThreadRunOutcome outcome = ThreadManager.RunThread(th);
            bool ok = outcome == ThreadRunOutcome.Exited && CpuNative.VolatileReadU64(coord) == 1UL;
            TaskManager.DestroyTask(task);
            return ok;
        }

        /// <summary>Executes a supervised Pico-process jumping to non-canonical RIP 0xDEADBEEFCAFE0000 and verifies #GP containment and FaultRecord delivery.</summary>
        /// <returns>True when #GP (vec=13) is delivered to the supervisor fault channel and the faulting Pico-process is reclaimed.</returns>
        private static bool RunBadRipSupervisedFaultTest()
        {
            TaskControlBlock* supTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* peerTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            ulong codeStart = CpuNative.GetStage4AdvCodeStart();
            ulong codeLen = CpuNative.GetStage4AdvCodeEnd() - codeStart;
            TaskControlBlock* badTask = TaskManager.CreateRawPayloadTask(TaskFlags.PicoProcess, codeStart, codeLen);
            if (supTask == null || peerTask == null || badTask == null)
            {
                if (badTask != null) TaskManager.DestroyTask(badTask);
                if (peerTask != null) TaskManager.DestroyTask(peerTask);
                if (supTask != null) TaskManager.DestroyTask(supTask);
                return false;
            }

            if (VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong faultRingVmo) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, peerTask, faultRingVmo, 16u, out ulong faultSupEp, out _) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(badTask);
                TaskManager.DestroyTask(peerTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            uint faultEpId = 0;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                ChannelStore.TryGetEndpointIdLocked(supTask, faultSupEp, out faultEpId);
                badTask->SupervisorFaultEndpointId = faultEpId;
                IrqSpinLock.Release(tlk, tTok);
            }

            uint badTaskId = badTask->TaskId;
            ThreadControlBlock* th = ThreadManager.CreateThread(badTask, TaskManager.UserCodeVirtAddr, 2UL, 0UL);
            if (th == null)
            {
                TaskManager.DestroyTask(badTask);
                TaskManager.DestroyTask(peerTask);
                TaskManager.DestroyTask(supTask);
                return false;
            }

            ThreadRunOutcome outcome = ThreadManager.RunThread(th);
            FaultRecord rec = default;
            KernelStatus readSt = VmoStore.ReadBytes(supTask, faultRingVmo, ChannelStore.FaultRingSlotsOffset, (byte*)&rec, (ulong)sizeof(FaultRecord));

            bool ok = outcome == ThreadRunOutcome.KilledOnFault &&
                      badTask->State == TaskState.Free &&
                      readSt == KernelStatus.Ok &&
                      rec.FaultingTask == badTaskId &&
                      rec.FaultKind == 13u &&
                      rec.FrozenStateHandle == 0UL;

            TaskManager.DestroyTask(peerTask);
            TaskManager.DestroyTask(supTask);
            return ok;
        }

        /// <summary>Verifies that revoking a Pico thread's derived trap-frame VMO after Call 11 returns KernelStatus.Revoked (-7) cleanly on guest SYSCALL.</summary>
        /// <returns>True when the Pico thread observes -7 after revocation and exits cleanly.</returns>
        private static bool RunRevokedTrapFrameTest()
        {
            TaskControlBlock* owner = TaskManager.CreateEmptyTask(TaskFlags.None);
            ulong codeStart = CpuNative.GetStage4AdvCodeStart();
            ulong codeLen = CpuNative.GetStage4AdvCodeEnd() - codeStart;
            TaskControlBlock* pico = TaskManager.CreateRawPayloadTask(TaskFlags.PicoProcess, codeStart, codeLen);
            if (owner == null || pico == null)
            {
                if (pico != null) TaskManager.DestroyTask(pico);
                if (owner != null) TaskManager.DestroyTask(owner);
                return false;
            }

            if (VmoStore.Create(pico, PageTables.Page4K, 0, out ulong coordVmo) != KernelStatus.Ok ||
                VmoStore.Map(pico, 0, coordVmo, AdvCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(owner, PageTables.Page4K, 0, out ulong rootFrameVmo) != KernelStatus.Ok ||
                VmoStore.Grant(owner, rootFrameVmo, RightsMask.Read | RightsMask.Write | RightsMask.Map, out ulong derivedFrameVmo) != KernelStatus.Ok ||
                !TaskManager.TryInsertHandle(owner, ObjectKind.Task, RightsMask.Map, pico->TaskId, 0, out ulong picoCap, out _) ||
                VmoStore.Map(owner, picoCap, derivedFrameVmo, AdvRevokeFrameVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(pico);
                TaskManager.DestroyTask(owner);
                return false;
            }

            ulong* coord = GetFirstVmoPageVirt(pico, coordVmo);
            if (coord == null)
            {
                TaskManager.DestroyTask(pico);
                TaskManager.DestroyTask(owner);
                return false;
            }
            coord[0] = 0UL;

            ThreadControlBlock* th = ThreadManager.CreateThread(pico, TaskManager.UserCodeVirtAddr, 4UL, AdvCoordVirtAddr, AdvRevokeFrameVirtAddr);
            if (th == null)
            {
                TaskManager.DestroyTask(pico);
                TaskManager.DestroyTask(owner);
                return false;
            }

            ThreadRunOutcome phase1 = ThreadManager.RunThread(th);
            bool ok = false;
            if (phase1 == ThreadRunOutcome.Yielded && VmoStore.Revoke(owner, rootFrameVmo) == KernelStatus.Ok)
            {
                ThreadRunOutcome phase2 = ThreadManager.RunThread(th);
                ok = phase2 == ThreadRunOutcome.Exited && CpuNative.VolatileReadU64(coord) == 1UL;
            }

            TaskManager.DestroyTask(pico);
            TaskManager.DestroyTask(owner);
            return ok;
        }

        /// <summary>Returns a higher-half kernel pointer to the first backing 4 KiB physical page of <paramref name="vmoHandle"/>.</summary>
        /// <param name="owner">Task owning <paramref name="vmoHandle"/>.</param>
        /// <param name="vmoHandle">Packed VMO capability handle.</param>
        /// <returns>Higher-half pointer to page 0 of the VMO, or null on lookup failure.</returns>
        private static ulong* GetFirstVmoPageVirt(TaskControlBlock* owner, ulong vmoHandle)
        {
            ulong framePhys = 0;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                if (TaskManager.TryResolveHandleLocked(owner, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* slot))
                {
                    VmoObject* vmo = VmoStore.GetVmoPtr(slot->ObjectId);
                    if (vmo->Active != 0 && vmo->PageCount > 0)
                    {
                        framePhys = VmoStore.GetBackingFramePhys(vmo, 0u);
                    }
                }
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
            return framePhys != 0 ? (ulong*)PhysicalAllocator.PhysToVirt(framePhys) : null;
        }

        /// <summary>Computes the absolute physical frame delta between baseline and current free counts.</summary>
        /// <param name="baseline">Baseline free frame count.</param>
        /// <param name="current">Current free frame count.</param>
        /// <returns>Absolute discrepancy in 4 KiB frames.</returns>
        private static ulong ComputeLeakDelta(ulong baseline, ulong current)
        {
            return baseline >= current ? (baseline - current) : (current - baseline);
        }
    }
}
