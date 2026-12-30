using System;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Threading;
using Basalt.Kernel;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Tests
{
    /// <summary>Runs deterministic host-side unit tests, parallel spinlock stress, PE32+ loader checks, and a 50,000-step seeded fuzzer against pure Ring-0 kernel code.</summary>
    internal static unsafe class KernelTestsProgram
    {
        /// <summary>Default number of deterministic fuzz operations executed per run.</summary>
        private const int DefaultFuzzOps = 50000;

        /// <summary>Base Ring-3 virtual address used for host VMO mapping tests.</summary>
        private const ulong TestVirtBase = 0x0000_0080_0100_0000UL;

        /// <summary>Standard PE32+ Ring-3 preferred load address inside PML4[0].</summary>
        private const ulong PePreferredBase = 0x0000_0001_4000_0000UL;

        /// <summary>Entry point parsing optional seed and op count arguments and executing every kernel test suite.</summary>
        /// <param name="args">Command-line arguments supporting --seed and --ops.</param>
        /// <returns>Zero when every unit, concurrency, PE32+, and seeded fuzz check passes, or 1 on failure.</returns>
        internal static int Main(string[] args)
        {
            ulong seed = BootOptions.DefaultSeed;
            int fuzzOps = DefaultFuzzOps;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--seed" && i + 1 < args.Length)
                {
                    string raw = args[++i];
                    seed = raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                        ? ulong.Parse(raw.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture)
                        : ulong.Parse(raw, CultureInfo.InvariantCulture);
                }
                else if (args[i] == "--ops" && i + 1 < args.Length)
                {
                    fuzzOps = int.Parse(args[++i], CultureInfo.InvariantCulture);
                }
            }

            var sw = Stopwatch.StartNew();
            try
            {
                TestBootOptionsParser();
                TestHandleCodecAndGenerations();
                TestPhysicalAllocatorAnd2M();
                TestPageTablesWxAndSupervisorBoundary();
                TestVmoCapabilityLifecycle();
                TestPeImageLoaderAndNullGuard();
                TestAcpiMadtParser();
                TestTicklessSchedulerPolicy();
                TestIpcChannelsWaitSetsAndHandleTransfer();
                TestParallelSpinLocksAndAllocator();
                TestSeededFuzz(seed, fuzzOps);
                TestKernelHardeningInvariants();
                TestPicoTrapReflection();
                TestIommuAndPcieGrants();
                TestFreezeInspectorAndAbiHardening();
                AbiModelOracleTests.Run(seed, ResetKernelWorld);
                TestPlatformScalingAndGopVmo();
                TestKernelScalingAndZeroHitchWaiterFastPath();
                TestBareMetalHardwareAcpiAndUnityMappingContinuity();
                KernelHardeningRegressionTests.Run(ResetKernelWorld);
                TestZirconNtDynamicScaling();
                TestArm64AcpiIortAndSmmuV3();
                BpkgCryptoAndManifestTests.RunAll();
                AuthenticodeAndInstallerTests.RunAll();
                AdversarialAcpiCorpusTests.RunAll();
                BasaltSdkTests.RunAll();
                Ring0AdversarialFuzzTests.Run(seed, fuzzOps, ResetKernelWorld);
                Ring3SupervisorCryptoAdversarialTests.Run(seed);

                sw.Stop();
                Console.WriteLine($"[HOST-TEST] All 25 suites passed (fuzz_ops={fuzzOps}, model_steps={AbiModelOracleTests.ModelCheckerSteps}, seed=0x{seed:X16}, invlpg={KernelPlatform.InvlpgCount}, tlb_flush={KernelPlatform.TlbFlushCount}, shootdowns={KernelPlatform.TlbShootdownCount}, iommu_syncs={KernelPlatform.IommuContextSyncCount}, elapsed={sw.ElapsedMilliseconds}ms)");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[HOST-TEST] FAIL: {ex.Message}");
                return 1;
            }
            finally
            {
                KernelPlatform.DisposeArena();
            }
        }

        /// <summary>Asserts a Boolean invariant and throws with <paramref name="message"/> on failure.</summary>
        /// <param name="condition">Invariant expression that must hold true.</param>
        /// <param name="message">Diagnostic failure description.</param>
        private static void Assert(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException(message);
            }
        }

        /// <summary>Resets the 32 MB host arena, physical allocator, kernel root PML4, and task tables to a clean baseline.</summary>
        private static void ResetKernelWorld()
        {
            KernelPlatform.ResetArena();
            ShardedLockTable.ResetForTests();
            PhysicalAllocator.InitializeFromRange(PhysicalAllocator.MinUsablePhys, KernelPlatform.ArenaSize);
            Assert(PageTables.InitializeHostRootPml4(), "InitializeHostRootPml4 failed");
            TaskManager.Reset();
            AuditReport report = KernelAudit.VerifyAll();
            Assert(report.Passed, $"Clean baseline audit failed (delta={report.FrameAccountingDelta})");
        }

        /// <summary>Advances a 64-bit XorShift PRNG state deterministically.</summary>
        /// <param name="state">Mutable PRNG state.</param>
        /// <returns>The next pseudo-random 64-bit integer.</returns>
        private static ulong NextRand(ref ulong state)
        {
            ulong x = state == 0 ? BootOptions.DefaultSeed : state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            state = x;
            return x;
        }

        /// <summary>Verifies ASCII BOOT.CFG parsing, UTF-16 LoadOptions override precedence, and malformed token resilience.</summary>
        private static void TestBootOptionsParser()
        {
            BootConfig cfg = BootOptions.CreateDefault();
            Assert(cfg.RootImageTag == BootOptions.DefaultRootImageTag && cfg.Profile == 0 && cfg.Seed == BootOptions.DefaultSeed && cfg.AutoHalt == 0, "Unexpected BootConfig defaults");

            byte[] ascii = Encoding.ASCII.GetBytes("# comment line\nroot=KERNCHK profile=memory-caps seed=0x1234ABCD auto_halt=1 unknown=foo\n");
            fixed (byte* ptr = ascii)
            {
                bool parsed = BootOptions.ParseAscii(ptr, ascii.Length, BootConfigSource.BootCfgFile, ref cfg);
                Assert(parsed, "ParseAscii should apply recognized keys");
            }
            Assert(cfg.RootImageTag == 0x004B_4843_4E52_454BUL, "Expected KERNCHK root tag");
            Assert(cfg.Profile == 2u, "Expected memory-caps profile=2");
            Assert(cfg.Seed == 0x1234ABCDUL, "Expected hex seed");
            Assert(cfg.AutoHalt == 1, "Expected auto_halt=1");
            Assert(cfg.Source == BootConfigSource.BootCfgFile, "Expected BootCfgFile source");

            string utf16 = "BOOTX64.EFI ROOT=SUPERVISOR.EXE profile=default seed=999 auto_halt=0";
            fixed (char* uptr = utf16)
            {
                bool parsed = BootOptions.ParseUtf16(uptr, utf16.Length, BootConfigSource.LoadOptions, ref cfg);
                Assert(parsed, "ParseUtf16 should override config");
            }
            Assert(cfg.RootImageTag == BootOptions.DefaultRootImageTag, "LoadOptions should override root image");
            Assert(cfg.Profile == 0u, "LoadOptions should override profile");
            Assert(cfg.Seed == 999UL, "LoadOptions should parse decimal seed");
            Assert(cfg.AutoHalt == 0, "LoadOptions should override auto_halt");
            Assert(cfg.Source == BootConfigSource.LoadOptions, "Expected LoadOptions source");

            byte[] sysqualBytes = Encoding.ASCII.GetBytes("profile=sysqual");
            cfg = BootOptions.CreateDefault();
            fixed (byte* sq = sysqualBytes)
            {
                Assert(!BootOptions.ParseAscii(sq, sysqualBytes.Length, BootConfigSource.BootCfgFile, ref cfg), "removed profile=sysqual must be rejected");
            }
            Assert(cfg.Profile == 0u && cfg.AutoHalt == 0, "default profile must remain 0 with auto_halt=0");

            byte[] ipcBytes = Encoding.ASCII.GetBytes("root=KERNCHK profile=ipc-supervisor");
            fixed (byte* ip = ipcBytes)
            {
                Assert(BootOptions.ParseAscii(ip, ipcBytes.Length, BootConfigSource.BootCfgFile, ref cfg), "profile=ipc-supervisor parse failed");
            }
            Assert(cfg.Profile == 4u, "profile=ipc-supervisor must map to profile 4");
        }

        /// <summary>Verifies 64-bit handle packing, generation invalidation, and rejection of forged handles.</summary>
        private static void TestHandleCodecAndGenerations()
        {
            ResetKernelWorld();

            ulong packed = HandleCodec.Pack(0xABCD1234u, RightsMask.Read | RightsMask.Map, ObjectKind.Vmo, 42u);
            Assert(HandleCodec.GetGeneration(packed) == 0xABCD1234u, "Generation mismatch");
            Assert(HandleCodec.GetRights(packed) == (RightsMask.Read | RightsMask.Map), "Rights mismatch");
            Assert(HandleCodec.GetKind(packed) == ObjectKind.Vmo, "Kind mismatch");
            Assert(HandleCodec.GetSlotIndex(packed) == 42u, "Slot index mismatch");

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "CreateHostTask failed");
            Assert(TaskManager.TryInsertHandle(task, ObjectKind.Vmo, RightsMask.Read, 7, 0, out ulong h1, out uint slot), "TryInsertHandle failed");
            Assert(TaskManager.TryResolveHandle(task, h1, ObjectKind.Vmo, out _), "Valid handle resolution failed");

            ulong forgedRights = HandleCodec.Pack(HandleCodec.GetGeneration(h1), RightsMask.AllVmo, ObjectKind.Vmo, slot);
            Assert(!TaskManager.TryResolveHandle(task, forgedRights, ObjectKind.Vmo, out _), "Forged rights must fail");

            ulong forgedKind = HandleCodec.Pack(HandleCodec.GetGeneration(h1), RightsMask.Read, ObjectKind.Task, slot);
            Assert(!TaskManager.TryResolveHandle(task, forgedKind, ObjectKind.Task, out _), "Forged kind must fail");

            TaskManager.InvalidateHandleSlot(task, slot);
            Assert(!TaskManager.TryResolveHandle(task, h1, ObjectKind.Vmo, out _), "Invalidated handle must fail");

            Assert(TaskManager.TryInsertHandle(task, ObjectKind.Vmo, RightsMask.Read, 7, 0, out ulong h2, out uint slot2), "Reinsert failed");
            Assert(slot2 == slot && HandleCodec.GetGeneration(h2) == HandleCodec.GetGeneration(h1) + 1, "Reused slot must increment generation");
            Assert(!TaskManager.TryResolveHandle(task, h1, ObjectKind.Vmo, out _), "Old generation handle must fail after slot reuse");

            TaskManager.DestroyHostTask(task);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after TestHandleCodecAndGenerations");
        }

        /// <summary>Verifies 4 KB, contiguous 16 KB, and 2 MB zero-on-allocate, double-free safety, and bitmap popcount conservation.</summary>
        private static void TestPhysicalAllocatorAnd2M()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            ulong f1 = PhysicalAllocator.AllocZeroFrame4K();
            Assert(f1 != 0 && (f1 & 0xFFFUL) == 0, "4 KB alloc failed");
            ulong* v1 = (ulong*)PhysicalAllocator.PhysToVirt(f1);
            for (int i = 0; i < 512; i++)
            {
                Assert(v1[i] == 0, "4 KB frame not zeroed");
                v1[i] = 0xDEADBEEF_CAFEBABEUL;
            }
            PhysicalAllocator.FreeFrame4K(f1);
            PhysicalAllocator.FreeFrame4K(f1);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "4 KB double-free corrupted counter");

            ulong f2 = PhysicalAllocator.AllocZeroFrame4K();
            Assert(f2 == f1, "Expected freed 4 KB frame reuse");
            ulong* v2 = (ulong*)PhysicalAllocator.PhysToVirt(f2);
            Assert(v2[0] == 0 && v2[511] == 0, "Reallocated 4 KB frame was not zeroed");
            PhysicalAllocator.FreeFrame4K(f2);

            ulong contig = PhysicalAllocator.AllocZeroContiguous4K(4u);
            Assert(contig != 0 && (contig & 0xFFFUL) == 0, "16 KB contiguous alloc failed");
            ulong* cv = (ulong*)PhysicalAllocator.PhysToVirt(contig);
            Assert(cv[0] == 0 && cv[(4 * 512) - 1] == 0, "16 KB contiguous block not zeroed");
            for (ulong i = 0; i < 4; i++)
            {
                PhysicalAllocator.FreeFrame4K(contig + (i * PhysicalAllocator.Page4K));
            }
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "16 KB contiguous free accounting mismatch");

            ulong m1 = PhysicalAllocator.AllocZeroFrame2M();
            Assert(m1 != 0 && (m1 & 0x1F_FFFFUL) == 0, "2 MB alloc failed");
            ulong* mv = (ulong*)PhysicalAllocator.PhysToVirt(m1);
            Assert(mv[0] == 0 && mv[(PhysicalAllocator.Page2M / 8UL) - 1] == 0, "2 MB block not zeroed");
            PhysicalAllocator.FreeFrame2M(m1);
            PhysicalAllocator.FreeFrame2M(m1);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "2 MB double-free corrupted counter");

            AuditReport report = KernelAudit.VerifyAll();
            Assert(report.Passed && report.FreeBitmapPopcount == baseline, "Allocator popcount audit failed");
        }

        /// <summary>Verifies PML4[0..255] user range, 64 KB null guard, W^X enforcement, supervisor boundary auditing, and exact page-table reclamation.</summary>
        private static void TestPageTablesWxAndSupervisorBoundary()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            ulong taskPml4 = PageTables.CreateTaskPml4();
            Assert(taskPml4 != 0, "CreateTaskPml4 failed");
            ulong frame = PhysicalAllocator.AllocZeroFrame4K();
            Assert(frame != 0, "AllocZeroFrame4K failed");

            Assert(!PageTables.MapUser4K(taskPml4, TestVirtBase, frame, writable: true, executable: true), "MapUser4K must reject RWX");
            Assert(!PageTables.MapUser4K(taskPml4, 0x0UL, frame, writable: true, executable: false), "MapUser4K must reject address 0");
            Assert(!PageTables.MapUser4K(taskPml4, 0xF000UL, frame, writable: true, executable: false), "MapUser4K must reject 64 KB null guard");
            Assert(!PageTables.MapUser4K(taskPml4, PageTables.HigherHalfBase, frame, writable: true, executable: false), "MapUser4K must reject higher half");
            Assert(!PageTables.MapUser4K(taskPml4, TestVirtBase + 1UL, frame, writable: true, executable: false), "MapUser4K must reject unaligned vaddr");

            Assert(PageTables.MapUser4K(taskPml4, PePreferredBase, frame, writable: false, executable: true), "MapUser4K must accept PML4[0] address 0x140000000");
            Assert(PageTables.MapUser4K(taskPml4, TestVirtBase, frame, writable: true, executable: false), "Valid RW+NX MapUser4K failed");
            Assert(PageTables.CountUserTableFrames(taskPml4) == 7, "Expected PML4 + 2*(PDPT+PD+PT) = 7 table frames");
            Assert(PageTables.AuditTaskUserWx(taskPml4) == 0, "Expected 0 W^X violations");
            Assert(PageTables.AuditSupervisorBoundary(taskPml4) == 0, "Expected 0 supervisor violations");

            ulong* kernelPml4 = (ulong*)KernelPlatform.PhysToVirt(PageTables.Pml4Physical);
            kernelPml4[0] = PageTables.PtePresent | PageTables.PteUser;
            Assert(PageTables.AuditSupervisorBoundary(PageTables.Pml4Physical) >= 1, "Supervisor boundary audit must catch present lower-half entry in kernel PML4");
            kernelPml4[0] = 0;

            Assert(PageTables.UnmapUser4K(taskPml4, PePreferredBase), "UnmapUser4K in PML4[0] failed");
            Assert(PageTables.UnmapUser4K(taskPml4, TestVirtBase), "UnmapUser4K failed");
            Assert(!PageTables.UnmapUser4K(taskPml4, TestVirtBase), "Double unmap should return false");

            PageTables.DestroyTaskPml4(taskPml4);
            PhysicalAllocator.FreeFrame4K(frame);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "Task PML4 destruction leaked frames");
            Assert(KernelAudit.VerifyAll().Passed, "Final PageTables audit failed");
        }

        /// <summary>Verifies VMO creation, cross-task mapping, W^X rejection, monotonic attenuation, revocation shootdown, and zero-leak teardown.</summary>
        private static void TestVmoCapabilityLifecycle()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            TaskControlBlock* owner = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* peer = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(owner != null && peer != null, "Task creation failed");
            Assert(TaskManager.TryInsertHandle(owner, ObjectKind.Task, RightsMask.AllTask, peer->TaskId, 0, out ulong peerCap, out _), "Insert peer cap failed");

            Assert(VmoStore.Create(owner, 2 * PageTables.Page4K, 0, out ulong vmoCap) == KernelStatus.Ok, "VmoCreate failed");
            Assert(VmoStore.Map(owner, 0, vmoCap, TestVirtBase, 0, 2 * PageTables.Page4K, MapProt.Write | MapProt.Execute, out _) == KernelStatus.WxViolation, "Expected WxViolation");
            Assert(VmoStore.Map(owner, 0, vmoCap, TestVirtBase, 0, 2 * PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Owner RW map failed");

            Assert(VmoStore.Grant(owner, vmoCap, RightsMask.Read | RightsMask.Map, out ulong roCap) == KernelStatus.Ok, "VmoGrant RO failed");
            Assert(VmoStore.Grant(owner, roCap, RightsMask.Read | RightsMask.Write | RightsMask.Map, out _) == KernelStatus.AccessDenied, "Escalation grant must fail");
            Assert(VmoStore.Map(owner, peerCap, roCap, TestVirtBase + 0x10_0000UL, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.AccessDenied, "RW map via RO handle must fail");
            Assert(VmoStore.Map(owner, peerCap, roCap, TestVirtBase + 0x10_0000UL, 0, PageTables.Page4K, MapProt.Read, out _) == KernelStatus.Ok, "Peer RO map failed");

            Assert(KernelAudit.VerifyAll().Passed, "Live VMO audit failed");

            ulong flushBefore = KernelPlatform.TlbFlushCount;
            ulong shootBefore = KernelPlatform.TlbShootdownCount;
            Assert(VmoStore.Revoke(owner, roCap) == KernelStatus.AccessDenied, "Derived handle cannot revoke");
            Assert(VmoStore.Revoke(owner, vmoCap) == KernelStatus.Ok, "Owner revoke failed");
            Assert(KernelPlatform.TlbFlushCount == flushBefore + 1, "Revoke must trigger global TLB flush");
            Assert(KernelPlatform.TlbShootdownCount == shootBefore + 1, "Revoke must issue TLB shootdown");
            Assert(VmoStore.Map(owner, peerCap, roCap, TestVirtBase + 0x20_0000UL, 0, PageTables.Page4K, MapProt.Read, out _) == KernelStatus.InvalidHandle, "Revoked derived handle must be invalidated");

            TaskManager.DestroyHostTask(peer);
            TaskManager.DestroyHostTask(owner);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "VMO lifecycle leaked physical frames");
            Assert(KernelAudit.VerifyAll().Passed, "Post-teardown VMO audit failed");
        }

        /// <summary>Verifies multi-section PE32+ loading in PML4[0], DIR64 base relocation, W^X rejection, null-guard rejection, and clean teardown.</summary>
        private static void TestPeImageLoaderAndNullGuard()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            byte[] pe = BuildTestPe32PlusImage(PePreferredBase, makeRwx: false);
            TaskControlBlock* task1 = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task1 != null, "CreateHostTask failed");

            fixed (byte* pePtr = pe)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task1, pePtr, (nuint)pe.Length, 0, out ulong entry, out ulong loadedBase);
                Assert(st == KernelStatus.Ok, $"PeImageLoader preferred base load failed: {st}");
                Assert(loadedBase == PePreferredBase && entry == PePreferredBase + 0x1000UL, "Unexpected PE entry or base");
                Assert(KernelAudit.VerifyAll().Passed, "Audit failed after PE32+ load at 0x140000000");

                TaskControlBlock* task2 = TaskManager.CreateHostTask(TaskFlags.None);
                Assert(task2 != null, "CreateHostTask 2 failed");
                ulong relocBase = 0x0000_0002_8000_0000UL;
                KernelStatus relocSt = PeImageLoader.LoadPe32Plus(task2, pePtr, (nuint)pe.Length, relocBase, out ulong relocEntry, out ulong actualBase);
                Assert(relocSt == KernelStatus.Ok && actualBase == relocBase && relocEntry == relocBase + 0x1000UL, "Relocated PE32+ load failed");

                bool foundRelocatedPtr = false;
                for (uint v = 0; v < VmoStore.MaxVmos; v++)
                {
                    VmoObject* vmo = VmoStore.GetVmoPtr(v);
                    if (vmo != null && vmo->Active != 0 && vmo->OwnerTaskId == task2->TaskId && vmo->PageCount == 2u)
                    {
                        ulong* dataPage = (ulong*)PhysicalAllocator.PhysToVirt(VmoStore.GetBackingFramePhys(vmo, 0u));
                        if (dataPage[0] == relocBase + 0x2000UL)
                        {
                            foundRelocatedPtr = true;
                        }
                    }
                }
                Assert(foundRelocatedPtr, "PE32+ DIR64 base relocation did not update .data pointer");

                KernelStatus nullBaseSt = PeImageLoader.LoadPe32Plus(task2, pePtr, (nuint)pe.Length, 0x1000UL, out _, out _);
                Assert(nullBaseSt == KernelStatus.InvalidArgument, "PE32+ loader must reject null-guard load base");
                TaskManager.DestroyHostTask(task2);
            }

            byte[] rwxPe = BuildTestPe32PlusImage(PePreferredBase, makeRwx: true);
            fixed (byte* rwxPtr = rwxPe)
            {
                KernelStatus wxSt = PeImageLoader.LoadPe32Plus(task1, rwxPtr, (nuint)rwxPe.Length, 0, out _, out _);
                Assert(wxSt == KernelStatus.WxViolation, "PE32+ loader must reject RWX sections");
            }

            TaskManager.DestroyHostTask(task1);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "PE32+ test leaked frames");
            Assert(KernelAudit.VerifyAll().Passed, "Post-PE32+ audit failed");
        }

        /// <summary>Builds a 4-section PE32+ test image (.text, .rdata, .data+.bss, .reloc) in a managed byte array.</summary>
        /// <param name="imageBase">Preferred 64-bit PE image base.</param>
        /// <param name="makeRwx">True to mark .text as both writable and executable for negative W^X testing.</param>
        /// <returns>Valid raw PE32+ image bytes.</returns>
        private static byte[] BuildTestPe32PlusImage(ulong imageBase, bool makeRwx)
        {
            byte[] pe = new byte[0x5000];
            fixed (byte* p = pe)
            {
                *(ushort*)(p + 0x00) = 0x5A4D;
                *(uint*)(p + 0x3C) = 0x80u;
                byte* hdr = p + 0x80;
                *(uint*)(hdr + 0) = 0x00004550u;
                *(ushort*)(hdr + 4) = 0x8664;
                *(ushort*)(hdr + 6) = 4;
                *(ushort*)(hdr + 20) = 0xF0;
                *(ushort*)(hdr + 22) = 0x0022;
                *(ushort*)(hdr + 24) = 0x020B;
                *(uint*)(hdr + 40) = 0x1000u;
                *(ulong*)(hdr + 48) = imageBase;
                *(uint*)(hdr + 56) = 0x1000u;
                *(uint*)(hdr + 60) = 0x1000u;
                *(uint*)(hdr + 80) = 0x6000u;
                *(uint*)(hdr + 84) = 0x1000u;
                *(uint*)(hdr + 132) = 16u;
                *(uint*)(hdr + 176) = 0x5000u;
                *(uint*)(hdr + 180) = 12u;

                byte* secs = hdr + 24 + 0xF0;
                uint textChars = makeRwx ? 0xE0000020u : 0x60000020u;
                *(uint*)(secs + 0 + 8) = 0x100u;
                *(uint*)(secs + 0 + 12) = 0x1000u;
                *(uint*)(secs + 0 + 16) = 0x1000u;
                *(uint*)(secs + 0 + 20) = 0x1000u;
                *(uint*)(secs + 0 + 36) = textChars;

                *(uint*)(secs + 40 + 8) = 0x100u;
                *(uint*)(secs + 40 + 12) = 0x2000u;
                *(uint*)(secs + 40 + 16) = 0x1000u;
                *(uint*)(secs + 40 + 20) = 0x2000u;
                *(uint*)(secs + 40 + 36) = 0x40000040u;

                *(uint*)(secs + 80 + 8) = 0x2000u;
                *(uint*)(secs + 80 + 12) = 0x3000u;
                *(uint*)(secs + 80 + 16) = 0x1000u;
                *(uint*)(secs + 80 + 20) = 0x3000u;
                *(uint*)(secs + 80 + 36) = 0xC0000040u;

                *(uint*)(secs + 120 + 8) = 12u;
                *(uint*)(secs + 120 + 12) = 0x5000u;
                *(uint*)(secs + 120 + 16) = 0x1000u;
                *(uint*)(secs + 120 + 20) = 0x4000u;
                *(uint*)(secs + 120 + 36) = 0x42000040u;

                p[0x1000] = 0xC3;
                *(ulong*)(p + 0x2000) = 0x5445535450453332UL;
                *(ulong*)(p + 0x3000) = imageBase + 0x2000UL;
                *(uint*)(p + 0x4000) = 0x3000u;
                *(uint*)(p + 0x4004) = 12u;
                *(ushort*)(p + 0x4008) = (ushort)((10 << 12) | 0);
                *(ushort*)(p + 0x400A) = 0;
            }
            return pe;
        }

        /// <summary>Verifies ACPI 2.0+ RSDP, XSDT, MADT (Type 0, Type 5, Type 9, disabled CPUs, checksums), and FADT PM Timer parsing.</summary>
        private static void TestAcpiMadtParser()
        {
            ResetKernelWorld();

            const ulong RsdpPhys = 0x0010_0000UL;
            const ulong XsdtPhys = 0x0010_1000UL;
            const ulong MadtPhys = 0x0010_2000UL;
            const ulong FadtPhys = 0x0010_3000UL;

            byte* rsdp = (byte*)KernelPlatform.PhysToVirt(RsdpPhys);
            byte* xsdt = (byte*)KernelPlatform.PhysToVirt(XsdtPhys);
            byte* madt = (byte*)KernelPlatform.PhysToVirt(MadtPhys);
            byte* fadt = (byte*)KernelPlatform.PhysToVirt(FadtPhys);

            *(uint*)(madt + 0) = AcpiMadt.MadtSignature;
            uint madtLen = 44u + 8u + 8u + 8u + 12u + 16u;
            *(uint*)(madt + 4) = madtLen;
            madt[8] = 4;
            *(uint*)(madt + 36) = 0xFEE0_0000u;

            uint off = 44u;
            madt[off + 0] = 0;
            madt[off + 1] = 8;
            madt[off + 2] = 0;
            madt[off + 3] = 0;
            *(uint*)(madt + off + 4) = 1u;
            off += 8u;

            madt[off + 0] = 0;
            madt[off + 1] = 8;
            madt[off + 2] = 1;
            madt[off + 3] = 2;
            *(uint*)(madt + off + 4) = 1u;
            off += 8u;

            madt[off + 0] = 0;
            madt[off + 1] = 8;
            madt[off + 2] = 2;
            madt[off + 3] = 99;
            *(uint*)(madt + off + 4) = 0u;
            off += 8u;

            madt[off + 0] = 5;
            madt[off + 1] = 12;
            *(ulong*)(madt + off + 4) = 0x0000_0001_FEE0_0000UL;
            off += 12u;

            madt[off + 0] = 9;
            madt[off + 1] = 16;
            *(uint*)(madt + off + 4) = 0x104u;
            *(uint*)(madt + off + 8) = 1u;
            SetAcpiChecksum(madt, madtLen, 9u);

            *(uint*)(fadt + 0) = AcpiMadt.FadtSignature;
            *(uint*)(fadt + 4) = 244u;
            fadt[8] = 6;
            *(uint*)(fadt + 76) = 0x608u;
            *(uint*)(fadt + 112) = 1u << 8;
            fadt[208] = 1;
            *(ulong*)(fadt + 212) = 0x608UL;
            SetAcpiChecksum(fadt, 244u, 9u);

            *(uint*)(xsdt + 0) = AcpiMadt.XsdtSignature;
            *(uint*)(xsdt + 4) = 36u + 16u;
            xsdt[8] = 1;
            *(ulong*)(xsdt + 36) = MadtPhys;
            *(ulong*)(xsdt + 44) = FadtPhys;
            SetAcpiChecksum(xsdt, 52u, 9u);

            *(ulong*)(rsdp + 0) = AcpiMadt.RsdpSignature;
            rsdp[15] = 2;
            *(uint*)(rsdp + 20) = 36u;
            *(ulong*)(rsdp + 24) = XsdtPhys;
            SetAcpiChecksum(rsdp, 20u, 8u);
            SetAcpiChecksum(rsdp, 36u, 32u);

            Assert(AcpiMadt.ParseFromRsdp(RsdpPhys, 0u), "AcpiMadt.ParseFromRsdp failed on valid synthetic tables");
            Assert(AcpiMadt.DiscoveredCpuCount == 3u, $"Expected 3 enabled CPUs, got {AcpiMadt.DiscoveredCpuCount}");
            Assert(AcpiMadt.GetApicId(0u) == 0u && AcpiMadt.GetApicId(1u) == 2u && AcpiMadt.GetApicId(2u) == 0x104u, "Unexpected parsed APIC IDs");
            Assert(AcpiMadt.LocalApicPhysAddr == 0x0000_0001_FEE0_0000UL, "Type 5 64-bit LAPIC override not applied");
            Assert(AcpiMadt.HasX2ApicEntries, "Expected HasX2ApicEntries=true");
            Assert(AcpiMadt.PmTimerPort == 0x608 && AcpiMadt.PmTimerIs32Bit, "Expected FADT PM Timer 0x608 (32-bit)");

            madt[10] ^= 0xFF;
            Assert(!AcpiMadt.ParseFromRsdp(RsdpPhys, 0u), "Corrupted MADT checksum must fail parsing");
        }

        /// <summary>Computes and writes the ACPI checksum byte at <paramref name="checksumOffset"/> so the byte sum equals zero.</summary>
        /// <param name="table">Pointer to the ACPI structure.</param>
        /// <param name="length">Byte length covered by the checksum.</param>
        /// <param name="checksumOffset">Byte offset of the checksum field.</param>
        private static void SetAcpiChecksum(byte* table, uint length, uint checksumOffset)
        {
            table[checksumOffset] = 0;
            byte sum = 0;
            for (uint i = 0; i < length; i++)
            {
                sum = (byte)(sum + table[i]);
            }
            table[checksumOffset] = (byte)(0 - sum);
        }

        /// <summary>Verifies tickless deadline math, per-CPU FIFO queues, work stealing, and thread purge invariants.</summary>
        private static void TestTicklessSchedulerPolicy()
        {
            ResetKernelWorld();
            TicklessPolicy.Reset();

            const ulong Now = 1_000_000UL;
            const ulong Quantum = 8_000_000UL;

            Assert(!TicklessPolicy.ComputeNextTimerDeadline(0u, Now, Quantum, ulong.MaxValue, out ulong d0) && d0 == 0,
                "Idle core must disarm timer");
            Assert(!TicklessPolicy.ComputeNextTimerDeadline(1u, Now, Quantum, ulong.MaxValue, out ulong d1) && d1 == 0,
                "Sole runnable thread (<= 1) must disarm timer");
            Assert(TicklessPolicy.ComputeNextTimerDeadline(1u, Now, Quantum, Now + 500UL, out ulong dSleep) && dSleep == Now + 500UL,
                "Sole runnable thread with explicit wait deadline must arm exact wait deadline");
            Assert(TicklessPolicy.ComputeNextTimerDeadline(2u, Now, Quantum, ulong.MaxValue, out ulong dContended) && dContended == Now + Quantum,
                "Contended core (> 1 runnable) must arm quantum deadline");
            Assert(TicklessPolicy.ComputeNextTimerDeadline(2u, Now, Quantum, Now + 300UL, out ulong dMin) && dMin == Now + 300UL,
                "Contended core must choose min(quantum, sleep)");

            Assert(TicklessPolicy.Enqueue(0u, 11u), "Enqueue 11 on CPU 0 failed");
            Assert(!TicklessPolicy.Enqueue(0u, 11u), "Duplicate enqueue must be rejected");
            Assert(TicklessPolicy.Enqueue(0u, 12u), "Enqueue 12 on CPU 0 failed");
            Assert(TicklessPolicy.Enqueue(0u, 13u), "Enqueue 13 on CPU 0 failed");
            Assert(TicklessPolicy.GetRunnableCount(0u) == 3u, "Expected 3 queued threads on CPU 0");

            Assert(TicklessPolicy.TryPopOrSteal(1u, 4u, out uint stolen, out uint rem1) && stolen == 11u && rem1 == 0u,
                "Idle CPU 1 should steal FIFO head thread 11 from busiest CPU 0");
            Assert(TicklessPolicy.GetRunnableCount(0u) == 2u, "Expected 2 remaining threads on CPU 0 after steal");

            TicklessPolicy.RemoveThreadEverywhere(12u);
            Assert(TicklessPolicy.TryPopOrSteal(0u, 4u, out uint next0, out uint rem0) && next0 == 13u && rem0 == 0u,
                "Expected thread 13 after purging thread 12");
            Assert(!TicklessPolicy.TryPopOrSteal(0u, 4u, out _, out _), "Expected empty runqueues");
        }

        /// <summary>Verifies runtime lock-rank violation panics and runs 8 concurrent OS threads pounding allocator, VMO, and audit locks.</summary>
        private static void TestParallelSpinLocksAndAllocator()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            bool rankViolationCaught = false;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                try
                {
                    IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                }
                catch (InvalidOperationException ex)
                {
                    rankViolationCaught = ex.Message.Contains("Lock rank order violation", StringComparison.Ordinal);
                }
                finally
                {
                    IrqSpinLock.Release(vlk, vTok);
                }
            }
            Assert(rankViolationCaught, "IrqSpinLock must panic on lock rank inversion (rank 1 inside rank 2)");

            const int WorkerCount = 8;
            const int AllocOpsPerWorker = 2000;
            const int VmoOpsPerWorker = 1500;

            Exception firstFailure = null;
            using var allocGate = new ManualResetEventSlim(false);
            Thread[] allocThreads = new Thread[WorkerCount];
            for (int w = 0; w < WorkerCount; w++)
            {
                int workerIdx = w;
                allocThreads[w] = new Thread(() =>
                {
                    try
                    {
                        allocGate.Wait();
                        ulong rng = 0xBA5A170000000001UL + ((ulong)workerIdx * 0x9E3779B9UL);
                        for (int i = 0; i < AllocOpsPerWorker; i++)
                        {
                            ulong r = NextRand(ref rng);
                            if ((r & 1UL) == 0)
                            {
                                ulong f = PhysicalAllocator.AllocZeroFrame4K();
                                if (f != 0)
                                {
                                    PhysicalAllocator.FreeFrame4K(f);
                                }
                            }
                            else
                            {
                                ulong c = PhysicalAllocator.AllocZeroContiguous4K(4u);
                                if (c != 0)
                                {
                                    for (ulong k = 0; k < 4; k++)
                                    {
                                        PhysicalAllocator.FreeFrame4K(c + (k * PhysicalAllocator.Page4K));
                                    }
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Interlocked.CompareExchange(ref firstFailure, ex, null);
                    }
                });
                allocThreads[w].Start();
            }

            allocGate.Set();
            for (int w = 0; w < WorkerCount; w++)
            {
                allocThreads[w].Join();
            }
            if (firstFailure != null)
            {
                throw new InvalidOperationException($"Parallel allocator worker failed: {firstFailure.Message}", firstFailure);
            }
            AuditReport allocAudit = KernelAudit.VerifyAll();
            Assert(allocAudit.Passed && PhysicalAllocator.FreeFrameCount == baseline, $"Post-parallel allocator audit failed: delta={allocAudit.FrameAccountingDelta}");

            TaskControlBlock*[] workerTasks = new TaskControlBlock*[WorkerCount];
            for (int w = 0; w < WorkerCount; w++)
            {
                workerTasks[w] = TaskManager.CreateHostTask(TaskFlags.None);
                Assert(workerTasks[w] != null, "Parallel worker task creation failed");
            }

            using var vmoGate = new ManualResetEventSlim(false);
            Thread[] vmoThreads = new Thread[WorkerCount];
            for (int w = 0; w < WorkerCount; w++)
            {
                int workerIdx = w;
                vmoThreads[w] = new Thread(() =>
                {
                    try
                    {
                        vmoGate.Wait();
                        TaskControlBlock* myTask = workerTasks[workerIdx];
                        ulong rng = 0xBA5A170000000099UL + ((ulong)workerIdx * 0x9E3779B9UL);
                        ulong workerVirtBase = TestVirtBase + ((ulong)workerIdx * 0x1000_0000UL);
                        ulong lastVmo = 0;

                        for (int i = 0; i < VmoOpsPerWorker; i++)
                        {
                            ulong r = NextRand(ref rng);
                            uint mode = (uint)(r % 3UL);
                            if (mode == 0)
                            {
                                if (lastVmo == 0)
                                {
                                    if (VmoStore.Create(myTask, PageTables.Page4K, 0, out ulong h) == KernelStatus.Ok)
                                    {
                                        lastVmo = h;
                                        ulong va = workerVirtBase + (((ulong)(i & 0xFF)) * PageTables.Page4K);
                                        VmoStore.Map(myTask, 0, h, va, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _);
                                    }
                                }
                                else
                                {
                                    VmoStore.Grant(myTask, lastVmo, RightsMask.Read | RightsMask.Map, out _);
                                }
                            }
                            else if (mode == 1 && lastVmo != 0)
                            {
                                VmoStore.Revoke(myTask, lastVmo);
                                lastVmo = 0;
                            }
                            else if ((i & 63) == 0)
                            {
                                AuditReport audit = KernelAudit.VerifyAll();
                                if (!audit.Passed)
                                {
                                    throw new InvalidOperationException($"Parallel audit failed on worker {workerIdx} iter {i}: delta={audit.FrameAccountingDelta}");
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Interlocked.CompareExchange(ref firstFailure, ex, null);
                    }
                });
                vmoThreads[w].Start();
            }

            vmoGate.Set();
            for (int w = 0; w < WorkerCount; w++)
            {
                vmoThreads[w].Join();
            }

            if (firstFailure != null)
            {
                throw new InvalidOperationException($"Parallel VMO worker failed: {firstFailure.Message}", firstFailure);
            }

            for (int w = 0; w < WorkerCount; w++)
            {
                TaskManager.DestroyHostTask(workerTasks[w]);
            }

            AuditReport postAudit = KernelAudit.VerifyAll();
            Assert(postAudit.Passed, $"Post-parallel audit failed: delta={postAudit.FrameAccountingDelta}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Parallel stress leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Verifies ChannelCreate, RingSignal, atomic linear HandleTransfer, WaitSetWait (WaitAny/WaitAll/timeout), FaultRecord ring writes, and PeerClosed.</summary>
        private static void TestIpcChannelsWaitSetsAndHandleTransfer()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            TaskControlBlock* taskA = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* taskB = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(taskA != null && taskB != null, "Failed to create IPC host tasks");

            Assert(VmoStore.Create(taskA, PageTables.Page4K, 0, out ulong ringVmo) == KernelStatus.Ok, "ring VmoCreate failed");
            Assert(ChannelStore.CreateChannel(taskA, ringVmo, 3u, out _, out _) == KernelStatus.InvalidArgument, "Capacity < 4 must fail");
            Assert(ChannelStore.CreateChannel(taskA, ringVmo, 12u, out _, out _) == KernelStatus.InvalidArgument, "Non-pow2 capacity must fail");
            Assert(ChannelStore.CreateChannel(taskA, ringVmo, 16u, out ulong selfA, out ulong selfB) == KernelStatus.Ok, "ChannelCreate failed");
            Assert(selfA != 0 && selfB != 0, "ChannelCreate returned zero endpoint");

            Assert(ChannelStore.CreateCrossTaskChannel(taskA, taskB, ringVmo, 16u, out ulong epA, out ulong epB) == KernelStatus.Ok, "CreateCrossTaskChannel failed");

            Assert(VmoStore.Create(taskA, PageTables.Page4K, 0, out ulong ownedVmo) == KernelStatus.Ok, "ownedVmo create failed");
            Assert(VmoStore.Grant(taskA, ownedVmo, RightsMask.Read | RightsMask.Map | RightsMask.Transfer, out ulong derivedVmo) == KernelStatus.Ok, "derivedVmo grant failed");

            Assert(ChannelStore.TransferHandle(taskA, epA, derivedVmo, 100UL, out _) == KernelStatus.Ok, "Derived VMO linear transfer failed");
            Assert(!TaskManager.TryResolveHandle(taskA, derivedVmo, ObjectKind.Vmo, out _), "Sender handle must be immediately invalidated on HandleTransfer");

            AuditReport midAudit = KernelAudit.VerifyAll();
            Assert(midAudit.Passed, $"Audit failed immediately after linear transfer: handles={midAudit.HandleIntegrityViolations}");

            Assert(ChannelStore.TransferHandle(taskB, epB, 0UL, 101UL, out ulong recvDerived) == KernelStatus.Ok, "Receiver HandleTransfer dequeue failed");
            Assert(TaskManager.TryResolveHandle(taskB, recvDerived, ObjectKind.Vmo, out _), "Receiver derived handle must resolve");
            Assert(VmoStore.Revoke(taskA, ownedVmo) == KernelStatus.Ok, "Owner VmoRevoke must revoke linearly transferred derived handle");
            Assert(!TaskManager.TryResolveHandle(taskB, recvDerived, ObjectKind.Vmo, out _), "Revoked transferred handle must be invalid in receiver");

            Assert(ChannelStore.TransferHandle(taskA, epA, ownedVmo, 102UL, out _) == KernelStatus.Ok, "Owned VMO linear transfer failed");
            Assert(ChannelStore.TransferHandle(taskB, epB, 0UL, 103UL, out ulong recvOwned) == KernelStatus.Ok, "Receiver owned VMO dequeue failed");
            Assert(TaskManager.TryResolveHandle(taskB, recvOwned, ObjectKind.Vmo, out _), "Receiver owned VMO must resolve");

            Assert(ChannelStore.CreateCrossTaskChannel(taskA, taskB, ringVmo, 16u, out ulong wa0, out ulong wb0) == KernelStatus.Ok, "WaitAll channel 0 failed");
            Assert(ChannelStore.CreateCrossTaskChannel(taskA, taskB, ringVmo, 16u, out ulong wa1, out ulong wb1) == KernelStatus.Ok, "WaitAll channel 1 failed");
            Assert(VmoStore.Create(taskB, PageTables.Page4K, 0, out ulong waitArrVmo) == KernelStatus.Ok, "waitArrVmo create failed");
            ulong* arr = stackalloc ulong[2];
            arr[0] = wb0;
            arr[1] = wb1;
            Assert(VmoStore.WriteBytes(taskB, waitArrVmo, 0UL, (byte*)arr, 16UL) == KernelStatus.Ok, "waitArrVmo write failed");

            ChannelStore.BeginWait(taskB, 5u, 1u, waitArrVmo, 0UL, 2u, WaitMode.WaitAll, 500UL, 1000UL, out _, out _, out bool blkAll);
            Assert(blkAll, "WaitAll with zero signals must block");
            Assert(ChannelStore.Signal(taskA, wa0, 1100UL) == KernelStatus.Ok, "Signal wa0 failed");
            Assert(TaskManager.TotalWakeupCount == 0u, "WaitAll must not wake after only 1 of 2 signals");
            Assert(ChannelStore.Signal(taskA, wa1, 1200UL) == KernelStatus.Ok, "Signal wa1 failed");
            Assert(TaskManager.TotalWakeupCount == 1u && TaskManager.LastWokenThreadId == 5u && TaskManager.LastWokenStatus == KernelStatus.Ok, "WaitAll must wake once both signals arrive");

            ChannelStore.BeginWait(taskB, 6u, 2u, 0UL, 0UL, 0u, WaitMode.WaitAny, 250UL, 2000UL, out _, out _, out bool blkTimer);
            Assert(blkTimer, "Pure deadline timer sleep must block");
            ulong nextDl = ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(2100UL);
            Assert(nextDl == 2250UL && TaskManager.TotalWakeupCount == 1u, "Timer must not expire early");
            ulong afterDl = ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(2300UL);
            Assert(afterDl == TicklessPolicy.NoDeadline && TaskManager.TotalWakeupCount == 2u && TaskManager.LastWokenThreadId == 6u && TaskManager.LastWokenStatus == KernelStatus.TimedOut, "Timer must expire cleanly with TimedOut");

            uint faultEpId = 0;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(ChannelStore.TryGetEndpointIdLocked(taskB, epB, out faultEpId), "TryGetEndpointIdLocked failed");
                IrqSpinLock.Release(tlk, tok);
            }
            FaultRecord fault = new FaultRecord { FaultingTask = 9UL, FaultKind = 14u, ExtraCode = 4u, FaultRip = 0x140001050UL, FaultAddress = 0UL, FrozenStateHandle = 0UL };
            Assert(ChannelStore.PostFaultRecord(faultEpId, in fault, 2400UL), "PostFaultRecord failed");
            FaultRecord readBack = default;
            Assert(VmoStore.ReadBytes(taskA, ringVmo, ChannelStore.FaultRingSlotsOffset, (byte*)&readBack, (ulong)sizeof(FaultRecord)) == KernelStatus.Ok, "Read FaultRecord failed");
            Assert(readBack.FaultingTask == 9UL && readBack.FaultKind == 14u && readBack.FaultRip == 0x140001050UL, "FaultRecord payload mismatch");

            TaskManager.DestroyHostTask(taskA);
            Assert(ChannelStore.Signal(taskB, epB, 2500UL) == KernelStatus.PeerClosed, "Signal to destroyed peer must return PeerClosed");
            TaskManager.DestroyHostTask(taskB);

            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed, $"IPC test audit failed: delta={finalAudit.FrameAccountingDelta} handles={finalAudit.HandleIntegrityViolations}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"IPC test leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Executes a deterministic seeded fuzz run verifying double-entry RAM, W^X, and handle integrity at scale.</summary>
        /// <param name="seed">Deterministic 64-bit PRNG seed.</param>
        /// <param name="ops">Total number of randomized kernel operations to execute.</param>
        private static void TestSeededFuzz(ulong seed, int ops)
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;
            ulong prng = seed == 0 ? BootOptions.DefaultSeed : seed;

            for (uint d = 0; d < 2u; d++)
            {
                DeviceDescriptor fuzzDev = default;
                fuzzDev.Segment = 0;
                fuzzDev.Bdf = (ushort)(((d + 4u) << 3) | 0u);
                fuzzDev.VendorDeviceId = 0x0010_1B36u;
                fuzzDev.ClassRev = 0x0108_0202u;
                fuzzDev.UnitIndex = 0;
                fuzzDev.MsixCapOffset = 0x80;
                fuzzDev.MsixTableBir = 0;
                fuzzDev.MsixPbaBir = 0;
                fuzzDev.MsixTableCount = 4;
                fuzzDev.MsixTableOffset = 0x2000;
                fuzzDev.MsixPbaOffset = 0x3000;
                fuzzDev.BarBasePhys[0] = 0x0008_0000UL + ((ulong)d * 0x4000UL);
                fuzzDev.BarByteSize[0] = 4UL * PageTables.Page4K;
                Assert(IommuDomainStore.RegisterDiscoveredDevice(in fuzzDev) == d + 1u, "Fuzz device registration failed");
            }
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true);

            const int MaxFuzzTasks = 8;
            const int HandlesPerTask = 16;

            TaskControlBlock** tasks = stackalloc TaskControlBlock*[MaxFuzzTasks];
            ulong* taskHandles = stackalloc ulong[MaxFuzzTasks * HandlesPerTask];
            ulong* taskDevCaps = stackalloc ulong[MaxFuzzTasks];
            int* handleCounts = stackalloc int[MaxFuzzTasks];

            for (int i = 0; i < MaxFuzzTasks; i++)
            {
                tasks[i] = null;
                taskDevCaps[i] = 0;
                handleCounts[i] = 0;
            }

            for (int step = 0; step < ops; step++)
            {
                ulong r = NextRand(ref prng);
                int slot = (int)(r & 7UL);
                uint action = (uint)((r >> 3) % 12UL);

                if (tasks[slot] == null || action == 0)
                {
                    if (tasks[slot] != null)
                    {
                        TaskManager.DestroyHostTask(tasks[slot]);
                        tasks[slot] = null;
                        taskDevCaps[slot] = 0;
                        handleCounts[slot] = 0;
                    }
                    else
                    {
                        tasks[slot] = TaskManager.CreateHostTask(((r >> 12) & 1UL) != 0 ? TaskFlags.FreezeOnFault : TaskFlags.None);
                        taskDevCaps[slot] = 0;
                        handleCounts[slot] = 0;
                    }
                }
                else
                {
                    TaskControlBlock* t = tasks[slot];
                    int baseIdx = slot * HandlesPerTask;
                    int count = handleCounts[slot];

                    if (action == 1 && count < HandlesPerTask)
                    {
                        ulong pages = ((r >> 12) % 8UL) + 1UL;
                        if (VmoStore.Create(t, pages * PageTables.Page4K, 0, out ulong h) == KernelStatus.Ok)
                        {
                            taskHandles[baseIdx + count] = h;
                            handleCounts[slot] = count + 1;
                        }
                    }
                    else if (action == 2 && count > 0 && count < HandlesPerTask)
                    {
                        ulong src = taskHandles[baseIdx + (int)((r >> 12) % (ulong)count)];
                        RightsMask req = (RightsMask)(byte)(((r >> 18) & 0x7FUL) | (byte)RightsMask.Read);
                        KernelStatus st = VmoStore.Grant(t, src, req, out ulong dh);
                        if (st == KernelStatus.Ok)
                        {
                            taskHandles[baseIdx + count] = dh;
                            handleCounts[slot] = count + 1;
                        }
                    }
                    else if (action == 3 && count > 0)
                    {
                        ulong h = taskHandles[baseIdx + (int)((r >> 12) % (ulong)count)];
                        ulong vaddr = TestVirtBase + (((ulong)(step & 0x3FF)) * 0x10_0000UL);
                        MapProt prot = ((r >> 18) & 3UL) switch
                        {
                            0 => MapProt.Read,
                            1 => MapProt.Read | MapProt.Write,
                            2 => MapProt.Read | MapProt.Execute,
                            _ => MapProt.Write | MapProt.Execute
                        };
                        KernelStatus st = VmoStore.Map(t, 0, h, vaddr, 0, PageTables.Page4K, prot, out _);
                        if (prot == (MapProt.Write | MapProt.Execute))
                        {
                            Assert(st == KernelStatus.WxViolation, "Fuzz W^X attempt did not return WxViolation");
                        }
                    }
                    else if (action == 4 && count > 0)
                    {
                        ulong h = taskHandles[baseIdx + (int)((r >> 12) % (ulong)count)];
                        VmoStore.Revoke(t, h);
                    }
                    else if (action == 5)
                    {
                        ulong fakeHandle = r | 1UL;
                        KernelStatus st = VmoStore.Map(t, 0, fakeHandle, TestVirtBase, 0, PageTables.Page4K, MapProt.Read, out _);
                        Assert(st != KernelStatus.Ok || TaskManager.TryResolveHandle(t, fakeHandle, ObjectKind.Vmo, out _), "Forged handle mapped without valid slot");
                    }
                    else if (action == 6 && count > 0)
                    {
                        ulong h = taskHandles[baseIdx + (int)((r >> 12) % (ulong)count)];
                        int peerSlot = (slot + 1) & 7;
                        if (tasks[peerSlot] != null && TaskManager.TryInsertHandle(t, ObjectKind.Task, RightsMask.Map, tasks[peerSlot]->TaskId, 0, out ulong tcap, out uint tcapSlot))
                        {
                            ulong vaddr = TestVirtBase + (((ulong)(step & 0x3FF)) * 0x10_0000UL);
                            VmoStore.Map(t, tcap, h, vaddr, 0, PageTables.Page4K, MapProt.Read, out _);
                            TaskManager.InvalidateHandleSlot(t, tcapSlot);
                        }
                    }
                    else if (action == 7)
                    {
                        ulong f = PhysicalAllocator.AllocZeroFrame4K();
                        if (f != 0)
                        {
                            PhysicalAllocator.FreeFrame4K(f);
                        }
                    }
                    else if (action == 8)
                    {
                        ulong b2m = PhysicalAllocator.AllocZeroFrame2M();
                        if (b2m != 0)
                        {
                            PhysicalAllocator.FreeFrame2M(b2m);
                        }
                    }
                    else if (action == 9 && count > 0)
                    {
                        int peerSlot = (slot + 1) & 7;
                        if (tasks[peerSlot] != null)
                        {
                            ulong h = taskHandles[baseIdx + (int)((r >> 12) % (ulong)count)];
                            if (ChannelStore.CreateCrossTaskChannel(t, tasks[peerSlot], h, 16u, out ulong chA, out ulong chB) == KernelStatus.Ok)
                            {
                                ChannelStore.Signal(t, chA, (ulong)step);
                                ChannelStore.BeginWait(tasks[peerSlot], 1u, 0u, 0UL, chB, 1u, WaitMode.WaitAny, 0UL, (ulong)step, out _, out _, out _);
                            }
                        }
                    }
                    else if (action == 10)
                    {
                        if (taskDevCaps[slot] == 0)
                        {
                            uint devId = (uint)(((r >> 12) & 1UL) + 1UL);
                            if (IommuDomainStore.GrantDeviceToTask(t, devId, out ulong dcap) == KernelStatus.Ok)
                            {
                                taskDevCaps[slot] = dcap;
                                ulong barVirt = 0x0000_0090_0000_0000UL + ((ulong)devId * 0x10_0000UL);
                                IommuDomainStore.MapMmioBar(t, dcap, 0u, barVirt, out _);
                            }
                        }
                        else if (count > 0)
                        {
                            ulong h = taskHandles[baseIdx + (int)((r >> 12) % (ulong)count)];
                            ulong iova = 0x0000_0001_0000_0000UL + (((ulong)(step & 0xFF)) * 0x10_0000UL);
                            IommuDomainStore.BindVmo(t, taskDevCaps[slot], h, iova, DmaRights.ReadWrite);
                        }
                    }
                    else if (action == 11 && taskDevCaps[slot] != 0)
                    {
                        uint vec = (uint)((r >> 12) & 3UL);
                        if (IommuDomainStore.BindIrqEvent(t, taskDevCaps[slot], vec, out ulong irqHandle) == KernelStatus.Ok)
                        {
                            IommuDomainStore.SignalIrqEventFromIsr(HandleCodec.GetSlotIndex(irqHandle) + 1u, (ulong)step);
                        }
                    }
                }

                if (((step + 1) % 500) == 0)
                {
                    AuditReport report = KernelAudit.VerifyAll();
                    Assert(report.Passed, $"Fuzz audit failed at step {step + 1}: delta={report.FrameAccountingDelta} rwx={report.RwxViolations} sup={report.SupervisorBoundaryViolations} handles={report.HandleIntegrityViolations} free={report.FreeReported}/{report.FreeBitmapPopcount}");
                }
            }

            for (int i = 0; i < MaxFuzzTasks; i++)
            {
                if (tasks[i] != null)
                {
                    TaskManager.DestroyHostTask(tasks[i]);
                    tasks[i] = null;
                }
            }

            AuditReport finalReport = KernelAudit.VerifyAll();
            Assert(finalReport.Passed && finalReport.IommuFrames == 0, $"Final fuzz audit failed: delta={finalReport.FrameAccountingDelta} rwx={finalReport.RwxViolations} sup={finalReport.SupervisorBoundaryViolations} handles={finalReport.HandleIntegrityViolations} iommu={finalReport.IommuFrames}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Seeded fuzz leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Suite 12: verifies handle generation checks, overlapping VmoMap rejection, post-revoke grant refusal, multi-frame-list VMO mapping, WaitAll peer closure, PE load rollback, and MADT BSP compaction.</summary>
        private static void TestKernelHardeningInvariants()
        {
            ResetKernelWorld();
            Assert(KernelAudit.VerifyStorageLayouts(), "KernelAudit.VerifyStorageLayouts returned false");

            ulong baseline = PhysicalAllocator.FreeFrameCount;

            ulong b2m1 = PhysicalAllocator.AllocZeroFrame2M();
            ulong b2m2 = PhysicalAllocator.AllocZeroFrame2M();
            Assert(b2m1 != 0 && b2m2 != 0 && b2m2 > b2m1, "Roving AllocZeroFrame2M did not advance across 2 MB slots");
            PhysicalAllocator.FreeFrame2M(b2m1);
            PhysicalAllocator.FreeFrame2M(b2m2);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "2 MB free leaked frames");

            ulong* held = stackalloc ulong[62];
            for (int i = 0; i < 62; i++)
            {
                held[i] = PhysicalAllocator.AllocZeroFrame4K();
                Assert(held[i] != 0, "Setup AllocZeroFrame4K failed");
            }
            ulong crossWord = PhysicalAllocator.AllocZeroContiguous4K(4u);
            Assert(crossWord != 0, "Cross-word AllocZeroContiguous4K(4) failed");
            ulong startFrame = crossWord >> 12;
            Assert((startFrame >> 6) != ((startFrame + 3UL) >> 6), $"Expected cross-word run spanning 64-bit boundary, got startFrame={startFrame}");
            for (uint i = 0; i < 4u; i++)
            {
                PhysicalAllocator.FreeFrame4K(crossWord + ((ulong)i * PageTables.Page4K));
            }
            for (int i = 0; i < 62; i++)
            {
                PhysicalAllocator.FreeFrame4K(held[i]);
            }
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "Cross-word contiguous test leaked frames");

            TaskControlBlock* taskA = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* taskB = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(taskA != null && taskB != null, "CreateHostTask failed in Suite 12");

            Assert(VmoStore.Create(taskA, PageTables.Page4K, 0, out ulong vmo1) == KernelStatus.Ok, "VmoCreate 1 failed");
            Assert(VmoStore.Create(taskA, PageTables.Page4K, 0, out ulong vmo2) == KernelStatus.Ok, "VmoCreate 2 failed");
            Assert(VmoStore.Map(taskA, 0, vmo1, TestVirtBase, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Initial VmoMap failed");
            Assert(VmoStore.Map(taskA, 0, vmo2, TestVirtBase, 0, PageTables.Page4K, MapProt.Read, out _) == KernelStatus.Busy, "Overlapping VmoMap must return Busy");

            Assert(VmoStore.Revoke(taskA, vmo1) == KernelStatus.Ok, "VmoRevoke failed");
            Assert(VmoStore.Grant(taskA, vmo1, RightsMask.Read, out _) == KernelStatus.Revoked, "Post-revoke VmoGrant must return Revoked");

            const ulong LargeVmoBytes = 2176UL * PageTables.Page4K;
            Assert(VmoStore.Create(taskA, LargeVmoBytes, 0, out ulong largeVmo) == KernelStatus.Ok, "8.5 MB multi-frame-list VMO create failed");
            ulong sentinelA = 0x1122_3344_5566_7788UL;
            ulong sentinelB = 0x8877_6655_4433_2211UL;
            ulong readBackA = 0;
            ulong readBackB = 0;
            Assert(VmoStore.WriteBytes(taskA, largeVmo, 513UL * PageTables.Page4K, (byte*)&sentinelA, 8UL) == KernelStatus.Ok, "Large VMO cross-list write A failed");
            Assert(VmoStore.WriteBytes(taskA, largeVmo, 2175UL * PageTables.Page4K, (byte*)&sentinelB, 8UL) == KernelStatus.Ok, "Large VMO cross-list write B failed");
            Assert(VmoStore.ReadBytes(taskA, largeVmo, 513UL * PageTables.Page4K, (byte*)&readBackA, 8UL) == KernelStatus.Ok && readBackA == sentinelA, "Large VMO cross-list read A mismatch");
            Assert(VmoStore.ReadBytes(taskA, largeVmo, 2175UL * PageTables.Page4K, (byte*)&readBackB, 8UL) == KernelStatus.Ok && readBackB == sentinelB, "Large VMO cross-list read B mismatch");
            Assert(VmoStore.Map(taskA, 0, largeVmo, TestVirtBase + 0x20_0000UL, 512UL * PageTables.Page4K, 4UL * PageTables.Page4K, MapProt.Read, out _) == KernelStatus.Ok, "Large VMO offset map failed");
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed on 8.5 MB VMO with offset PTE mapping");

            Assert(ChannelStore.CreateCrossTaskChannel(taskA, taskB, vmo2, 16u, out ulong ch0A, out ulong ch0B) == KernelStatus.Ok, "Channel 0 create failed");
            Assert(ChannelStore.CreateCrossTaskChannel(taskA, taskB, vmo2, 16u, out ulong ch1A, out ulong ch1B) == KernelStatus.Ok, "Channel 1 create failed");
            Assert(ChannelStore.CreateCrossTaskChannel(taskA, taskB, vmo2, 16u, out ulong moveChA, out ulong moveChB) == KernelStatus.Ok, "Move channel create failed");
            Assert(VmoStore.Create(taskB, PageTables.Page4K, 0, out ulong waitArrVmo) == KernelStatus.Ok, "Wait array VMO create failed");
            ulong* waitArr = stackalloc ulong[2];
            waitArr[0] = ch0B;
            waitArr[1] = ch1B;
            Assert(VmoStore.WriteBytes(taskB, waitArrVmo, 0UL, (byte*)waitArr, 16UL) == KernelStatus.Ok, "Wait array write failed");
            TaskManager.InvalidateHandleSlot(taskA, HandleCodec.GetSlotIndex(ch1A));
            ChannelStore.BeginWait(taskB, 5u, 0u, waitArrVmo, 0UL, 2u, WaitMode.WaitAll, 0UL, 100UL, out KernelStatus waitAllClosedSt, out ulong waitAllClosedIdx, out bool waitAllBlk);
            Assert(!waitAllBlk && waitAllClosedSt == KernelStatus.PeerClosed && waitAllClosedIdx == 1UL, "WaitAll must report PeerClosed on index 1 even when index 0 is unsignaled");

            TaskManager.TotalWakeupCount = 0;
            ChannelStore.BeginWait(taskA, 6u, 0u, 0UL, moveChA, 1u, WaitMode.WaitAny, TicklessPolicy.NoDeadline, 200UL, out _, out _, out bool movedBlk);
            Assert(movedBlk, "Expected thread 6 to block on moveChA");
            Assert(ChannelStore.TransferHandle(taskA, ch0A, moveChA, 201UL, out _) == KernelStatus.Ok, "Transferring moveChA failed");
            Assert(TaskManager.TotalWakeupCount == 1u && TaskManager.LastWokenThreadId == 6u && TaskManager.LastWokenStatus == KernelStatus.InvalidHandle, "Transferring waited channel must cancel caller wait with InvalidHandle");
            Assert(ChannelStore.TransferHandle(taskB, ch0B, 0UL, 202UL, out ulong recvMoveCh) == KernelStatus.Ok && recvMoveCh != 0, "Dequeue moved channel failed");

            TaskControlBlock* taskC = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(taskC != null, "CreateHostTask C failed");
            Assert(TaskManager.TryInsertHandle(taskA, ObjectKind.Task, RightsMask.AllTask, taskC->TaskId, 0, out ulong capC, out _) && capC != 0, "Insert task C handle failed");
            uint oldTaskCId = taskC->TaskId;
            TaskManager.DestroyHostTask(taskC);
            TaskControlBlock* taskCReused = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(taskCReused != null && taskCReused->TaskId == oldTaskCId, "Expected task slot reuse");
            Assert(VmoStore.Map(taskA, capC, vmo2, TestVirtBase + 0x40_0000UL, 0, PageTables.Page4K, MapProt.Read, out _) == KernelStatus.InvalidHandle, "Stale Task handle must fail generation check after slot reuse");
            TaskManager.DestroyHostTask(taskCReused);

            Assert(TaskManager.TryInsertHandle(taskA, ObjectKind.Thread, RightsMask.AllThread, 9u, 0, out ulong staleThHandle, out _) && staleThHandle != 0, "Insert thread handle failed");
            TaskManager.HostThreadGenerations[8] = 2u;
            ChannelStore.BeginWait(taskA, 7u, 0u, 0UL, staleThHandle, 1u, WaitMode.WaitAny, 0UL, 300UL, out KernelStatus staleThSt, out _, out bool staleThBlk);
            Assert(!staleThBlk && staleThSt == KernelStatus.Ok, "Stale Thread handle after generation bump must satisfy wait immediately");

            byte[] validPe = BuildTestPe32PlusImage(PePreferredBase, makeRwx: false);
            ulong preFailFree = PhysicalAllocator.FreeFrameCount;
            fixed (byte* pePtr = validPe)
            {
                Assert(PeImageLoader.LoadPe32Plus(taskB, pePtr, (nuint)validPe.Length, TestVirtBase, out _, out _) == KernelStatus.Ok, "First PE load into taskB failed");
                ulong afterFirstLoadFree = PhysicalAllocator.FreeFrameCount;
                Assert(PeImageLoader.LoadPe32Plus(taskB, pePtr, (nuint)validPe.Length, TestVirtBase, out _, out _) == KernelStatus.Busy, "Overlapping PE load must fail with Busy");
                Assert(PhysicalAllocator.FreeFrameCount == afterFirstLoadFree, "Failed PeImageLoader must rollback all created section VMOs with zero frame leaks");
            }
            Assert(preFailFree > PhysicalAllocator.FreeFrameCount, "Expected PE load to consume frames");

            AcpiMadt.DiscoveredCpuCount = 4u;
            AcpiMadt.TotalEnabledCpuCount = 4u;
            fixed (CpuApicIdStorage* apicStorage = &AcpiMadt.CpuApicIds)
            {
                apicStorage->Ids[0] = 5u;
                apicStorage->Ids[1] = 2u;
                apicStorage->Ids[2] = 0x105u;
                apicStorage->Ids[3] = 3u;
            }
            AcpiMadt.SyncBspApicId(0x105u);
            Assert(AcpiMadt.DiscoveredCpuCount == 3u && AcpiMadt.GetApicId(0u) == 0x105u && AcpiMadt.GetApicId(1u) == 2u && AcpiMadt.GetApicId(2u) == 3u, "SyncBspApicId must compact duplicate out without inserting stale oldBsp");

            TaskManager.DestroyHostTask(taskB);
            TaskManager.DestroyHostTask(taskA);
            AuditReport cleanReport = KernelAudit.VerifyAll();
            Assert(cleanReport.Passed, $"Suite 12 final audit failed: delta={cleanReport.FrameAccountingDelta} handles={cleanReport.HandleIntegrityViolations}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Suite 12 leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Suite 13: verifies BootOptions pico-isolation profile, PicoTrapRegister bounds/W^X/non-Pico checks, full 15-GPR reflection, non-canonical RSP capture, re-entrancy guard, and post-revoke safety.</summary>
        private static void TestPicoTrapReflection()
        {
            ResetKernelWorld();
            Assert(KernelAudit.VerifyStorageLayouts(), "Storage layout verification failed in Suite 13");
            Assert(sizeof(SyscallFrame) == 256 && sizeof(PicoTrapFrame) == 160, "Unexpected SyscallFrame or PicoTrapFrame struct size");

            BootConfig cfg = BootOptions.CreateDefault();
            byte[] cfgBytes = Encoding.ASCII.GetBytes("root=KERNCHK profile=pico-isolation seed=0x1122334455667788");
            fixed (byte* cfgPtr = cfgBytes)
            {
                Assert(BootOptions.ParseAscii(cfgPtr, cfgBytes.Length, BootConfigSource.BootCfgFile, ref cfg), "BootOptions pico-isolation parse failed");
            }
            Assert(cfg.RootImageTag == 0x004B_4843_4E52_454BUL && cfg.Profile == 5u && cfg.Seed == 0x1122334455667788UL, "BootOptions pico-isolation fields mismatch");

            ulong baseline = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* nativeTask = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* ownerTask = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* picoTask = TaskManager.CreateHostTask(TaskFlags.PicoProcess);
            Assert(nativeTask != null && ownerTask != null && picoTask != null, "Suite 13 CreateHostTask failed");

            const ulong HandlerVirt = 0x0000_0070_0001_0000UL;
            const ulong TrapFrameVirt = 0x0000_0070_0110_0000UL;
            const ulong HandlerStackVirt = 0x0000_0070_0120_1000UL;
            const ulong RoVirt = 0x0000_0070_0130_0000UL;
            const ulong RevokeFrameVirt = 0x0000_0070_0140_0000UL;

            Assert(VmoStore.Create(picoTask, PageTables.Page4K, 0, out ulong codeVmo) == KernelStatus.Ok, "Pico code VMO create failed");
            Assert(VmoStore.Map(picoTask, 0, codeVmo, HandlerVirt, 0, PageTables.Page4K, MapProt.Read | MapProt.Execute, out _) == KernelStatus.Ok, "Pico handler RX map failed");
            Assert(VmoStore.Create(picoTask, PageTables.Page4K, 0, out ulong tfVmo) == KernelStatus.Ok, "Pico trap-frame VMO create failed");
            Assert(VmoStore.Map(picoTask, 0, tfVmo, TrapFrameVirt, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Pico trap-frame RW map failed");
            Assert(VmoStore.Create(picoTask, 4UL * PageTables.Page4K, 0, out ulong hsVmo) == KernelStatus.Ok, "Pico handler-stack VMO create failed");
            Assert(VmoStore.Map(picoTask, 0, hsVmo, HandlerStackVirt, 0, 4UL * PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Pico handler-stack RW map failed");
            Assert(VmoStore.Create(picoTask, PageTables.Page4K, 0, out ulong roVmo) == KernelStatus.Ok, "Pico RO VMO create failed");
            Assert(VmoStore.Map(picoTask, 0, roVmo, RoVirt, 0, PageTables.Page4K, MapProt.Read, out _) == KernelStatus.Ok, "Pico RO map failed");

            Assert(PicoTrap.ValidateRegistration(nativeTask->Flags, nativeTask->Pml4Physical, HandlerVirt, TrapFrameVirt) == KernelStatus.AccessDenied, "Non-Pico task must fail registration with AccessDenied");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, 0UL, TrapFrameVirt) == KernelStatus.InvalidArgument, "Null handler RIP must fail");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, 0x0000_8000_0000_0000UL, TrapFrameVirt) == KernelStatus.InvalidArgument, "Non-canonical handler RIP must fail");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, 0xFFFF_8000_0010_1000UL, TrapFrameVirt) == KernelStatus.InvalidArgument, "Kernel higher-half handler RIP must fail");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, 0x0000_7FFF_FFFF_0000UL, TrapFrameVirt) == KernelStatus.InvalidArgument, "Trampoline handler RIP must fail");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, TrapFrameVirt, TrapFrameVirt) == KernelStatus.InvalidArgument, "RW non-executable handler RIP must fail");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, HandlerVirt, 0x0000_8000_0000_0000UL) == KernelStatus.InvalidArgument, "Non-canonical trapFrameVaddr must fail");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, HandlerVirt, 0xFFFF_8000_0020_0000UL) == KernelStatus.InvalidArgument, "Kernel higher-half trapFrameVaddr must fail");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, HandlerVirt, RoVirt) == KernelStatus.InvalidArgument, "Read-only trapFrameVaddr must fail");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, HandlerVirt, TrapFrameVirt + 3UL) == KernelStatus.InvalidArgument, "Unaligned trapFrameVaddr must fail");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, HandlerVirt, TrapFrameVirt + 0xFA0UL) == KernelStatus.InvalidArgument, "Page-crossing trapFrameVaddr must fail");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, HandlerVirt, TrapFrameVirt) == KernelStatus.Ok, "Valid Pico registration must succeed");

            Assert(PageTables.TryLookupUserPte(picoTask->Pml4Physical, TrapFrameVirt, out ulong tfPte), "Lookup trap-frame PTE failed");
            PicoTrapFrame* tf = (PicoTrapFrame*)KernelPlatform.PhysToVirt(tfPte & PageTables.AddrMask);
            ulong handlerTop = HandlerStackVirt + (4UL * PageTables.Page4K);
            tf->HandlerRsp = handlerTop;
            tf->ActiveFlag = 0u;
            tf->TrapCount = 0u;

            SyscallFrame sf = default;
            sf.CallId = 231UL;
            sf.Arg0 = 0x1001UL;
            sf.Arg1 = 0x1002UL;
            sf.Arg2 = 0x1003UL;
            sf.Arg3 = 0x1004UL;
            sf.Arg4 = 0x1005UL;
            sf.Arg5 = 0x1006UL;
            sf.Rbx = 0x2001UL;
            sf.Rbp = 0x2002UL;
            sf.R12 = 0x2003UL;
            sf.R13 = 0x2004UL;
            sf.R14 = 0x2005UL;
            sf.R15 = 0x2006UL;
            sf.UserRip = 0x0000_0000_0040_2042UL;
            sf.UserRsp = 0xDEAD_BEEF_CAFE_0000UL;
            sf.UserRflags = 0x0000_7500UL;

            Assert(PicoTrap.TryReflectSyscall(picoTask->Flags, picoTask->Pml4Physical, HandlerVirt, TrapFrameVirt, &sf) == KernelStatus.Ok, "PicoTrap.TryReflectSyscall failed on valid registration");
            Assert(sf.UserRip == HandlerVirt && sf.UserRsp == handlerTop && sf.UserRflags == PicoTrap.InitialUserRflags, "Reflected SyscallFrame target RIP/RSP/RFLAGS mismatch");
            Assert((ulong)sf.ReturnStatus == TrapFrameVirt && sf.OutValue0 == 231UL && sf.OutValue1 == 0x0000_0000_0040_2042UL, "Reflected SyscallFrame outputs mismatch");
            Assert(tf->Rax == 231UL && tf->Rdi == 0x1001UL && tf->Rsi == 0x1002UL && tf->Rdx == 0x1003UL && tf->R10 == 0x1004UL && tf->R8 == 0x1005UL && tf->R9 == 0x1006UL, "Reflected guest arg GPRs mismatch");
            Assert(tf->Rbx == 0x2001UL && tf->Rbp == 0x2002UL && tf->R12 == 0x2003UL && tf->R13 == 0x2004UL && tf->R14 == 0x2005UL && tf->R15 == 0x2006UL, "Reflected guest callee-saved GPRs mismatch");
            Assert(tf->GuestRip == 0x0000_0000_0040_2042UL && tf->GuestRsp == 0xDEAD_BEEF_CAFE_0000UL, "Reflected GuestRip or non-canonical GuestRsp mismatch");
            Assert((tf->GuestRflags & 0x7500UL) == 0x0400UL && (tf->GuestRflags & 0x202UL) == 0x202UL, "Reflected GuestRflags sanitization failed");
            Assert(tf->ActiveFlag == 1u && tf->TrapCount == 1u, "ActiveFlag or TrapCount not updated");

            Assert(PicoTrap.TryReflectSyscall(picoTask->Flags, picoTask->Pml4Physical, HandlerVirt, TrapFrameVirt, &sf) == KernelStatus.InvalidSyscallOrigin, "Re-entrant reflection while ActiveFlag=1 must fail");

            tf->ActiveFlag = 0u;
            tf->HandlerRsp = 0xFFFF_8000_0010_0000UL;
            Assert(PicoTrap.TryReflectSyscall(picoTask->Flags, picoTask->Pml4Physical, HandlerVirt, TrapFrameVirt, &sf) == KernelStatus.InvalidArgument, "Non-canonical/kernel HandlerRsp must fail with InvalidArgument");

            Assert(VmoStore.Create(ownerTask, PageTables.Page4K, 0, out ulong rootRevVmo) == KernelStatus.Ok, "Owner revocable VMO create failed");
            Assert(VmoStore.Grant(ownerTask, rootRevVmo, RightsMask.Read | RightsMask.Write | RightsMask.Map, out ulong derivedRevVmo) == KernelStatus.Ok, "Derived revocable VMO grant failed");
            Assert(TaskManager.TryInsertHandle(ownerTask, ObjectKind.Task, RightsMask.Map, picoTask->TaskId, 0, out ulong picoMapCap, out _), "Insert picoTask map cap failed");
            Assert(VmoStore.Map(ownerTask, picoMapCap, derivedRevVmo, RevokeFrameVirt, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Map revocable trap-frame failed");
            Assert(PicoTrap.ValidateRegistration(picoTask->Flags, picoTask->Pml4Physical, HandlerVirt, RevokeFrameVirt) == KernelStatus.Ok, "Registration on derived trap-frame failed");
            Assert(VmoStore.Revoke(ownerTask, rootRevVmo) == KernelStatus.Ok, "Revoke derived trap-frame VMO failed");
            Assert(PicoTrap.TryReflectSyscall(picoTask->Flags, picoTask->Pml4Physical, HandlerVirt, RevokeFrameVirt, &sf) == KernelStatus.Revoked, "Reflection after trap-frame VMO revoke must return Revoked");

            TaskManager.DestroyHostTask(picoTask);
            TaskManager.DestroyHostTask(ownerTask);
            TaskManager.DestroyHostTask(nativeTask);

            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed, $"Suite 13 final audit failed: delta={finalAudit.FrameAccountingDelta} handles={finalAudit.HandleIntegrityViolations}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Suite 13 leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Suite 14: verifies ACPI MCFG/DMAR/IVRS parsers, PCIe ECAM/MSI-X, IommuRequired fail-closed, VT-d/AMD-Vi SLPTs, Calls 12..14, IrqEvent WaitSetWait, and synchronous DMA teardown.</summary>
        private static void TestIommuAndPcieGrants()
        {
            ResetKernelWorld();
            Assert(KernelAudit.VerifyStorageLayouts(), "Storage layout verification failed in Suite 14");

            BootConfig cfg = BootOptions.CreateDefault();
            byte[] cfgBytes = Encoding.ASCII.GetBytes("root=KERNCHK profile=iommu-dma seed=0x55AA112233445566");
            fixed (byte* cfgPtr = cfgBytes)
            {
                Assert(BootOptions.ParseAscii(cfgPtr, cfgBytes.Length, BootConfigSource.BootCfgFile, ref cfg), "BootOptions iommu-dma parse failed");
            }
            Assert(cfg.RootImageTag == 0x004B_4843_4E52_454BUL && cfg.Profile == 6u && cfg.Seed == 0x55AA112233445566UL, "BootOptions iommu-dma mismatch");

            AcpiIommu.Reset();
            byte[] mcfg = new byte[60];
            mcfg[0] = (byte)'M'; mcfg[1] = (byte)'C'; mcfg[2] = (byte)'F'; mcfg[3] = (byte)'G';
            BitConverter.TryWriteBytes(mcfg.AsSpan(4, 4), (uint)mcfg.Length);
            BitConverter.TryWriteBytes(mcfg.AsSpan(44, 8), 0xB000_0000UL);
            BitConverter.TryWriteBytes(mcfg.AsSpan(52, 2), (ushort)0);
            mcfg[54] = 0; mcfg[55] = 31;
            FixAcpiChecksum(mcfg);
            fixed (byte* mp = mcfg)
            {
                AcpiIommu.ParseMcfgTable(mp, (uint)mcfg.Length);
            }
            Assert(AcpiIommu.McfgFound && AcpiIommu.McfgSegmentCount == 1u, "MCFG parse failed");
            Assert(AcpiIommu.TryResolveEcamAddress(0, 1, 2, 3, 0x10, out ulong ecamResolved), "ECAM resolve failed");
            Assert(ecamResolved == 0xB000_0000UL + (1UL << 20) + (2UL << 15) + (3UL << 12) + 0x10UL, "Unexpected ECAM address formula");

            byte[] dmar = new byte[48 + 24 + 16];
            dmar[0] = (byte)'D'; dmar[1] = (byte)'M'; dmar[2] = (byte)'A'; dmar[3] = (byte)'R';
            BitConverter.TryWriteBytes(dmar.AsSpan(4, 4), (uint)dmar.Length);
            dmar[36] = 47;
            dmar[37] = 1;
            BitConverter.TryWriteBytes(dmar.AsSpan(48, 2), (ushort)0);
            BitConverter.TryWriteBytes(dmar.AsSpan(50, 2), (ushort)24);
            dmar[52] = 0;
            BitConverter.TryWriteBytes(dmar.AsSpan(54, 2), (ushort)0);
            BitConverter.TryWriteBytes(dmar.AsSpan(56, 8), 0xFED9_0000UL);
            dmar[64] = 1;
            dmar[65] = 8;
            dmar[69] = 0;
            dmar[70] = 4;
            dmar[71] = 0;
            BitConverter.TryWriteBytes(dmar.AsSpan(72, 2), (ushort)0);
            BitConverter.TryWriteBytes(dmar.AsSpan(74, 2), (ushort)16);
            dmar[76] = 1;
            BitConverter.TryWriteBytes(dmar.AsSpan(78, 2), (ushort)0);
            BitConverter.TryWriteBytes(dmar.AsSpan(80, 8), 0xFED9_1000UL);
            FixAcpiChecksum(dmar);
            fixed (byte* dp = dmar)
            {
                AcpiIommu.ParseDmarTable(dp, (uint)dmar.Length);
            }
            Assert(AcpiIommu.DmarFound && AcpiIommu.DrhdCount == 2u && AcpiIommu.DmarIntrRemapSupported && AcpiIommu.DmarHostAddressWidth == 48, "DMAR metadata mismatch");
            Assert(AcpiIommu.TryMatchDrhdUnit(0, (ushort)((4 << 3) | 0), out byte explicitUnit) && explicitUnit == 0, "Explicit DMAR device scope match failed");
            Assert(AcpiIommu.TryMatchDrhdUnit(0, (ushort)((9 << 3) | 0), out byte fallbackUnit) && fallbackUnit == 1, "INCLUDE_PCI_ALL fallback match failed");

            byte[] ivrs = new byte[48 + 40 + 4 + 4 + 4 + 4];
            ivrs[0] = (byte)'I'; ivrs[1] = (byte)'V'; ivrs[2] = (byte)'R'; ivrs[3] = (byte)'S';
            BitConverter.TryWriteBytes(ivrs.AsSpan(4, 4), (uint)ivrs.Length);
            ivrs[48] = 0x11;
            BitConverter.TryWriteBytes(ivrs.AsSpan(50, 2), (ushort)(40 + 16));
            BitConverter.TryWriteBytes(ivrs.AsSpan(52, 2), (ushort)0x0008);
            BitConverter.TryWriteBytes(ivrs.AsSpan(56, 8), 0xFEB0_0000UL);
            BitConverter.TryWriteBytes(ivrs.AsSpan(72, 8), 0x0000_0000_0000_29D7UL);
            ivrs[88] = 2;
            BitConverter.TryWriteBytes(ivrs.AsSpan(89, 2), (ushort)0x0020);
            ivrs[92] = 3;
            BitConverter.TryWriteBytes(ivrs.AsSpan(93, 2), (ushort)0x0100);
            ivrs[96] = 4;
            BitConverter.TryWriteBytes(ivrs.AsSpan(97, 2), (ushort)0x01FF);
            ivrs[100] = 1;
            FixAcpiChecksum(ivrs);
            fixed (byte* ip = ivrs)
            {
                AcpiIommu.ParseIvrsTable(ip, (uint)ivrs.Length);
            }
            Assert(AcpiIommu.IvrsFound && AcpiIommu.IvhdCount == 1u && AcpiIommu.GetIvhdUnit(0)->IommuBasePhys == 0xFEB0_0000UL && AcpiIommu.GetIvhdUnit(0)->EfrImage == 0x29D7UL, "IVRS IVHD parse mismatch");
            Assert(AcpiIommu.TryMatchIvhdUnit(0, 0x0020, out byte ivhdMatch0) && ivhdMatch0 == 0, "IVHD explicit BDF scope match failed");
            Assert(AcpiIommu.TryMatchIvhdUnit(0, 0x0140, out byte ivhdMatch1) && ivhdMatch1 == 0, "IVHD range BDF scope match failed");
            Assert(AcpiIommu.TryMatchIvhdUnit(0, 0x0500, out byte ivhdMatch2) && ivhdMatch2 == 0, "IVHD IncludeAll fallback match failed");

            ulong baseline = PhysicalAllocator.FreeFrameCount;
            const ulong synthBarPhys = 0x0008_0000UL;

            DeviceDescriptor desc = default;
            desc.Segment = 0;
            desc.Bdf = (ushort)((4 << 3) | 0);
            desc.VendorDeviceId = 0x0010_1B36u;
            desc.ClassRev = 0x0108_0202u;
            desc.UnitIndex = 0;
            desc.MsixCapOffset = 0x80;
            desc.MsixTableBir = 0;
            desc.MsixPbaBir = 0;
            desc.MsixTableCount = 4;
            desc.MsixTableOffset = 0x2000;
            desc.MsixPbaOffset = 0x3000;
            desc.BarBasePhys[0] = synthBarPhys;
            desc.BarByteSize[0] = 4UL * PageTables.Page4K;

            Assert(!PciConfig.DoesPageOverlapMsix(in desc, 0u, 0x0000UL), "BAR0 page 0 must not overlap MSI-X");
            Assert(!PciConfig.DoesPageOverlapMsix(in desc, 0u, 0x1000UL), "BAR0 page 1 must not overlap MSI-X");
            Assert(PciConfig.DoesPageOverlapMsix(in desc, 0u, 0x2000UL), "BAR0 page 2 must overlap MSI-X Table");
            Assert(PciConfig.DoesPageOverlapMsix(in desc, 0u, 0x3000UL), "BAR0 page 3 must overlap MSI-X PBA");

            uint devId = IommuDomainStore.RegisterDiscoveredDevice(in desc);
            Assert(devId == 1u && IommuDomainStore.FindDeviceByClass(0x01, 0x08, 0x02) == 1u, "RegisterDiscoveredDevice failed");

            TaskControlBlock* drvA = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* drvB = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(drvA != null && drvB != null, "CreateHostTask failed in Suite 14");
            Assert(IommuDomainStore.GrantDeviceToTask(drvA, devId, out ulong devCapA) == KernelStatus.Ok, "GrantDeviceToTask failed");
            Assert(IommuDomainStore.GrantDeviceToTask(drvB, devId, out _) == KernelStatus.Busy, "Second exclusive DeviceCap grant must fail Busy");
            Assert(VmoStore.Create(drvA, 2UL * PageTables.Page4K, 0, out ulong dmaVmo) == KernelStatus.Ok, "DMA VMO create failed");

            Assert(IommuDomainStore.BindVmo(drvA, devCapA, dmaVmo, 0x1_0000_0000UL, DmaRights.ReadWrite) == KernelStatus.IommuRequired, "BindVmo must return IommuRequired when IOMMU inactive");
            Assert(IommuDomainStore.MapMmioBar(drvA, devCapA, 0u, 0x0000_0080_0220_0000UL, out _) == KernelStatus.IommuRequired, "MapMmioBar must return IommuRequired when IOMMU inactive");
            Assert(IommuDomainStore.BindIrqEvent(drvA, devCapA, 0u, out _) == KernelStatus.IommuRequired, "BindIrqEvent must return IommuRequired when IOMMU inactive");

            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true);
            Assert(IommuDomainStore.MapMmioBar(drvA, devCapA, 0u, 0x0000_0080_0220_0000UL, out ulong mappedBar) == KernelStatus.Ok && mappedBar == 0x0000_0080_0220_0000UL, "MapMmioBar failed");
            Assert(PageTables.TryLookupUserPte(drvA->Pml4Physical, mappedBar, out ulong barPte0) && (barPte0 & (PageTables.PtePcd | PageTables.PtePwt | PageTables.PteNx)) == (PageTables.PtePcd | PageTables.PtePwt | PageTables.PteNx), "BAR0 page 0 must be UC+NX");
            Assert(!PageTables.TryLookupUserPte(drvA->Pml4Physical, mappedBar + 0x2000UL, out _), "MSI-X Table page must be excluded from Ring-3 PTEs");
            Assert(!PageTables.TryLookupUserPte(drvA->Pml4Physical, mappedBar + 0x3000UL, out _), "MSI-X PBA page must be excluded from Ring-3 PTEs");

            Assert(VmoStore.Grant(drvA, dmaVmo, RightsMask.Read | RightsMask.Map, out ulong roDerivedVmo) == KernelStatus.Ok, "VmoGrant RO failed");
            Assert(IommuDomainStore.BindVmo(drvA, devCapA, roDerivedVmo, 0x1_0000_0000UL, DmaRights.ReadWrite) == KernelStatus.AccessDenied, "RO VMO must reject DmaRights.Write");
            Assert(IommuDomainStore.BindVmo(drvA, devCapA, roDerivedVmo, 0x1_0000_0000UL, DmaRights.Read) == KernelStatus.Ok, "RO derived VMO DmaRead bind failed");
            Assert(IommuDomainStore.BindVmo(drvA, devCapA, dmaVmo, 0x1_0000_1000UL, DmaRights.ReadWrite) == KernelStatus.Busy, "Overlapping IOVA bind must fail Busy");
            Assert(IommuDomainStore.BindVmo(drvA, devCapA, dmaVmo, 0x2_0000_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "Root VMO DmaReadWrite bind failed");
            Assert(KernelPlatform.LastSyncedPresent && KernelPlatform.LastSyncedDomainId == 1u, "Hardware context sync telemetry mismatch");

            ulong slptRoot = IommuDomainStore.GetDevicePtr(devId)->SlptRootPhys;
            Assert(IommuDomainStore.TryLookupSlptLeaf(slptRoot, 0x1_0000_0000UL, out ulong roLeaf) && (roLeaf & 3UL) == 1UL, "VT-d RO SLPT leaf bits mismatch");
            Assert(IommuDomainStore.TryLookupSlptLeaf(slptRoot, 0x2_0000_0000UL, out ulong rwLeaf) && (rwLeaf & 3UL) == 3UL, "VT-d RW SLPT leaf bits mismatch");

            ulong iotlbBefore = KernelPlatform.IommuIotlbFlushCount;
            Assert(VmoStore.Revoke(drvA, dmaVmo) == KernelStatus.Ok, "VmoStore.Revoke failed");
            Assert(KernelPlatform.IommuIotlbFlushCount > iotlbBefore, "VmoStore.Revoke must flush IOTLB synchronously");
            Assert(!IommuDomainStore.TryLookupSlptLeaf(slptRoot, 0x1_0000_0000UL, out _), "Revoked derived DMA leaf must be unmapped");
            Assert(IommuDomainStore.TryLookupSlptLeaf(slptRoot, 0x2_0000_0000UL, out _), "Root DMA leaf must remain mapped after derived revoke");

            Assert(IommuDomainStore.BindIrqEvent(drvA, devCapA, 0u, out ulong irq0) == KernelStatus.Ok, "BindIrqEvent 0 failed");
            Assert(KernelPlatform.ReadMmioU32(synthBarPhys + 0x2000UL) == 0xFEE0_0010u, "Simulated remappable MSI-X address mismatch");
            Assert(IommuDomainStore.BindIrqEvent(drvA, devCapA, 0u, out _) == KernelStatus.Busy, "Duplicate vector BindIrqEvent must fail Busy");
            TaskManager.TotalWakeupCount = 0;
            ChannelStore.BeginWait(drvA, 10u, 0u, 0UL, irq0, 1u, WaitMode.WaitAny, TicklessPolicy.NoDeadline, 500UL, out _, out _, out bool irqBlocked);
            Assert(irqBlocked, "Unsignaled IrqEvent wait must block");
            IommuDomainStore.SignalIrqEventFromIsr(1u, 501UL);
            Assert(TaskManager.TotalWakeupCount == 1u && TaskManager.LastWokenThreadId == 10u && TaskManager.LastWokenStatus == KernelStatus.Ok, "SignalIrqEventFromIsr must wake blocked WaitSetWait thread");

            Assert(VmoStore.Create(drvA, PageTables.Page4K, 0, out ulong chVmo) == KernelStatus.Ok, "Channel VMO create failed");
            Assert(ChannelStore.CreateCrossTaskChannel(drvA, drvB, chVmo, 16u, out ulong chA, out ulong chB) == KernelStatus.Ok, "Cross-task channel create failed");
            Assert(ChannelStore.TransferHandle(drvA, chA, devCapA, 600UL, out _) == KernelStatus.Busy, "DeviceCap with active bindings must fail HandleTransfer with Busy");

            AuditReport liveAudit = KernelAudit.VerifyAll();
            Assert(liveAudit.Passed && liveAudit.IommuFrames > 0, $"Suite 14 live audit failed: delta={liveAudit.FrameAccountingDelta} handles={liveAudit.HandleIntegrityViolations} iommu={liveAudit.IommuFrames}");

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                Assert(IommuDomainStore.QuarantineFaultingDeviceByBdfLocked(0, desc.Bdf, out uint faultOwner, out _) && faultOwner == drvA->TaskId, "QuarantineFaultingDeviceByBdfLocked failed");
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
            Assert(IommuDomainStore.BindVmo(drvA, devCapA, dmaVmo, 0x3_0000_0000UL, DmaRights.Read) == KernelStatus.Revoked, "Quarantined device must reject BindVmo with Revoked");
            Assert(IommuDomainStore.BindIrqEvent(drvA, devCapA, 1u, out _) == KernelStatus.Revoked, "Quarantined device must reject BindIrqEvent with Revoked");

            TaskManager.DestroyHostTask(drvA);
            Assert(IommuDomainStore.GetDevicePtr(devId)->OwnerTaskId == 0 && IommuDomainStore.GetDevicePtr(devId)->SlptRootPhys == 0, "Task destruction must release DeviceCap and SLPT frames");

            IommuDomainStore.ActivateHardware(IommuBackendKind.AmdVi, slptLevels: 4, agawCode: 2, coherent: true);
            Assert(IommuDomainStore.IsHardwareActive && IommuDomainStore.BackendKind == IommuBackendKind.AmdVi, "AMD-Vi runtime backend activation failed");
            Assert(IommuDomainStore.GrantDeviceToTask(drvB, devId, out ulong devCapB) == KernelStatus.Ok, "Re-grant DeviceCap after teardown failed");
            Assert(VmoStore.Create(drvB, PageTables.Page4K, 0, out ulong amdVmo) == KernelStatus.Ok, "AMD-Vi VMO create failed");
            Assert(IommuDomainStore.BindVmo(drvB, devCapB, amdVmo, 0x1_0000_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "AMD-Vi BindVmo RW failed");
            ulong amdSlptRoot = IommuDomainStore.GetDevicePtr(devId)->SlptRootPhys;
            ulong amdDirEntry = *(ulong*)KernelPlatform.PhysToVirt(amdSlptRoot);
            Assert((amdDirEntry & 1UL) == 1UL && ((amdDirEntry >> 9) & 7UL) == 3UL && (amdDirEntry & (3UL << 61)) == (3UL << 61), "AMD-Vi L4 directory PTE encoding mismatch");
            Assert(IommuDomainStore.TryLookupSlptLeaf(amdSlptRoot, 0x1_0000_0000UL, out ulong amdLeaf) && (amdLeaf & 1UL) == 1UL && ((amdLeaf >> 9) & 7UL) == 0UL && (amdLeaf & (3UL << 61)) == (3UL << 61), "AMD-Vi RW leaf PTE encoding mismatch");

            Assert(IommuDomainStore.BindVmo(drvB, devCapB, amdVmo, 0x1_0000_0000UL, DmaRights.None) == KernelStatus.Ok, "AMD-Vi selective unbind failed");
            IommuDomainStore.ActivateHardware(IommuBackendKind.None, slptLevels: 4, agawCode: 2, coherent: true);
            Assert(!IommuDomainStore.IsHardwareActive && IommuDomainStore.BackendKind == IommuBackendKind.None, "Inactive IOMMU backend must remain fail-closed");
            Assert(IommuDomainStore.BindVmo(drvB, devCapB, amdVmo, 0x1_0000_0000UL, DmaRights.ReadWrite) == KernelStatus.IommuRequired, "Inactive IOMMU BindVmo must fail closed with IommuRequired");

            DeviceDescriptor gpuDesc = default;
            gpuDesc.Segment = 0;
            gpuDesc.Bdf = (ushort)((2 << 3) | 0);
            gpuDesc.VendorDeviceId = 0x5159_1002u;
            gpuDesc.ClassRev = 0x0300_0000u;
            gpuDesc.UnitIndex = 0;
            gpuDesc.BarPrefetchableMask = 0x01;
            gpuDesc.BarBasePhys[0] = synthBarPhys;
            gpuDesc.BarByteSize[0] = 2UL * PageTables.Page4K;
            uint gpuDevId = IommuDomainStore.RegisterDiscoveredDevice(in gpuDesc);
            Assert(gpuDevId == 2u, "Vendor GPU synthetic device registration failed");
            IommuDomainStore.ActivateHardware(IommuBackendKind.AmdVi, slptLevels: 4, agawCode: 2, coherent: true);
            Assert(IommuDomainStore.GrantDeviceToTask(drvB, gpuDevId, out ulong gpuCapB) == KernelStatus.Ok, "Vendor GPU DeviceCap grant failed");
            Assert(IommuDomainStore.MapMmioBar(drvB, gpuCapB, 0u, 0x0000_0080_0300_0000UL, out ulong gpuVramMapped) == KernelStatus.Ok, "Prefetchable VRAM BAR map failed");
            Assert(PageTables.TryLookupUserPte(drvB->Pml4Physical, gpuVramMapped, out ulong vramPte) && (vramPte & (PageTables.PtePat4K | PageTables.PteNx)) == (PageTables.PtePat4K | PageTables.PteNx) && (vramPte & (PageTables.PtePcd | PageTables.PtePwt)) == 0UL, "Prefetchable non-MSI-X BAR must map WC+NX (PAT PA4)");

            TaskManager.DestroyHostTask(drvB);

            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && finalAudit.IommuFrames == 0, $"Suite 14 final audit failed: delta={finalAudit.FrameAccountingDelta} handles={finalAudit.HandleIntegrityViolations} iommu={finalAudit.IommuFrames}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Suite 14 leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");

            TestPciPowerD0BarReassignAndLegacyMsiSelect();
        }

        /// <summary>Verifies PCI-PM D3hot-to-D0 wake, root-bus zero-BAR aperture assignment, and Call 14 LegacyMsiVectorSelect mutual exclusion.</summary>
        private static void TestPciPowerD0BarReassignAndLegacyMsiSelect()
        {
            ResetKernelWorld();
            AcpiIommu.Reset();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            const ulong ecamBasePhys = 0x0010_0000UL;
            for (byte dev = 0; dev < 32; dev++)
            {
                ulong f0 = ecamBasePhys + ((ulong)dev << 15);
                KernelPlatform.WriteMmioU32(f0, 0xFFFF_FFFFu);
            }

            KernelPlatform.SimulatedEcamBasePhys = ecamBasePhys;
            KernelPlatform.SimulatedEcamByteLen = 0x10_0000UL;
            KernelPlatform.SimulatedBarSizeMaskLow = 0xFFFF_F000u;

            ulong lowerEcam = ecamBasePhys + (10UL << 15);
            KernelPlatform.WriteMmioU32(lowerEcam + 0x00u, 0x467D_8086u);
            KernelPlatform.WriteMmioU16(lowerEcam + 0x04u, (ushort)0x0002);
            KernelPlatform.WriteMmioU16(lowerEcam + 0x06u, (ushort)0x0000);
            KernelPlatform.WriteMmioU32(lowerEcam + 0x08u, 0x0880_0001u);
            KernelPlatform.WriteMmioU8(lowerEcam + 0x0Eu, 0x00);
            KernelPlatform.WriteMmioU32(lowerEcam + 0x10u, 0x2400_0004u);
            KernelPlatform.WriteMmioU32(lowerEcam + 0x14u, 0x0000_0061u);

            ulong upperEcam = ecamBasePhys + (21UL << 15);
            KernelPlatform.WriteMmioU32(upperEcam + 0x00u, 0x51E8_8086u);
            KernelPlatform.WriteMmioU16(upperEcam + 0x04u, (ushort)0x0002);
            KernelPlatform.WriteMmioU16(upperEcam + 0x06u, (ushort)0x0000);
            KernelPlatform.WriteMmioU32(upperEcam + 0x08u, 0x0C80_0001u);
            KernelPlatform.WriteMmioU8(upperEcam + 0x0Eu, 0x00);
            KernelPlatform.WriteMmioU32(upperEcam + 0x10u, 0xFEEC_B004u);
            KernelPlatform.WriteMmioU32(upperEcam + 0x14u, 0x0000_007Fu);

            ulong anchorEcam = ecamBasePhys + (22UL << 15);
            KernelPlatform.WriteMmioU32(anchorEcam + 0x00u, 0x51E0_8086u);
            KernelPlatform.WriteMmioU16(anchorEcam + 0x04u, (ushort)0x0002);
            KernelPlatform.WriteMmioU16(anchorEcam + 0x06u, (ushort)0x0000);
            KernelPlatform.WriteMmioU32(anchorEcam + 0x08u, 0x0780_0001u);
            KernelPlatform.WriteMmioU8(anchorEcam + 0x0Eu, 0x00);
            KernelPlatform.WriteMmioU32(anchorEcam + 0x10u, 0xFEEC_A004u);
            KernelPlatform.WriteMmioU32(anchorEcam + 0x14u, 0x0000_007Fu);

            ulong uartEcam = ecamBasePhys + (30UL << 15);
            KernelPlatform.WriteMmioU32(uartEcam + 0x00u, 0x51A8_8086u);
            KernelPlatform.WriteMmioU16(uartEcam + 0x04u, (ushort)0x0000);
            KernelPlatform.WriteMmioU16(uartEcam + 0x06u, (ushort)0x0010);
            KernelPlatform.WriteMmioU32(uartEcam + 0x08u, 0x0780_0001u);
            KernelPlatform.WriteMmioU8(uartEcam + 0x0Eu, 0x00);
            KernelPlatform.WriteMmioU32(uartEcam + 0x10u, 0x0000_0004u);
            KernelPlatform.WriteMmioU32(uartEcam + 0x14u, 0x0000_0000u);
            KernelPlatform.WriteMmioU8(uartEcam + 0x34u, 0x80);
            KernelPlatform.WriteMmioU16(uartEcam + 0x80u, (ushort)0x0001);
            KernelPlatform.WriteMmioU16(uartEcam + 0x84u, (ushort)0x0003);

            byte[] mcfg = new byte[60];
            mcfg[0] = (byte)'M'; mcfg[1] = (byte)'C'; mcfg[2] = (byte)'F'; mcfg[3] = (byte)'G';
            BitConverter.TryWriteBytes(mcfg.AsSpan(4, 4), (uint)mcfg.Length);
            BitConverter.TryWriteBytes(mcfg.AsSpan(44, 8), ecamBasePhys);
            BitConverter.TryWriteBytes(mcfg.AsSpan(52, 2), (ushort)0);
            mcfg[54] = 0; mcfg[55] = 0;
            FixAcpiChecksum(mcfg);
            fixed (byte* mp = mcfg)
            {
                AcpiIommu.ParseMcfgTable(mp, (uint)mcfg.Length);
            }
            baseline = PhysicalAllocator.FreeFrameCount;

            PhysicalAllocator.MaxPhysicalAddress = 0x0000_0080_0000_0000UL;
            uint found = PciConfig.DiscoverEndpoints(maxBusToScan: 0);
            Assert(found == 4u, $"Expected 4 discovered bus-0 endpoints, got {found}");
            Assert((KernelPlatform.ReadMmioU16(uartEcam + 0x84u) & 3u) == 0u, "D3hot endpoint must transition to D0");

            DeviceDescriptor* uartDesc = null;
            for (uint id = 1u; id <= IommuDomainStore.DeviceCount; id++)
            {
                DeviceDescriptor* d = IommuDomainStore.GetDevicePtr(id);
                if (d != null && d->VendorDeviceId == 0x51A8_8086u)
                {
                    uartDesc = d;
                    break;
                }
            }
            Assert(uartDesc != null, "LPSS UART endpoint missing from IommuDomainStore");
            Assert(uartDesc->BarBasePhys[0] == 0x007F_FEEC_9000UL && uartDesc->BarByteSize[0] == PageTables.Page4K, $"Unexpected reassigned BAR0: 0x{uartDesc->BarBasePhys[0]:X16} sz={uartDesc->BarByteSize[0]}");
            Assert(KernelPlatform.ReadMmioU32(uartEcam + 0x10u) == 0xFEEC_9004u && KernelPlatform.ReadMmioU32(uartEcam + 0x14u) == 0x0000_007Fu, "Reassigned 64-bit BAR0 not written to ECAM");

            ulong dualEcam = ecamBasePhys + (20UL << 15);
            KernelPlatform.WriteMmioU16(dualEcam + 0x82u, (ushort)0x8003);
            KernelPlatform.WriteMmioU16(dualEcam + 0x92u, (ushort)0x0080);
            DeviceDescriptor dualDesc = default;
            dualDesc.Segment = 0;
            dualDesc.Bdf = PciConfig.PackBdf(0, 20, 3);
            dualDesc.VendorDeviceId = 0x51F0_8086u;
            dualDesc.ClassRev = 0x0280_0001u;
            dualDesc.EcamPhys = dualEcam;
            dualDesc.UnitIndex = 0;
            dualDesc.MsixCapOffset = 0x80;
            dualDesc.MsixTableBir = 0;
            dualDesc.MsixPbaBir = 0;
            dualDesc.MsixTableCount = 4;
            dualDesc.MsixTableOffset = 0x2000;
            dualDesc.MsixPbaOffset = 0x3000;
            dualDesc.MsiCapOffset = 0x90;
            dualDesc.BarBasePhys[0] = 0x0008_0000UL;
            dualDesc.BarByteSize[0] = 4UL * PageTables.Page4K;

            uint dualDevId = IommuDomainStore.RegisterDiscoveredDevice(in dualDesc);
            Assert(dualDevId != 0u, "Dual MSI/MSI-X device registration failed");

            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true);
            TaskControlBlock* drv = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(drv != null, "CreateHostTask failed in PCI-PM/MSI regression test");
            Assert(IommuDomainStore.GrantDeviceToTask(drv, dualDevId, out ulong dualCap) == KernelStatus.Ok, "GrantDeviceToTask failed for dual MSI/MSI-X device");

            Assert(IommuDomainStore.BindIrqEvent(drv, dualCap, IommuDomainStore.LegacyMsiVectorSelect, out ulong msiIrq) == KernelStatus.Ok, "LegacyMsiVectorSelect BindIrqEvent failed");
            Assert((KernelPlatform.ReadMmioU16(dualEcam + 0x82u) & 0x8000u) == 0u, "LegacyMsiVectorSelect must disable MSI-X Enable");
            Assert((KernelPlatform.ReadMmioU16(dualEcam + 0x92u) & 0x0001u) == 1u, "LegacyMsiVectorSelect must enable PCI MSI");
            Assert(IommuDomainStore.BindIrqEvent(drv, dualCap, 0u, out _) == KernelStatus.Busy, "Concurrent MSI-X bind while PCI MSI active must return Busy");
            Assert(IommuDomainStore.BindIrqEvent(drv, dualCap, IommuDomainStore.LegacyMsiVectorSelect, out _) == KernelStatus.Busy, "Duplicate LegacyMsiVectorSelect bind must return Busy");

            Assert(SyscallContractCore.DispatchDualTargetCall(drv, 3UL, msiIrq, 0UL, 0UL, 0UL, 0UL, 0UL, 100UL, out _, out _) == KernelStatus.Ok, "CapRevoke for LegacyMsiVectorSelect failed");
            Assert((KernelPlatform.ReadMmioU16(dualEcam + 0x92u) & 0x0001u) == 0u, "CapRevoke must disable PCI MSI");
            Assert(IommuDomainStore.BindIrqEvent(drv, dualCap, 0u, out ulong msixIrq) == KernelStatus.Ok, "MSI-X bind after PCI MSI revoke must succeed");
            Assert(IommuDomainStore.BindIrqEvent(drv, dualCap, IommuDomainStore.LegacyMsiVectorSelect, out _) == KernelStatus.Busy, "LegacyMsiVectorSelect bind while MSI-X active must return Busy");
            Assert(SyscallContractCore.DispatchDualTargetCall(drv, 3UL, msixIrq, 0UL, 0UL, 0UL, 0UL, 0UL, 101UL, out _, out _) == KernelStatus.Ok, "CapRevoke for MSI-X failed");

            TaskManager.DestroyHostTask(drv);
            KernelPlatform.SimulatedEcamByteLen = 0UL;
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.IommuFrames == 0, $"PCI-PM/MSI regression audit failed: delta={audit.FrameAccountingDelta} iommu={audit.IommuFrames}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"PCI-PM/MSI regression leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Suite 15: verifies RingVmoGeneration ABA guard, undelivered inbox cleanup, FrozenTaskSnapshot layout, Pico epoch invalidation, and strict MapProt validation.</summary>
        private static void TestFreezeInspectorAndAbiHardening()
        {
            ResetKernelWorld();
            Assert(KernelAudit.VerifyStorageLayouts(), "Suite 15 VerifyStorageLayouts failed");
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            TaskControlBlock* sup = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* peer = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* pico = TaskManager.CreateHostTask(TaskFlags.PicoProcess);
            Assert(sup != null && peer != null && pico != null, "CreateHostTask failed in Suite 15");

            Assert(VmoStore.Create(sup, PageTables.Page4K, 0, out ulong ringVmo) == KernelStatus.Ok, "Suite 15 ringVmo create failed");
            Assert(VmoStore.Map(sup, 0, ringVmo, TestVirtBase, 0, PageTables.Page4K, (MapProt)0x101u, out _) == KernelStatus.InvalidArgument, "Upper-bit MapProt must fail InvalidArgument");
            Assert(ChannelStore.CreateCrossTaskChannel(sup, peer, ringVmo, 16u, out ulong faultEp, out ulong peerEp) == KernelStatus.Ok, "Suite 15 fault channel create failed");

            uint faultEpId = 0;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(ChannelStore.TryGetEndpointIdLocked(sup, faultEp, out faultEpId), "TryGetEndpointIdLocked failed");
                IrqSpinLock.Release(tlk, tTok);
            }

            FrozenRegisterState snapFrame = default;
            snapFrame.Rbx = 0xBA5A1706B0000001UL;
            snapFrame.R12 = 0xBA5A170612000002UL;
            snapFrame.R15 = 0xBA5A170615000005UL;
            snapFrame.Vector = 14UL;
            snapFrame.Rip = 0x0000_0001_4000_1234UL;
            FaultRecord rec = new FaultRecord
            {
                FaultingTask = peer->TaskId,
                FaultKind = 14u,
                FaultRip = snapFrame.Rip,
                FaultAddress = 0x0FF0UL,
                FrozenStateHandle = 0x0003_0000_0001_0001UL
            };
            Assert(ChannelStore.PostFaultRecord(faultEpId, in rec, &snapFrame, 7u, 4u, 100UL), "PostFaultRecord with FrozenTaskSnapshot failed");

            FrozenTaskSnapshot readSnap = default;
            Assert(VmoStore.ReadBytes(sup, ringVmo, ChannelStore.FrozenSnapshotSlotsOffset, (byte*)&readSnap, (ulong)sizeof(FrozenTaskSnapshot)) == KernelStatus.Ok, "Read FrozenTaskSnapshot failed");
            Assert(readSnap.Registers.Rbx == snapFrame.Rbx && readSnap.Registers.R12 == snapFrame.R12 && readSnap.Registers.R15 == snapFrame.R15 && readSnap.Registers.Rip == snapFrame.Rip && readSnap.FrozenStateHandle == rec.FrozenStateHandle && readSnap.FaultingThreadId == 7u && readSnap.FrozenThreadCount == 4u, "FrozenTaskSnapshot payload mismatch");

            Assert(VmoStore.Revoke(sup, ringVmo) == KernelStatus.Ok, "Revoke ringVmo failed");
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                Assert(TaskManager.TryResolveHandleLocked(sup, ringVmo, ObjectKind.Vmo, out CapabilitySlot* rSlot), "Resolve ringVmo slot failed");
                Assert(VmoStore.CloseVmoHandleLocked(sup, rSlot, HandleCodec.GetSlotIndex(ringVmo)) == KernelStatus.Ok, "CloseVmoHandleLocked failed");
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
            Assert(VmoStore.Create(peer, PageTables.Page4K, 0, out ulong victimVmo) == KernelStatus.Ok, "Create victimVmo failed");
            Assert(!ChannelStore.PostFaultRecord(faultEpId, in rec, 101UL), "PostFaultRecord must reject stale RingVmoGeneration after VMO slot reuse");
            ulong victimWord = 0xDEADUL;
            Assert(VmoStore.ReadBytes(peer, victimVmo, ChannelStore.FaultRingSlotsOffset, (byte*)&victimWord, 8UL) == KernelStatus.Ok && victimWord == 0UL, "Stale RingVmoId corrupted recycled victimVmo");

            Assert(VmoStore.Create(peer, PageTables.Page4K, 0, out ulong inboxVmo) == KernelStatus.Ok, "Create inboxVmo failed");
            Assert(VmoStore.Grant(peer, inboxVmo, RightsMask.Read | RightsMask.Transfer, out ulong movedGrant) == KernelStatus.Ok, "Grant inboxVmo failed");
            Assert(ChannelStore.TransferHandle(peer, peerEp, movedGrant, 102UL, out _) == KernelStatus.Ok, "TransferHandle into unread inbox failed");
            TaskManager.InvalidateHandleSlot(sup, HandleCodec.GetSlotIndex(faultEp));
            Assert(KernelAudit.VerifyAll().Passed, "Closing endpoint with unread TransferHandles left orphan handle refs");

            Assert(VmoStore.Create(pico, PageTables.Page4K, 0, out ulong picoRootFrame) == KernelStatus.Ok, "Create picoRootFrame failed");
            Assert(VmoStore.Grant(pico, picoRootFrame, RightsMask.Read | RightsMask.Write | RightsMask.Map, out ulong picoFrameGrant) == KernelStatus.Ok, "Grant picoFrameGrant failed");
            const ulong PicoHandlerVirt = 0x0000_0070_0000_1000UL;
            const ulong PicoFrameVirt = 0x0000_0070_0001_0000UL;
            const ulong PicoStackVirt = 0x0000_0070_0002_0000UL;
            Assert(VmoStore.Create(pico, PageTables.Page4K, 0, out ulong picoCodeVmo) == KernelStatus.Ok, "Create picoCodeVmo failed");
            Assert(VmoStore.Create(pico, PageTables.Page4K, 0, out ulong picoStackVmo) == KernelStatus.Ok, "Create picoStackVmo failed");
            Assert(VmoStore.Map(pico, 0, picoCodeVmo, PicoHandlerVirt, 0, PageTables.Page4K, MapProt.Read | MapProt.Execute, out _) == KernelStatus.Ok, "Map picoCodeVmo failed");
            Assert(VmoStore.Map(pico, 0, picoFrameGrant, PicoFrameVirt, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Map picoFrameGrant failed");
            Assert(VmoStore.Map(pico, 0, picoStackVmo, PicoStackVirt, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Map picoStackVmo failed");

            SyscallFrame sf = default;
            sf.CallId = 0xB00CUL;
            sf.UserRip = PicoHandlerVirt + 0x100UL;
            sf.UserRsp = PicoStackVirt + 0xF00UL;
            sf.UserRflags = 0x202UL;
            ulong cachedEpoch = 0;
            ulong cachedFramePhys = 0;
            ulong cachedStackPage = 0;
            Assert(PicoTrap.TryReflectSyscallCached(TaskFlags.PicoProcess, pico->Pml4Physical, pico->Pml4MutationEpoch, PicoHandlerVirt, PicoFrameVirt, &sf, ref cachedEpoch, ref cachedFramePhys, ref cachedStackPage) == KernelStatus.Ok, "Initial cached Pico reflection failed");
            Assert(cachedEpoch != 0UL && cachedFramePhys != 0UL && cachedStackPage == (PicoStackVirt >> 12), "Pico reflection did not populate cache fields");

            Assert(VmoStore.Revoke(pico, picoRootFrame) == KernelStatus.Ok, "Revoking picoRootFrame failed");
            sf.UserRip = PicoHandlerVirt + 0x100UL;
            sf.UserRsp = PicoStackVirt + 0xF00UL;
            Assert(PicoTrap.TryReflectSyscallCached(TaskFlags.PicoProcess, pico->Pml4Physical, pico->Pml4MutationEpoch, PicoHandlerVirt, PicoFrameVirt, &sf, ref cachedEpoch, ref cachedFramePhys, ref cachedStackPage) == KernelStatus.Revoked, "Revoked trap frame must invalidate Pico PTE cache");
            Assert(sf.ReturnStatus == (long)KernelStatus.Revoked, "Revoked cached Pico reflection must return KernelStatus.Revoked");

            TaskManager.DestroyHostTask(pico);
            TaskManager.DestroyHostTask(peer);
            TaskManager.DestroyHostTask(sup);

            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed, $"Suite 15 final audit failed: delta={finalAudit.FrameAccountingDelta} handles={finalAudit.HandleIntegrityViolations}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Suite 15 leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");

            VerifyDeepChildTaskChainTeardown();
            VerifyConcurrentChannelSignalAndReuseRace();
            VerifyPostFreezeSyscallRejection();
            VerifyIsrFlushTimeoutQuarantine();
        }

        /// <summary>Verifies iterative teardown of a 31-level deep child task chain via one root CapRevoke with zero leaks.</summary>
        private static void VerifyDeepChildTaskChainTeardown()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            TaskControlBlock* root = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(root != null, "Deep chain root task create failed");

            TaskControlBlock* parent = root;
            ulong rootChildHandle = 0UL;
            uint* childIds = stackalloc uint[31];
            for (int depth = 0; depth < 31; depth++)
            {
                KernelStatus st = SyscallContractCore.DispatchDualTargetCall(parent, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, (ulong)(depth + 1), out ulong childH, out _);
                Assert(st == KernelStatus.Ok && childH != 0UL, $"Deep chain TaskCreate failed at depth {depth}: {st}");
                if (depth == 0)
                {
                    rootChildHandle = childH;
                }
                uint cid = 0u;
                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                {
                    SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    Assert(TaskManager.TryResolveHandleLocked(parent, childH, ObjectKind.Task, out CapabilitySlot* s), "Resolve deep child handle failed");
                    cid = s->ObjectId;
                    IrqSpinLock.Release(tlk, tok);
                }
                childIds[depth] = cid;
                parent = TaskManager.GetTaskById(cid);
                Assert(parent != null, $"GetTaskById failed at depth {depth}");
            }

            Assert(VmoStore.Create(parent, PageTables.Page4K, 0, out ulong leafVmo) == KernelStatus.Ok, "Leaf VMO create failed");
            Assert(VmoStore.Map(parent, 0, leafVmo, TestVirtBase, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Leaf VMO map failed");

            KernelStatus revokeSt = SyscallContractCore.DispatchDualTargetCall(root, 3UL, rootChildHandle, 0UL, 0UL, 0UL, 0UL, 0UL, 100UL, out _, out _);
            Assert(revokeSt == KernelStatus.Ok, $"Deep chain root CapRevoke failed: {revokeSt}");
            for (int depth = 0; depth < 31; depth++)
            {
                Assert(TaskManager.GetTaskSlot((int)(childIds[depth] - 1u))->State == TaskState.Free, $"Deep chain task at depth {depth} was not reclaimed");
            }

            TaskManager.DestroyHostTask(root);
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed, $"Deep chain audit failed: delta={audit.FrameAccountingDelta} handles={audit.HandleIntegrityViolations}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Deep chain leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Verifies 8-thread concurrent ChannelStore.Signal and poll versus CapRevoke and cross-task ChannelCreate reuse produces zero cross-task signal injection.</summary>
        private static void VerifyConcurrentChannelSignalAndReuseRace()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            {
                TaskControlBlock* taskA = TaskManager.CreateHostTask(TaskFlags.None);
                TaskControlBlock* taskB = TaskManager.CreateHostTask(TaskFlags.None);
                TaskControlBlock* victim = TaskManager.CreateHostTask(TaskFlags.None);
                Assert(taskA != null && taskB != null && victim != null, "Channel race task create failed");

                Assert(VmoStore.Create(taskA, PageTables.Page4K, 0, out ulong ringA) == KernelStatus.Ok, "ringA create failed");
                Assert(VmoStore.Create(victim, PageTables.Page4K, 0, out ulong ringV) == KernelStatus.Ok, "ringV create failed");

                ulong sharedEpA = 0UL;
                ulong sharedEpB = 0UL;
                long epARef = 0L;
                long epBRef = 0L;
                int stopFlag = 0;
                Exception firstEx = null;
                nint aAddr = (nint)taskA;
                nint bAddr = (nint)taskB;
                nint vAddr = (nint)victim;

                using var startGate = new ManualResetEventSlim(false);
                var threads = new Thread[8];
                for (int w = 0; w < 8; w++)
                {
                    int workerId = w;
                    threads[w] = new Thread(() =>
                    {
                        try
                        {
                            startGate.Wait();
                            TaskControlBlock* tA = (TaskControlBlock*)aAddr;
                            TaskControlBlock* tB = (TaskControlBlock*)bAddr;
                            TaskControlBlock* tV = (TaskControlBlock*)vAddr;

                            if (workerId < 3)
                            {
                                for (int i = 0; i < 4000 && Volatile.Read(ref stopFlag) == 0; i++)
                                {
                                    ulong hA = (ulong)Volatile.Read(ref epARef);
                                    ulong hB = (ulong)Volatile.Read(ref epBRef);
                                    if (hA != 0UL)
                                    {
                                        ChannelStore.Signal(tA, hA, (ulong)i);
                                    }
                                    if (hB != 0UL)
                                    {
                                        ChannelStore.BeginWait(tB, (uint)(workerId + 1), 0u, 0UL, hB, 1u, WaitMode.WaitAny, 0UL, (ulong)i, out _, out _, out _);
                                    }
                                }
                            }
                            else if (workerId < 6)
                            {
                                for (int i = 0; i < 1500 && Volatile.Read(ref stopFlag) == 0; i++)
                                {
                                    if (ChannelStore.CreateCrossTaskChannel(tA, tB, ringA, 16u, out ulong eA, out ulong eB) == KernelStatus.Ok)
                                    {
                                        Volatile.Write(ref epARef, (long)eA);
                                        Volatile.Write(ref epBRef, (long)eB);
                                        Thread.SpinWait(8);
                                        SyscallContractCore.DispatchDualTargetCall(tA, 3UL, eA, 0UL, 0UL, 0UL, 0UL, 0UL, (ulong)i, out _, out _);
                                        SyscallContractCore.DispatchDualTargetCall(tB, 3UL, eB, 0UL, 0UL, 0UL, 0UL, 0UL, (ulong)i, out _, out _);
                                    }
                                }
                            }
                            else
                            {
                                for (int i = 0; i < 1500 && Volatile.Read(ref stopFlag) == 0; i++)
                                {
                                    if (ChannelStore.CreateChannel(tV, ringV, 16u, out ulong vA, out ulong vB) == KernelStatus.Ok)
                                    {
                                        for (int p = 0; p < 16; p++)
                                        {
                                            ChannelStore.BeginWait(tV, (uint)(workerId + 10), 0u, 0UL, vB, 1u, WaitMode.WaitAny, 0UL, (ulong)p, out KernelStatus pollSt, out _, out bool blk);
                                            if (pollSt != KernelStatus.TimedOut || blk)
                                            {
                                                throw new InvalidOperationException($"Cross-task signal injection detected on unsignaled victim channel: status={pollSt} blk={blk}");
                                            }
                                        }
                                        SyscallContractCore.DispatchDualTargetCall(tV, 3UL, vA, 0UL, 0UL, 0UL, 0UL, 0UL, (ulong)i, out _, out _);
                                        SyscallContractCore.DispatchDualTargetCall(tV, 3UL, vB, 0UL, 0UL, 0UL, 0UL, 0UL, (ulong)i, out _, out _);
                                    }
                                }
                            }
                        }
                        catch (Exception ex)
                        {
                            Interlocked.CompareExchange(ref firstEx, ex, null);
                            Volatile.Write(ref stopFlag, 1);
                        }
                    });
                    threads[w].Start();
                }

                startGate.Set();
                for (int w = 0; w < 8; w++)
                {
                    threads[w].Join();
                }

                Assert(firstEx == null, $"Concurrent channel race failed: {firstEx?.Message}");
                _ = sharedEpA;
                _ = sharedEpB;

                TaskManager.DestroyHostTask(victim);
                TaskManager.DestroyHostTask(taskB);
                TaskManager.DestroyHostTask(taskA);
            }

            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed, $"Channel race audit failed: delta={audit.FrameAccountingDelta} handles={audit.HandleIntegrityViolations}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Channel race leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Verifies that frozen tasks fail closed across VMO, channel, wait, task creation, and revocation entry points without blocking.</summary>
        private static void VerifyPostFreezeSyscallRejection()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            TaskControlBlock* frozen = TaskManager.CreateHostTask(TaskFlags.FreezeOnFault);
            Assert(frozen != null, "Post-freeze task create failed");
            Assert(VmoStore.Create(frozen, PageTables.Page4K, 0, out ulong vmo) == KernelStatus.Ok, "Post-freeze VmoCreate failed");
            Assert(ChannelStore.CreateChannel(frozen, vmo, 16u, out ulong epA, out ulong epB) == KernelStatus.Ok, "Post-freeze ChannelCreate failed");

            TaskManager.SimulateFreezeFault(frozen);
            Assert(frozen->State == TaskState.Frozen, "SimulateFreezeFault did not freeze task");

            Assert(VmoStore.Create(frozen, PageTables.Page4K, 0, out ulong badVmo) == KernelStatus.InvalidHandle && badVmo == 0UL, "Frozen VmoStore.Create must return InvalidHandle");
            Assert(VmoStore.Map(frozen, 0, vmo, TestVirtBase, 0, PageTables.Page4K, MapProt.Read, out ulong badMap) == KernelStatus.InvalidHandle && badMap == 0UL, "Frozen VmoStore.Map must return InvalidHandle");
            Assert(VmoStore.Grant(frozen, vmo, RightsMask.Read, out ulong badGrant) == KernelStatus.InvalidHandle && badGrant == 0UL, "Frozen VmoStore.Grant must return InvalidHandle");
            Assert(ChannelStore.CreateChannel(frozen, vmo, 16u, out ulong badA, out ulong badB) == KernelStatus.InvalidHandle && badA == 0UL && badB == 0UL, "Frozen ChannelStore.CreateChannel must return InvalidHandle");
            Assert(ChannelStore.Signal(frozen, epA, 100UL) == KernelStatus.InvalidHandle, "Frozen ChannelStore.Signal must return InvalidHandle");
            Assert(ChannelStore.TransferHandle(frozen, epA, 0UL, 100UL, out ulong badRx) == KernelStatus.InvalidHandle && badRx == 0UL, "Frozen ChannelStore.TransferHandle must return InvalidHandle");

            ChannelStore.BeginWait(frozen, 1u, 0u, 0UL, epB, 1u, WaitMode.WaitAny, TicklessPolicy.NoDeadline, 100UL, out KernelStatus waitSt, out ulong waitIdx, out bool shouldBlock);
            Assert(waitSt == KernelStatus.InvalidHandle && waitIdx == 0UL && !shouldBlock, $"Frozen BeginWait must return InvalidHandle with shouldBlock=false, got {waitSt} blk={shouldBlock}");

            Assert(SyscallContractCore.DispatchDualTargetCall(frozen, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 101UL, out ulong badChild, out _) == KernelStatus.InvalidHandle && badChild == 0UL, "Frozen TaskCreate must return InvalidHandle");
            Assert(SyscallContractCore.DispatchDualTargetCall(frozen, 3UL, vmo, 1UL, 0UL, 0UL, 0UL, 0UL, 102UL, out _, out _) == KernelStatus.InvalidHandle, "Frozen CapRevoke must return InvalidHandle");

            TaskManager.DestroyHostTask(frozen);
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed, $"Post-freeze audit failed: delta={audit.FrameAccountingDelta} handles={audit.HandleIntegrityViolations}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Post-freeze test leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Verifies that QuarantineFaultingDeviceByBdfLocked with isrFlushTimedOut=true permanently quarantines the device, its SLPT frames, and bound DMA VMO frames.</summary>
        private static void VerifyIsrFlushTimeoutQuarantine()
        {
            ResetKernelWorld();
            IommuDomainStore.ResetAllForTests();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true);
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            DeviceDescriptor desc = default;
            desc.Segment = 0;
            desc.Bdf = 0x0078;
            desc.VendorDeviceId = 0x0010_1B36u;
            desc.ClassRev = 0x0108_0202u;
            desc.UnitIndex = 0;
            desc.MsixCapOffset = 0x80;
            desc.MsixTableBir = 0;
            desc.MsixPbaBir = 0;
            desc.MsixTableCount = 4;
            desc.MsixTableOffset = 0x2000;
            desc.MsixPbaOffset = 0x3000;
            desc.BarBasePhys[0] = 0x0016_0000UL;
            desc.BarByteSize[0] = 4UL * PageTables.Page4K;
            uint devId = IommuDomainStore.RegisterDiscoveredDevice(in desc);
            Assert(devId != 0u, "ISR timeout quarantine RegisterDiscoveredDevice failed");

            TaskControlBlock* drv = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(drv != null, "ISR timeout quarantine CreateHostTask failed");
            Assert(IommuDomainStore.GrantDeviceToTask(drv, devId, out ulong devCap) == KernelStatus.Ok, "ISR timeout GrantDeviceToTask failed");
            Assert(VmoStore.Create(drv, 4UL * PageTables.Page4K, 0, out ulong dmaVmo) == KernelStatus.Ok, "ISR timeout VmoCreate failed");
            Assert(IommuDomainStore.BindVmo(drv, devCap, dmaVmo, 0x1_0000_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "ISR timeout BindVmo failed");

            ulong* frames = stackalloc ulong[4];
            ulong slptRoot = IommuDomainStore.GetDevicePtr(devId)->SlptRootPhys;
            Assert(slptRoot != 0UL, "Expected live SLPT root before ISR fault");
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                Assert(TaskManager.TryResolveHandleLocked(drv, dmaVmo, ObjectKind.Vmo, out CapabilitySlot* vSlot), "Resolve dmaVmo failed");
                VmoObject* vObj = VmoStore.GetVmoPtr(vSlot->ObjectId);
                for (uint p = 0; p < 4u; p++)
                {
                    frames[p] = VmoStore.GetBackingFramePhys(vObj, p);
                }
                Assert(IommuDomainStore.QuarantineFaultingDeviceByBdfLocked(0, desc.Bdf, out uint faultOwner, out _, isrFlushTimedOut: true) && faultOwner == drv->TaskId, "QuarantineFaultingDeviceByBdfLocked with isrFlushTimedOut failed");
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }

            Assert(IommuDomainStore.GetDevicePtr(devId)->PermanentlyQuarantined != 0u, "ISR flush timeout must permanently quarantine device");
            Assert(IommuDomainStore.GetDevicePtr(devId)->SlptRootPhys == 0UL, "ISR flush timeout must detach SLPT root");
            Assert(IommuDomainStore.IsFrameQuarantined(slptRoot), "SLPT root frame must be quarantined on ISR flush timeout");

            TaskManager.DestroyHostTask(drv);
            for (int p = 0; p < 4; p++)
            {
                Assert(IommuDomainStore.IsFrameQuarantined(frames[p]), $"Bound DMA VMO frame {p} was freed instead of quarantined after ISR flush timeout");
            }

            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.IommuFrames == IommuDomainStore.QuarantinedHwFrameCount, $"ISR timeout audit failed: delta={audit.FrameAccountingDelta} iommu={audit.IommuFrames}");
            Assert(PhysicalAllocator.FreeFrameCount + IommuDomainStore.QuarantinedHwFrameCount == baseline, "ISR timeout frame conservation mismatch");
            IommuDomainStore.ResetAllForTests();
        }

        /// <summary>Suite 17: verifies 64 MB VMO scaling, 256 handles per task, physical MMIO WC GOP VMO auditing and DMA rejection, and PCIe Class 0x03 4 GB ReBAR + DMAR bridge discovery.</summary>
        private static void TestPlatformScalingAndGopVmo()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "Platform scaling CreateHostTask failed");

            const ulong Size64MB = 64UL * 1024UL * 1024UL;
            Assert(VmoStore.Create(task, Size64MB, 0, out ulong bigVmo) == KernelStatus.Ok, "64 MB VmoCreate failed");
            Assert(VmoStore.Map(task, 0, bigVmo, 0x0000_0090_0000_0000UL, 0, Size64MB, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "64 MB VmoMap failed");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed with live 64 MB VMO");
            Assert(VmoStore.Create(task, ((ulong)VmoStore.MaxPagesPerVmo * PageTables.Page4K) + PageTables.Page4K, 0, out _) == KernelStatus.InvalidArgument, "VMO above 32 GB must fail");

            const ulong FakeGopPhys = 0x0000_0000_FD00_0000UL;
            const ulong FakeGopSize = 4UL * 1024UL * 1024UL;
            Assert(VmoStore.CreatePhysicalMmio(task, FakeGopPhys, FakeGopSize, writeCombining: true, out ulong gopVmo) == KernelStatus.Ok, "CreatePhysicalMmio failed");
            Assert(VmoStore.Map(task, 0, gopVmo, 0x0000_00A0_0000_0000UL, 0, FakeGopSize, MapProt.Read | MapProt.Execute, out _) == KernelStatus.AccessDenied, "Physical MMIO VMO must reject Execute");
            Assert(VmoStore.Map(task, 0, gopVmo, 0x0000_00A0_0000_0000UL, 0, FakeGopSize, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Physical MMIO WC VmoMap failed");
            Assert(PageTables.TryLookupUserPte(task->Pml4Physical, 0x0000_00A0_0000_0000UL, out ulong gopPte), "Missing GOP user PTE");
            Assert((gopPte & PageTables.AddrMask) == FakeGopPhys && (gopPte & PageTables.PtePat4K) != 0 && (gopPte & PageTables.PteNx) != 0, "GOP PTE must map physical base with PAT WC and NX");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed with live physical MMIO GOP VMO");

            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, 4, 2, coherent: true);
            DeviceDescriptor gpuDesc = default;
            gpuDesc.Segment = 0;
            gpuDesc.Bdf = PciConfig.PackBdf(1, 0, 0);
            gpuDesc.VendorDeviceId = 0x1050_1AF4u;
            gpuDesc.ClassRev = 0x0380_0001u;
            gpuDesc.BarBasePhys[0] = 0x0000_0000_FE00_0000UL;
            gpuDesc.BarByteSize[0] = 0x10000UL;
            gpuDesc.BarBasePhys[2] = 0x0000_0010_0000_0000UL;
            gpuDesc.BarByteSize[2] = 4UL * 1024UL * 1024UL * 1024UL;
            gpuDesc.BarPrefetchableMask = 1 << 2;
            uint gpuDevId = IommuDomainStore.RegisterDiscoveredDevice(in gpuDesc);
            ulong gpuCap = 0UL;
            Assert(gpuDevId != 0u && IommuDomainStore.GrantDeviceToTask(task, gpuDevId, out gpuCap) == KernelStatus.Ok, "GPU device grant failed");
            Assert(IommuDomainStore.BindVmo(task, gpuCap, gopVmo, 0x1_0000_0000UL, DmaRights.ReadWrite) == KernelStatus.AccessDenied, "Call 12 must reject physical MMIO VMO");

            ulong[] extraVmos = new ulong[250];
            for (int i = 0; i < extraVmos.Length; i++)
            {
                Assert(VmoStore.Create(task, PageTables.Page4K, 0, out extraVmos[i]) == KernelStatus.Ok, $"Handle slot scaling VmoCreate failed at {i}");
            }
            Assert(task->LiveHandleCount >= 253u, "Task must hold > 250 concurrent capability handles");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed with > 250 concurrent handles");

            TaskManager.DestroyHostTask(task);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Platform scaling teardown leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
            Assert(KernelAudit.VerifyAll().Passed, "Post-teardown platform scaling audit failed");

            AcpiIommu.Reset();
            byte[] mcfg = new byte[44 + 16];
            fixed (byte* mPtr = mcfg)
            {
                *(uint*)(mPtr + 0) = AcpiIommu.McfgSignature;
                *(uint*)(mPtr + 4) = (uint)mcfg.Length;
                *(ulong*)(mPtr + 44) = 0x0020_0000UL;
                *(ushort*)(mPtr + 52) = 0;
                mPtr[54] = 0;
                mPtr[55] = 3;
            }
            FixAcpiChecksum(mcfg);
            fixed (byte* mPtr = mcfg)
            {
                AcpiIommu.ParseMcfgTable(mPtr, (uint)mcfg.Length);
            }
            Assert(AcpiIommu.McfgFound, "Synthetic MCFG parse failed");

            Assert(AcpiIommu.TryResolveEcamAddress(0, 0, 1, 0, 0x18u, out ulong bridgeBusPhys), "Bridge ECAM resolve failed");
            KernelPlatform.WriteMmioU32(bridgeBusPhys, 0x0002_0100u);

            byte[] dmar = new byte[48 + 16 + 8];
            fixed (byte* dPtr = dmar)
            {
                *(uint*)(dPtr + 0) = AcpiIommu.DmarSignature;
                *(uint*)(dPtr + 4) = (uint)dmar.Length;
                dPtr[36] = 38;
                dPtr[37] = AcpiIommu.DmarFlagIntrRemap;
                *(ushort*)(dPtr + 48) = 0;
                *(ushort*)(dPtr + 50) = 24;
                dPtr[52] = 0;
                *(ulong*)(dPtr + 56) = 0xFED9_0000UL;
                dPtr[64] = 2;
                dPtr[65] = 8;
                dPtr[69] = 0;
                dPtr[70] = 1;
                dPtr[71] = 0;
            }
            FixAcpiChecksum(dmar);
            fixed (byte* dPtr = dmar)
            {
                AcpiIommu.ParseDmarTable(dPtr, (uint)dmar.Length);
            }
            Assert(AcpiIommu.DmarFound && AcpiIommu.TryMatchDrhdUnit(0, PciConfig.PackBdf(1, 0, 0), out byte matchedUnit) && matchedUnit == 0, "DMAR bridge scope (type 2) failed to match bus 1 endpoint");
            Assert(!AcpiIommu.TryMatchDrhdUnit(0, PciConfig.PackBdf(3, 0, 0), out _), "DMAR bridge scope must not match bus outside subordinate range");

            IommuDomainStore.ResetAllForTests();
            AcpiIommu.Reset();
        }

        /// <summary>Verifies scaled Ring-0 capacities, per-endpoint waiter refcount fast RingSignal isolation, lock-free earliest-deadline tracking, and bitmap run-queue deduplication.</summary>
        private static void TestKernelScalingAndZeroHitchWaiterFastPath()
        {
            ResetKernelWorld();
            TicklessPolicy.Reset();
            Assert(AcpiMadt.MaxCpus == 1024, "AcpiMadt.MaxCpus must be 1024");
            Assert(TicklessPolicy.MaxCpus == 1024, "TicklessPolicy.MaxCpus must be 1024");
            Assert(TicklessPolicy.QueueCapacity >= 512, "TicklessPolicy.QueueCapacity must be >= 512");
            Assert(TaskManager.MaxTasks >= 64, "TaskManager.MaxTasks must be >= 64");
            Assert(TaskManager.MaxCloseRegistrations >= 512, "TaskManager.MaxCloseRegistrations must be >= 512");
            Assert(TaskManager.MaxHandlesPerTask == 1048576, "TaskManager.MaxHandlesPerTask must be 1,048,576");
            Assert(VmoStore.MaxVmos >= 2048, "VmoStore.MaxVmos must be >= 2048");
            Assert(ChannelStore.MaxChannels >= 256, "ChannelStore.MaxChannels must be >= 256");
            Assert(ChannelStore.MaxEndpoints == ChannelStore.MaxChannels * 2, "ChannelStore.MaxEndpoints must equal 2 * MaxChannels");
            Assert(ChannelStore.MaxWaiters == TicklessPolicy.QueueCapacity && ChannelStore.MaxWaiters >= 512, "ChannelStore.MaxWaiters must match TicklessPolicy.QueueCapacity");

            ulong baseline = PhysicalAllocator.FreeFrameCount;

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "Scaling test task creation failed");
            Assert(VmoStore.Create(task, PageTables.Page4K, 0, out ulong ringVmo) == KernelStatus.Ok, "Ring VMO create failed");
            Assert(ChannelStore.CreateCrossTaskChannel(task, task, ringVmo, 16u, out ulong a0, out ulong a1) == KernelStatus.Ok, "Channel pair A create failed");
            Assert(ChannelStore.CreateCrossTaskChannel(task, task, ringVmo, 16u, out ulong b0, out ulong b1) == KernelStatus.Ok, "Channel pair B create failed");

            ChannelStore.BeginWait(
                task,
                callerThreadId: 1u,
                callerCpuId: 0u,
                waitVmoHandle: 0UL,
                offsetOrInlineHandle: a1,
                count: 1u,
                mode: WaitMode.WaitAny,
                timeoutTscDelta: TicklessPolicy.NoDeadline,
                nowTsc: 1000UL,
                out KernelStatus immSt,
                out _,
                out bool shouldBlock);
            Assert(shouldBlock && immSt == KernelStatus.Ok, "Thread 1 must block on channel A1");
            Assert(ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(2000UL) == TicklessPolicy.NoDeadline, "Infinite wait must leave earliest deadline as NoDeadline");

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                bool fastUnwaited = ChannelStore.TryFastRingSignalLocked(task, b0, out KernelStatus bStatus);
                bool fastWaited = ChannelStore.TryFastRingSignalLocked(task, a0, out _);
                IrqSpinLock.Release(tlk, tok);
                Assert(fastUnwaited && bStatus == KernelStatus.Ok, "TryFastRingSignalLocked must stay on fast path for unwaited peer B1");
                Assert(!fastWaited, "TryFastRingSignalLocked must fall back when peer A1 has an active waiter");
            }

            Assert(ChannelStore.Signal(task, a0, 3000UL) == KernelStatus.Ok, "Channel A0 signal failed");
            Assert(TaskManager.TotalWakeupCount == 1u && TaskManager.LastWokenThreadId == 1u && TaskManager.LastWokenStatus == KernelStatus.Ok, "Thread 1 must wake on A0 signal");

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                bool fastAfterWake = ChannelStore.TryFastRingSignalLocked(task, a0, out KernelStatus aStatus);
                IrqSpinLock.Release(tlk, tok);
                Assert(fastAfterWake && aStatus == KernelStatus.Ok, "TryFastRingSignalLocked must resume fast path once A1 waiter refcount returns to zero");
            }

            ChannelStore.BeginWait(
                task,
                callerThreadId: 2u,
                callerCpuId: 0u,
                waitVmoHandle: 0UL,
                offsetOrInlineHandle: b1,
                count: 1u,
                mode: WaitMode.WaitAny,
                timeoutTscDelta: 0UL,
                nowTsc: 4000UL,
                out KernelStatus pollB,
                out _,
                out bool pollBlock);
            Assert(!pollBlock && pollB == KernelStatus.Ok, "B1 must deliver pending signal set by fast path");

            ChannelStore.BeginWait(
                task,
                callerThreadId: 2u,
                callerCpuId: 0u,
                waitVmoHandle: 0UL,
                offsetOrInlineHandle: b1,
                count: 1u,
                mode: WaitMode.WaitAny,
                timeoutTscDelta: 500UL,
                nowTsc: 10000UL,
                out _,
                out _,
                out bool timedBlock);
            Assert(timedBlock, "Thread 2 must block with finite timeout");
            Assert(ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(10200UL) == 10500UL, "Earliest timed deadline must report 10500 before expiry");
            Assert(TaskManager.TotalWakeupCount == 1u, "Thread 2 must not wake before deadline");
            Assert(ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(10500UL) == TicklessPolicy.NoDeadline, "Earliest deadline must reset to NoDeadline after timer expiry");
            Assert(TaskManager.TotalWakeupCount == 2u && TaskManager.LastWokenThreadId == 2u && TaskManager.LastWokenStatus == KernelStatus.TimedOut, "Thread 2 must wake with TimedOut at deadline");

            TicklessPolicy.Reset();
            Assert(TicklessPolicy.Enqueue(63u, 512u), "Enqueue thread 512 on core 63 failed");
            Assert(!TicklessPolicy.Enqueue(63u, 512u), "QueuedBitmap must reject duplicate thread 512");
            Assert(TicklessPolicy.Enqueue(63u, 257u), "Enqueue thread 257 on core 63 failed");
            Assert(TicklessPolicy.GetRunnableCount(63u) == 2u, "QueuedBitmap must deduplicate thread 512 in O(1)");
            TicklessPolicy.RemoveThreadEverywhere(512u);
            Assert(TicklessPolicy.GetRunnableCount(63u) == 1u, "RemoveThreadEverywhere must purge thread 512 cleanly");
            Assert(TicklessPolicy.TryPopOrSteal(0u, 64u, out uint popped, out _) && popped == 257u, "Work stealing across 64 cores must pop thread 257");
            Assert(TicklessPolicy.GetRunnableCount(63u) == 0u, "Core 63 queue must be empty after steal");

            TaskManager.DestroyHostTask(task);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Scaling test leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
            Assert(KernelAudit.VerifyAll().Passed, "Post-scaling test audit failed");
        }

        /// <summary>Verifies real captured x86_64 ACPI MADT/FADT/MCFG/DMAR parsing, Intel VT-d RMRR SLPT continuity, and AMD-Vi IVRS IVMD unity-mapping parity.</summary>
        private static void TestBareMetalHardwareAcpiAndUnityMappingContinuity()
        {
            ResetKernelWorld();

            byte[] apicBytes = Convert.FromBase64String(
                "QVBJQ9wBAAAF+01TRlQgIE1TRlQgICAgAgAAAE1TRlQhERkgAADg/gEAAAAACAAAAQAAAAAIAQEBAAAAAAgCCAEAAAAACAMJAQAAAAAIBBABAAAAAAgFEgEAAAAACAYUAQAAAAAIBxYBAAAAAAgIGAEAAAAACAkaAQAAAAAIChwBAAAAAAgLHgEAAAAACAz/AAAAAAAIDf8AAAAAAAgO/wAAAAAACA//AAAAAAAIEP8AAAAAAAgR/wAAAAAACBL/AAAAAAAIE/8AAAAAAAgU/wAAAAAACBX/AAAAAAAIFv8AAAAAAAgX/wAAAAAACBj/AAAAAAAIGf8AAAAAAAga/wAAAAAACBv/AAAAAAAIHP8AAAAAAAgd/wAAAAAACB7/AAAAAAAIH/8AAAAAAQwCAAAAwP4AAAAAAgoAAAIAAAAAAAIKAAkJAAAADQAEBgEFAAEEBgIFAAEEBgMFAAEEBgQFAAEEBgUFAAEEBgYFAAEEBgcFAAEEBggFAAEEBgkFAAEEBgoFAAEEBgsFAAEEBgwFAAEEBg0FAAEEBg4FAAEEBg8FAAEEBhAFAAEEBhEFAAEEBhIFAAEEBhMFAAEEBhQFAAEEBhUFAAEEBhYFAAEEBhcFAAEEBgAFAAE=");
            byte[] dmarBytes = Convert.FromBase64String(
                "RE1BUqAAAAAB4klOVEVMIEVESzIgICAgAgAAACAgICATAAABJgUAAAAAAAAAAAAAAAAYAAAAAAAAANn+AAAAAAEIAAAAAAIAAAAYAAAAAAAAINn+AAAAAAEIAAAAAAUAAAAgAAEAAAAAENn+AAAAAAMIAAACAB4HBAgAAAAAHgYBACAAAAAAAAAAAEQAAAAA//8/SAAAAAABCAAAAAACAA==");
            byte[] mcfgBytes = Convert.FromBase64String(
                "TUNGRzwAAAABDE1TRlQgIE1TRlQgICAgAgAAAE1TRlQhERkgAAAAAAAAAAAAAADAAAAAAAAAAP8AAAAA");
            byte[] facpBytes = Convert.FromBase64String(
                "RkFDUBQBAAAGe01TRlQgIE1TRlQgICAgAgAAAE1TRlQhERkgALC0PQDguz0ACAkAsgAAAPDxAAAAGAAAAAAAAAQYAAAAAAAAUBgAAAgYAABgGAAAAAAAAAQCAQQgAAAAZQDpAwAAAAABAw0AMgEAAPXEIAABCAAB+QwAAAAAAAAGAAADAAAAAAAAAAAA4Ls9AAAAAAEgAAIAGAAAAAAAAAEAAAAAAAAAAAAAAAEQAAIEGAAAAAAAAAEAAAAAAAAAAAAAAAEIAABQGAAAAAAAAAEgAAMIGAAAAAAAAAEAAAFgGAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");

            const ulong RsdpPhys = 0x0010_0000UL;
            const ulong XsdtPhys = 0x0010_1000UL;
            const ulong ApicPhys = 0x0010_2000UL;
            const ulong FacpPhys = 0x0010_3000UL;
            const ulong McfgPhys = 0x0010_4000UL;
            const ulong DmarPhys = 0x0010_5000UL;

            byte* rsdp = (byte*)KernelPlatform.PhysToVirt(RsdpPhys);
            byte* xsdt = (byte*)KernelPlatform.PhysToVirt(XsdtPhys);
            byte* apicDst = (byte*)KernelPlatform.PhysToVirt(ApicPhys);
            byte* facpDst = (byte*)KernelPlatform.PhysToVirt(FacpPhys);
            byte* mcfgDst = (byte*)KernelPlatform.PhysToVirt(McfgPhys);
            byte* dmarDst = (byte*)KernelPlatform.PhysToVirt(DmarPhys);

            for (int i = 0; i < apicBytes.Length; i++) apicDst[i] = apicBytes[i];
            for (int i = 0; i < facpBytes.Length; i++) facpDst[i] = facpBytes[i];
            for (int i = 0; i < mcfgBytes.Length; i++) mcfgDst[i] = mcfgBytes[i];
            for (int i = 0; i < dmarBytes.Length; i++) dmarDst[i] = dmarBytes[i];

            uint xsdtLen = 36u + 32u;
            *(uint*)(xsdt + 0) = AcpiMadt.XsdtSignature;
            *(uint*)(xsdt + 4) = xsdtLen;
            xsdt[8] = 1;
            *(ulong*)(xsdt + 36) = ApicPhys;
            *(ulong*)(xsdt + 44) = FacpPhys;
            *(ulong*)(xsdt + 52) = McfgPhys;
            *(ulong*)(xsdt + 60) = DmarPhys;
            SetAcpiChecksum(xsdt, xsdtLen, 9u);

            *(ulong*)(rsdp + 0) = AcpiMadt.RsdpSignature;
            rsdp[15] = 2;
            *(uint*)(rsdp + 20) = 36u;
            *(ulong*)(rsdp + 24) = XsdtPhys;
            SetAcpiChecksum(rsdp, 20u, 8u);
            SetAcpiChecksum(rsdp, 36u, 32u);

            Assert(AcpiMadt.ParseFromRsdp(RsdpPhys, 0u), "AcpiMadt.ParseFromRsdp failed on captured bare-metal tables");
            Assert(AcpiMadt.DiscoveredCpuCount == 12u, $"Expected 12 logical CPUs, got {AcpiMadt.DiscoveredCpuCount}");
            Assert(AcpiMadt.LocalApicPhysAddr == 0xFEE0_0000UL, "Unexpected LAPIC base address");
            uint[] expectedApics = new uint[] { 0u, 1u, 8u, 9u, 16u, 18u, 20u, 22u, 24u, 26u, 28u, 30u };
            for (uint c = 0; c < (uint)expectedApics.Length; c++)
            {
                Assert(AcpiMadt.GetApicId(c) == expectedApics[c], $"Unexpected APIC ID at index {c}: got {AcpiMadt.GetApicId(c)}");
            }
            Assert(AcpiMadt.PmTimerPort == 0x1808u && !AcpiMadt.PmTimerIs32Bit, "Expected 24-bit PM Timer at 0x1808");

            Assert(AcpiIommu.ParseFromRsdp(RsdpPhys), "AcpiIommu.ParseFromRsdp failed on captured bare-metal tables");
            Assert(AcpiIommu.McfgFound && AcpiIommu.McfgSegmentCount == 1u, "Expected single MCFG segment");
            McfgSegmentEntry* seg0 = AcpiIommu.GetMcfgSegment(0u);
            Assert(seg0->EcamBasePhys == 0xC000_0000UL && seg0->StartBus == 0 && seg0->EndBus == 255, "Unexpected MCFG ECAM geometry");

            Assert(AcpiIommu.DmarFound && AcpiIommu.DmarHostAddressWidth == 39 && AcpiIommu.DmarIntrRemapSupported, "Unexpected DMAR header properties");
            Assert(AcpiIommu.DrhdCount == 3u, $"Expected 3 DRHD units, got {AcpiIommu.DrhdCount}");
            Assert(AcpiIommu.GetDrhdUnit(0u)->RegisterBasePhys == 0xFED9_0000UL, "Unexpected DRHD 0 register base");
            Assert(AcpiIommu.GetDrhdUnit(1u)->RegisterBasePhys == 0xFED9_2000UL, "Unexpected DRHD 1 register base");
            Assert(AcpiIommu.GetDrhdUnit(2u)->RegisterBasePhys == 0xFED9_1000UL, "Unexpected DRHD 2 register base");

            ushort igpuBdf = PciConfig.PackBdf(0, 2, 0);
            ushort ipuBdf = PciConfig.PackBdf(0, 5, 0);
            ushort nvmeBdf = PciConfig.PackBdf(1, 0, 0);
            ushort xhciBdf = PciConfig.PackBdf(0, 13, 0);
            Assert(AcpiIommu.TryMatchDrhdUnit(0, igpuBdf, out byte uGfx) && uGfx == 0, "00:02.0 must map to DRHD 0");
            Assert(AcpiIommu.TryMatchDrhdUnit(0, ipuBdf, out byte uIpu) && uIpu == 1, "00:05.0 must map to DRHD 1");
            Assert(AcpiIommu.TryMatchDrhdUnit(0, nvmeBdf, out byte uNvme) && uNvme == 2, "01:00.0 must map to INCLUDE_ALL DRHD 2");
            Assert(AcpiIommu.TryMatchDrhdUnit(0, xhciBdf, out byte uXhci) && uXhci == 2, "00:0D.0 must map to INCLUDE_ALL DRHD 2");

            Assert(AcpiIommu.RmrrRegionCount == 1u, $"Expected 1 DMAR RMRR region, got {AcpiIommu.RmrrRegionCount}");
            DmarRmrrRegion* r0 = AcpiIommu.GetRmrrRegion(0u);
            Assert(r0->BasePhys == 0x4400_0000UL && r0->LimitPhys == 0x483F_FFFFUL, "Unexpected RMRR physical range");
            Assert(AcpiIommu.HasRmrrForBdf(0, igpuBdf), "00:02.0 must match RMRR");
            Assert(!AcpiIommu.HasRmrrForBdf(0, nvmeBdf), "01:00.0 must not match 00:02.0 RMRR");

            ResetKernelWorld();
            AcpiIommu.Reset();
            byte[] synthDmar = new byte[48 + 16 + 32];
            fixed (byte* dPtr = synthDmar)
            {
                *(uint*)(dPtr + 0) = AcpiIommu.DmarSignature;
                *(uint*)(dPtr + 4) = (uint)synthDmar.Length;
                dPtr[36] = 38;
                dPtr[37] = AcpiIommu.DmarFlagIntrRemap;
                *(ushort*)(dPtr + 48) = 0;
                *(ushort*)(dPtr + 50) = 16;
                dPtr[52] = 1;
                *(ulong*)(dPtr + 56) = 0xFED9_1000UL;
                *(ushort*)(dPtr + 64) = 1;
                *(ushort*)(dPtr + 66) = 32;
                *(ushort*)(dPtr + 70) = 0;
                *(ulong*)(dPtr + 72) = 0x4400_0000UL;
                *(ulong*)(dPtr + 80) = 0x4400_3FFFUL;
                dPtr[88] = 1;
                dPtr[89] = 8;
                dPtr[93] = 0;
                dPtr[94] = 2;
                dPtr[95] = 0;
            }
            FixAcpiChecksum(synthDmar);
            fixed (byte* dPtr = synthDmar)
            {
                AcpiIommu.ParseDmarTable(dPtr, (uint)synthDmar.Length);
            }
            Assert(AcpiIommu.RmrrRegionCount == 1u && AcpiIommu.HasRmrrForBdf(0, igpuBdf), "Synthetic RMRR parse failed");

            DeviceDescriptor gfxDesc = default;
            gfxDesc.Active = 1;
            gfxDesc.Segment = 0;
            gfxDesc.Bdf = igpuBdf;
            gfxDesc.VendorDeviceId = 0x46A8_8086u;
            gfxDesc.ClassRev = 0x0300_0000u;
            gfxDesc.HasRmrr = 1;
            uint gfxDevId = IommuDomainStore.RegisterDiscoveredDevice(in gfxDesc);
            Assert(gfxDevId != 0u, "Failed to register synthetic RMRR GPU device");
            DeviceDescriptor* gfxPtr = IommuDomainStore.GetDevicePtr(gfxDevId);
            Assert(IommuDomainStore.TryBuildPermanentRmrrSlpt(gfxPtr, IommuBackendKind.IntelVtd, 4, true, out ulong rmrrRoot) && rmrrRoot != 0UL,
                "TryBuildPermanentRmrrSlpt failed for Intel VT-d");
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, 4, 2, true);
            Assert(KernelAudit.VerifyAll().Passed, "Audit must pass with permanent Intel VT-d RMRR SLPT frames");

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "Failed to create RMRR continuity test task");
            Assert(IommuDomainStore.GrantDeviceToTask(task, gfxDevId, out ulong gfxCap) == KernelStatus.Ok, "Failed to grant RMRR GPU device");
            Assert(VmoStore.Create(task, PageTables.Page4K, 0, out ulong dmaVmo) == KernelStatus.Ok, "Failed to create DMA VMO");
            Assert(IommuDomainStore.BindVmo(task, gfxCap, dmaVmo, 0x4400_1000UL, DmaRights.ReadWrite) == KernelStatus.Busy,
                "BindVmo overlapping RMRR must be rejected with KernelStatus.Busy");
            Assert(IommuDomainStore.BindVmo(task, gfxCap, dmaVmo, 0x1_0000_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok,
                "Non-overlapping BindVmo on RMRR device failed");
            Assert(gfxPtr->SlptRootPhys != 0UL &&
                IommuDomainStore.TryLookupSlptLeaf(gfxPtr->SlptRootPhys, 0x4400_0000UL, out ulong rmrrLeaf) &&
                (rmrrLeaf & PageTables.AddrMask) == 0x4400_0000UL,
                "Active SLPT on RMRR device must retain 1-to-1 RMRR page leaf");
            ulong root4L = IommuDomainStore.ResolveVtdUnitSlptRoot(gfxPtr->SlptRootPhys, 2);
            ulong root3L = IommuDomainStore.ResolveVtdUnitSlptRoot(gfxPtr->SlptRootPhys, 1);
            Assert(root4L == (gfxPtr->SlptRootPhys & PageTables.AddrMask) && root3L != 0UL && root3L != root4L,
                "ResolveVtdUnitSlptRoot must expose PML4 for AW=2 and PDPT PML4[0] for AW=1");
            IommuDomainStore.SlptLevels = 3;
            Assert(IommuDomainStore.TryLookupSlptLeaf(root3L, 0x4400_0000UL, out ulong leaf3Rmrr) &&
                (leaf3Rmrr & PageTables.AddrMask) == 0x4400_0000UL &&
                IommuDomainStore.TryLookupSlptLeaf(root3L, 0x1_0000_0000UL, out ulong leaf3Dma) &&
                (leaf3Dma & 1UL) != 0UL,
                "3-level PDPT root extracted from 4-level SLPT must translate both RMRR and user DMA IOVAs");
            IommuDomainStore.SlptLevels = 4;
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed with active RMRR + DMA VMO SLPT");

            const ulong SimEcamPhys = 0x0010_6000UL;
            byte* simEcam = (byte*)KernelPlatform.PhysToVirt(SimEcamPhys);
            for (int i = 0; i < 256; i++) simEcam[i] = 0;
            *(ushort*)(simEcam + 0x60 + 2) = 0x0001;
            *(ushort*)(simEcam + 0x80 + 2) = 0x4007;
            PciConfig.ArmMsixFunctionMasked(SimEcamPhys, msixCapOffset: 0x80, msiCapOffset: 0x60);
            Assert((*(ushort*)(simEcam + 0x60 + 2) & 0x0001u) == 0u,
                "ArmMsixFunctionMasked must keep legacy MSI disabled");
            Assert((*(ushort*)(simEcam + 0x80 + 2) & 0xC000u) == 0xC000u,
                "ArmMsixFunctionMasked must set both MSI-X Enable and Function Mask before BAR table programming");
            PciConfig.SetMsixState(SimEcamPhys, msixCapOffset: 0x80, msiCapOffset: 0x60, enable: true);
            Assert((*(ushort*)(simEcam + 0x80 + 2) & 0xC000u) == 0x8000u,
                "SetMsixState(enable: true) must leave MSI-X Enable set and Function Mask cleared");

            TaskManager.DestroyHostTask(task);
            Assert(gfxPtr->SlptRootPhys == 0UL && gfxPtr->RmrrSlptRootPhys == rmrrRoot,
                "Teardown must release active SLPT while preserving permanent RMRR fallback root");
            AuditReport intelReport = KernelAudit.VerifyAll();
            Assert(intelReport.Passed && intelReport.FrameAccountingDelta == 0,
                $"Post-teardown RMRR audit failed (delta={intelReport.FrameAccountingDelta})");

            ResetKernelWorld();
            AcpiIommu.Reset();
            ushort amdGpuBdf = PciConfig.PackBdf(6, 0, 0);
            ushort amdNvmeBdf = PciConfig.PackBdf(3, 0, 0);
            byte[] synthIvrs = new byte[48 + 28 + 32];
            fixed (byte* ivPtr = synthIvrs)
            {
                *(uint*)(ivPtr + 0) = AcpiIommu.IvrsSignature;
                *(uint*)(ivPtr + 4) = (uint)synthIvrs.Length;
                *(uint*)(ivPtr + 36) = 0x0020_0040u;
                ivPtr[48] = 0x10;
                *(ushort*)(ivPtr + 50) = 28;
                *(ushort*)(ivPtr + 52) = PciConfig.PackBdf(0, 0, 2);
                *(ulong*)(ivPtr + 56) = 0xFED8_0000UL;
                *(ushort*)(ivPtr + 64) = 0;
                ivPtr[72] = 1;
                ivPtr[76] = 0x21;
                ivPtr[77] = 0x07;
                *(ushort*)(ivPtr + 78) = 32;
                *(ushort*)(ivPtr + 80) = amdGpuBdf;
                *(ulong*)(ivPtr + 92) = 0x7800_0000UL;
                *(ulong*)(ivPtr + 100) = 0x4000UL;
            }
            FixAcpiChecksum(synthIvrs);
            fixed (byte* ivPtr = synthIvrs)
            {
                AcpiIommu.ParseIvrsTable(ivPtr, (uint)synthIvrs.Length);
            }
            Assert(AcpiIommu.IvrsFound && AcpiIommu.IvhdCount == 1u && AcpiIommu.RmrrRegionCount == 1u, "Synthetic IVRS IVMD parse failed");
            Assert(AcpiIommu.HasRmrrForBdf(0, amdGpuBdf) && !AcpiIommu.HasRmrrForBdf(0, amdNvmeBdf), "IVMD type 0x21 scope matching failed");

            DeviceDescriptor amdDesc = default;
            amdDesc.Active = 1;
            amdDesc.Segment = 0;
            amdDesc.Bdf = amdGpuBdf;
            amdDesc.VendorDeviceId = 0x2216_10DEu;
            amdDesc.ClassRev = 0x0300_0000u;
            amdDesc.HasRmrr = 1;
            uint amdDevId = IommuDomainStore.RegisterDiscoveredDevice(in amdDesc);
            DeviceDescriptor* amdPtr = IommuDomainStore.GetDevicePtr(amdDevId);
            Assert(IommuDomainStore.TryBuildPermanentRmrrSlpt(amdPtr, IommuBackendKind.AmdVi, 4, true, out ulong amdUnityRoot) && amdUnityRoot != 0UL,
                "TryBuildPermanentRmrrSlpt failed for AMD-Vi IVMD");
            IommuDomainStore.ActivateHardware(IommuBackendKind.AmdVi, 4, 2, true);
            Assert(IommuDomainStore.TryLookupSlptLeaf(amdUnityRoot, 0x7800_0000UL, out ulong amdLeaf) &&
                (amdLeaf & PageTables.AddrMask) == 0x7800_0000UL &&
                (amdLeaf & (1UL | (1UL << 61) | (1UL << 62))) == (1UL | (1UL << 61) | (1UL << 62)),
                "AMD-Vi permanent IVMD leaf must set PR, IR, and IW bits");
            AuditReport amdReport = KernelAudit.VerifyAll();
            Assert(amdReport.Passed && amdReport.FrameAccountingDelta == 0,
                $"AMD-Vi IVMD audit failed (delta={amdReport.FrameAccountingDelta})");

            IommuDomainStore.ResetAllForTests();
            AcpiIommu.Reset();
        }

        /// <summary>Suite 21: verifies Zircon/NT universal dynamic scaling across 2-level TaskHandleTable, 3-depth radix VMOs, overflow chains, 128-CPU ACPI 1.0 RSDT/MADT, multi-word CpuMask, O(1) TicklessPolicy, and RootEmergencyReserveFrames.</summary>
        private static void TestZirconNtDynamicScaling()
        {
            ResetKernelWorld();
            TicklessPolicy.Reset();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "Suite 21 CreateHostTask failed");
            Assert(VmoStore.Create(task, PageTables.Page4K, 0, out ulong rootVmo) == KernelStatus.Ok, "Suite 21 root VMO failed");

            const int HandleBurst = 1200;
            ulong[] derivedHandles = new ulong[HandleBurst];
            for (int i = 0; i < HandleBurst; i++)
            {
                Assert(
                    VmoStore.Grant(task, rootVmo, RightsMask.Read | RightsMask.Map, out derivedHandles[i]) == KernelStatus.Ok,
                    $"Suite 21 VmoGrant failed at {i}");
            }
            Assert(task->Handles.OwnedPageCount > 2u, $"Expected multi-leaf TaskHandleTable OwnedPageCount > 2, got {task->Handles.OwnedPageCount}");
            AuditReport burstAudit = KernelAudit.VerifyAll();
            Assert(burstAudit.Passed && burstAudit.FrameAccountingDelta == 0UL, $"Suite 21 1200-handle audit failed: delta={burstAudit.FrameAccountingDelta}");

            ulong staleOverflowHandle = derivedHandles[300];
            for (int i = 0; i < HandleBurst; i++)
            {
                Assert(
                    SyscallContractCore.DispatchCapRevoke(task, derivedHandles[i], 1UL, 0UL) == KernelStatus.Ok,
                    $"Suite 21 derived CapRevoke failed at {i}");
            }
            Assert(task->Handles.OwnedPageCount == 1u, $"Empty handle overflow leaves/dirs must reclaim immediately, got OwnedPageCount={task->Handles.OwnedPageCount}");
            Assert(task->Handles.DirFloorGen[0] > 1u, "Empty leaf reclamation must bump DirFloorGen[0] for ABA protection");
            AuditReport reclaimAudit = KernelAudit.VerifyAll();
            Assert(reclaimAudit.Passed && reclaimAudit.FrameAccountingDelta == 0UL, $"Suite 21 handle reclaim audit failed: delta={reclaimAudit.FrameAccountingDelta}");

            ulong[] reExpanded = new ulong[350];
            for (int i = 0; i < reExpanded.Length; i++)
            {
                Assert(
                    VmoStore.Grant(task, rootVmo, RightsMask.Read | RightsMask.Map, out reExpanded[i]) == KernelStatus.Ok,
                    $"Suite 21 re-expand Grant failed at {i}");
            }
            Assert(!TaskManager.TryResolveHandle(task, staleOverflowHandle, ObjectKind.Vmo, out _), "Stale handle from reclaimed overflow leaf must fail ABA FloorGeneration check");
            TaskManager.DestroyHostTask(task);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Suite 21 handle scaling leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");

            TaskControlBlock* vmoTask = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(vmoTask != null, "Suite 21 VMO task failed");
            const ulong Size68MB = 68UL * 1024UL * 1024UL;
            Assert(VmoStore.Create(vmoTask, Size68MB, 0, out ulong depth2Vmo) == KernelStatus.Ok, "68 MB Depth-2 VmoCreate failed");
            ulong p0Val = 0x1122_3344_5566_7788UL;
            ulong pMidVal = 0xAABB_CCDD_EEFF_0011UL;
            ulong pEndVal = 0xCAFE_BABE_DEAD_BEEFUL;
            ulong rdVal = 0UL;
            Assert(VmoStore.WriteBytes(vmoTask, depth2Vmo, 0UL, (byte*)&p0Val, 8UL) == KernelStatus.Ok, "Depth-2 write page 0 failed");
            Assert(VmoStore.WriteBytes(vmoTask, depth2Vmo, 16383UL * PageTables.Page4K, (byte*)&pMidVal, 8UL) == KernelStatus.Ok, "Depth-2 write page 16383 failed");
            Assert(VmoStore.WriteBytes(vmoTask, depth2Vmo, 17407UL * PageTables.Page4K, (byte*)&pEndVal, 8UL) == KernelStatus.Ok, "Depth-2 write page 17407 failed");
            Assert(VmoStore.ReadBytes(vmoTask, depth2Vmo, 0UL, (byte*)&rdVal, 8UL) == KernelStatus.Ok && rdVal == p0Val, "Depth-2 readback page 0 mismatch");
            Assert(VmoStore.ReadBytes(vmoTask, depth2Vmo, 16383UL * PageTables.Page4K, (byte*)&rdVal, 8UL) == KernelStatus.Ok && rdVal == pMidVal, "Depth-2 readback page 16383 mismatch");
            Assert(VmoStore.ReadBytes(vmoTask, depth2Vmo, 17407UL * PageTables.Page4K, (byte*)&rdVal, 8UL) == KernelStatus.Ok && rdVal == pEndVal, "Depth-2 readback page 17407 mismatch");

            const int MapBurst = 40;
            for (int i = 0; i < MapBurst; i++)
            {
                ulong va = TestVirtBase + ((ulong)i * (2UL * PageTables.Page4K));
                Assert(
                    VmoStore.Map(vmoTask, 0, depth2Vmo, va, (ulong)i * PageTables.Page4K, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok,
                    $"Suite 21 overflow mapping {i} failed");
            }
            AuditReport vmoAudit = KernelAudit.VerifyAll();
            Assert(vmoAudit.Passed && vmoAudit.FrameAccountingDelta == 0UL, $"Suite 21 Depth-2 VMO audit failed: delta={vmoAudit.FrameAccountingDelta}");
            for (int i = 0; i < MapBurst; i++)
            {
                ulong va = TestVirtBase + ((ulong)i * (2UL * PageTables.Page4K));
                Assert(
                    VmoStore.Map(vmoTask, 0, depth2Vmo, va, (ulong)i * PageTables.Page4K, PageTables.Page4K, MapProt.None, out _) == KernelStatus.Ok,
                    $"Suite 21 overflow unmap {i} failed");
            }
            TaskManager.DestroyHostTask(vmoTask);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Suite 21 Depth-2 VMO leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");

            ulong acpiPhys = PhysicalAllocator.AllocZeroContiguous4K(2u);
            Assert(acpiPhys != 0UL, "Suite 21 ACPI scratch alloc failed");
            byte* acpiVirt = (byte*)PhysicalAllocator.PhysToVirt(acpiPhys);
            ulong rsdpPhys = acpiPhys;
            ulong rsdtPhys = acpiPhys + 64UL;
            ulong madtPhys = acpiPhys + 256UL;

            *(ulong*)(acpiVirt + 0) = AcpiMadt.RsdpSignature;
            acpiVirt[15] = 0;
            *(uint*)(acpiVirt + 16) = (uint)rsdtPhys;
            byte rsdpSum = 0;
            for (int i = 0; i < 20; i++)
            {
                if (i != 8)
                {
                    rsdpSum = (byte)(rsdpSum + acpiVirt[i]);
                }
            }
            acpiVirt[8] = (byte)(0 - rsdpSum);

            byte* rsdtVirt = acpiVirt + 64;
            *(uint*)(rsdtVirt + 0) = 0x54445352u;
            *(uint*)(rsdtVirt + 4) = 40u;
            rsdtVirt[8] = 1;
            *(uint*)(rsdtVirt + 36) = (uint)madtPhys;
            byte rsdtSum = 0;
            for (int i = 0; i < 40; i++)
            {
                rsdtSum = (byte)(rsdtSum + rsdtVirt[i]);
            }
            rsdtVirt[9] = (byte)(0 - rsdtSum);

            const uint CpuCount128 = 128u;
            uint madtLen = 44u + (CpuCount128 * 16u);
            byte* madtVirt = acpiVirt + 256;
            *(uint*)(madtVirt + 0) = 0x43495041u;
            *(uint*)(madtVirt + 4) = madtLen;
            madtVirt[8] = 3;
            *(uint*)(madtVirt + 36) = 0xFEE0_0000u;
            for (uint c = 0; c < CpuCount128; c++)
            {
                byte* rec = madtVirt + 44 + (c * 16u);
                rec[0] = 9;
                rec[1] = 16;
                *(uint*)(rec + 4) = c * 2u;
                *(uint*)(rec + 8) = 1u;
                *(uint*)(rec + 12) = c;
            }
            byte madtSum = 0;
            for (uint i = 0; i < madtLen; i++)
            {
                madtSum = (byte)(madtSum + madtVirt[i]);
            }
            madtVirt[9] = (byte)(0 - madtSum);

            Assert(AcpiMadt.ParseFromRsdp(rsdpPhys, 0u), "ACPI 1.0 RSDT + 128-CPU MADT parse failed");
            Assert(AcpiMadt.DiscoveredCpuCount == CpuCount128 && AcpiMadt.GetApicId(127u) == 254u, $"Expected 128 CPUs from RSDT/MADT, got {AcpiMadt.DiscoveredCpuCount}");

            CpuMask mask;
            CpuMask.Clear(&mask, CpuMask.WordCount);
            CpuMask.AtomicSet(&mask, 0u);
            CpuMask.AtomicSet(&mask, 63u);
            CpuMask.AtomicSet(&mask, 64u);
            CpuMask.AtomicSet(&mask, 127u);
            CpuMask.AtomicSet(&mask, 1023u);
            Assert(CpuMask.IsAnySet(&mask, CpuMask.WordCount) && CpuMask.Test(&mask, 64u) && CpuMask.Test(&mask, 1023u), "Multi-word CpuMask bit set failed");
            CpuMask.AtomicClear(&mask, 1023u);
            Assert(!CpuMask.Test(&mask, 1023u) && CpuMask.Test(&mask, 127u), "Multi-word CpuMask bit clear failed");

            TicklessPolicy.Reset();
            Assert(TicklessPolicy.Enqueue(95u, 7u), "TicklessPolicy enqueue on core 95 failed");
            Assert(TicklessPolicy.TryPopOrSteal(0u, 128u, out uint stolenTid, out uint remainingOnLocal) && stolenTid == 7u && remainingOnLocal == 0u,
                "TicklessPolicy work-stealing from core 95 to core 0 failed");
            TicklessPolicy.Reset();

            PhysicalAllocator.FreeFrame4K(acpiPhys);
            PhysicalAllocator.FreeFrame4K(acpiPhys + PageTables.Page4K);

            ulong reserve = PhysicalAllocator.RootEmergencyReserveFrames;
            Assert(reserve > 0UL, "RootEmergencyReserveFrames must be non-zero");
            TaskControlBlock* unprivTask = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* rootTask = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(unprivTask != null && rootTask != null, "Suite 21 reserve test tasks failed");
            unprivTask->IsRootTask = 0u;
            rootTask->IsRootTask = 1u;

            ulong[] drained2M = new ulong[64];
            int drained2MCount = 0;
            while (PhysicalAllocator.FreeFrameCount > reserve + 520UL && drained2MCount < drained2M.Length)
            {
                ulong f2m = PhysicalAllocator.AllocZeroFrame2M();
                if (f2m == 0UL)
                {
                    break;
                }
                drained2M[drained2MCount++] = f2m;
            }
            ulong[] drained4K = new ulong[4096];
            int drained4KCount = 0;
            while (PhysicalAllocator.FreeFrameCount > reserve + 1UL && drained4KCount < drained4K.Length)
            {
                ulong f4k = PhysicalAllocator.AllocZeroFrame4K();
                if (f4k == 0UL)
                {
                    break;
                }
                drained4K[drained4KCount++] = f4k;
            }
            Assert(PhysicalAllocator.FreeFrameCount <= reserve + 1UL, $"Failed to drain free frames to reserve+1 (free={PhysicalAllocator.FreeFrameCount}, reserve={reserve})");
            Assert(VmoStore.Create(unprivTask, 2UL * PageTables.Page4K, 0, out _) == KernelStatus.OutOfMemory,
                "Unprivileged VmoCreate must fail with OutOfMemory inside RootEmergencyReserveFrames");
            Assert(VmoStore.Create(rootTask, 2UL * PageTables.Page4K, 0, out ulong rootResVmo) == KernelStatus.Ok && rootResVmo != 0UL,
                "Root task VmoCreate must succeed inside RootEmergencyReserveFrames");

            TaskManager.DestroyHostTask(rootTask);
            TaskManager.DestroyHostTask(unprivTask);
            for (int i = 0; i < drained4KCount; i++)
            {
                PhysicalAllocator.FreeFrame4K(drained4K[i]);
            }
            for (int i = 0; i < drained2MCount; i++)
            {
                for (uint p = 0; p < 512u; p++)
                {
                    PhysicalAllocator.FreeFrame4K(drained2M[i] + ((ulong)p * PageTables.Page4K));
                }
            }

            TestEventPortScalingAndLifecycle();

            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && finalAudit.FrameAccountingDelta == 0UL,
                $"Suite 21 final audit failed: delta={finalAudit.FrameAccountingDelta}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline,
                $"Suite 21 frame conservation mismatch: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Verifies Call 9 Event Port validation, 72-channel multiplexing, initial readiness, transfer, revoke, IRQ, thread exit, overflow, coalescing, and concurrent stress.</summary>
        private static void TestEventPortScalingAndLifecycle()
        {
            ulong baseline = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* owner = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* peerTask = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(owner != null && peerTask != null, "EventPort test task allocation failed");

            Assert(VmoStore.Create(owner, 2UL * PageTables.Page4K, 0, out ulong portRingVmo) == KernelStatus.Ok, "EventPort 8 KB ring VMO create failed");
            Assert(ChannelStore.CreateChannel(owner, portRingVmo, 256u, out ulong portEp, out ulong portWakePeer) == KernelStatus.Ok, "EventPort channel create failed");
            Assert(VmoStore.Create(owner, PageTables.Page4K, 0, out ulong smallVmo) == KernelStatus.Ok, "EventPort small ring VMO create failed");
            Assert(ChannelStore.CreateChannel(owner, smallVmo, 512u, out ulong underEp, out ulong underPeer) == KernelStatus.Ok, "Undersized port channel create failed");
            Assert(ChannelStore.CreateCrossTaskChannel(owner, peerTask, smallVmo, 16u, out ulong chA, out ulong chB) == KernelStatus.Ok, "Test channel create failed");

            Assert(EventPortStore.DispatchPortControl(owner, portEp, portEp, 0UL, WaitMode.PortBind, 1UL, 0UL, 1UL) == KernelStatus.InvalidArgument, "Self-bind must fail InvalidArgument");
            Assert(EventPortStore.DispatchPortControl(owner, underEp, chA, 0UL, WaitMode.PortBind, 2UL, 0UL, 1UL) == KernelStatus.InvalidArgument, "Undersized ring VMO must fail InvalidArgument");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, chA, 0x80UL, WaitMode.PortBind, 3UL, 0UL, 1UL) == KernelStatus.InvalidArgument, "Invalid event mask must fail InvalidArgument");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, chA, 0UL, WaitMode.PortBind, 4UL, 1UL, 1UL) == KernelStatus.InvalidArgument, "Non-zero reserved arg5 must fail InvalidArgument");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, chA, 1UL, WaitMode.PortUnbind, 0UL, 0UL, 1UL) == KernelStatus.InvalidArgument, "PortUnbind with mask must fail InvalidArgument");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, chA, 0UL, WaitMode.PortUnbind, 9UL, 0UL, 1UL) == KernelStatus.InvalidArgument, "PortUnbind with key must fail InvalidArgument");

            uint chAObjId = 0u;
            ulong roPortHandle = 0UL;
            ulong woWatchHandle = 0UL;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(TaskManager.TryResolveHandleLocked(owner, portEp, ObjectKind.Channel, out CapabilitySlot* pSlot), "Resolve portEp failed");
                Assert(TaskManager.TryResolveHandleLocked(owner, chA, ObjectKind.Channel, out CapabilitySlot* wSlot), "Resolve chA failed");
                chAObjId = wSlot->ObjectId;
                Assert(TaskManager.TryInsertHandleLocked(owner, ObjectKind.Channel, RightsMask.Read, pSlot->ObjectId, 1, out roPortHandle, out _), "Insert RO port handle failed");
                Assert(TaskManager.TryInsertHandleLocked(owner, ObjectKind.Channel, RightsMask.Write, chAObjId, 1, out woWatchHandle, out _), "Insert WO watch handle failed");
                IrqSpinLock.Release(tlk, tTok);
            }
            Assert(EventPortStore.DispatchPortControl(owner, roPortHandle, chA, 0UL, WaitMode.PortBind, 1UL, 0UL, 1UL) == KernelStatus.AccessDenied, "RO port endpoint must fail AccessDenied");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, woWatchHandle, 0UL, WaitMode.PortBind, 1UL, 0UL, 1UL) == KernelStatus.AccessDenied, "WO watched handle must fail AccessDenied");
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                TaskManager.ClearSlotForLinearMoveLocked(owner, HandleCodec.GetSlotIndex(roPortHandle));
                TaskManager.ClearSlotForLinearMoveLocked(owner, HandleCodec.GetSlotIndex(woWatchHandle));
                IrqSpinLock.Release(tlk, tTok);
            }

            Assert(EventPortStore.DispatchPortControl(owner, portEp, chA, 0UL, WaitMode.PortBind, 0x1111UL, 0UL, 10UL) == KernelStatus.Ok, "Initial PortBind failed");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, chA, (ulong)PortEvents.Readable, WaitMode.PortBind, 0x2222UL, 0UL, 11UL) == KernelStatus.Ok, "Idempotent rebind failed");
            Assert(ChannelStore.Signal(peerTask, chB, 12UL) == KernelStatus.Ok, "Signal chB after rebind failed");
            Assert(ChannelStore.Signal(peerTask, chB, 13UL) == KernelStatus.Ok, "Duplicate signal chB failed");
            Assert(TryPopEventPortPacket(owner, portEp, out ulong gotKey, out uint gotEv) && gotKey == 0x2222UL && gotEv == (uint)PortEvents.Readable, "Rebound key or coalesced packet mismatch");
            Assert(!TryPopEventPortPacket(owner, portEp, out _, out _), "Duplicate signal must coalesce into a single packet");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, chA, 0UL, WaitMode.PortUnbind, 0UL, 0UL, 14UL) == KernelStatus.Ok, "PortUnbind failed");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, chA, 0UL, WaitMode.PortUnbind, 0UL, 0UL, 15UL) == KernelStatus.Ok, "Idempotent repeat PortUnbind failed");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, 0UL, 0UL, WaitMode.PortUnbind, 0UL, 0UL, 16UL) == KernelStatus.Ok, "Unbind-all failed");
            ChannelStore.BeginWait(owner, 12u, 0u, 0UL, portEp, 1u, WaitMode.WaitAny, 0UL, 17UL, out _, out _, out _);

            const int MuxCount = 72;
            ulong[] muxA = new ulong[MuxCount];
            ulong[] muxB = new ulong[MuxCount];
            for (int i = 0; i < MuxCount; i++)
            {
                Assert(ChannelStore.CreateCrossTaskChannel(owner, peerTask, smallVmo, 16u, out muxA[i], out muxB[i]) == KernelStatus.Ok, $"Mux channel {i} create failed");
                Assert(EventPortStore.DispatchPortControl(owner, portEp, muxA[i], 0UL, WaitMode.PortBind, 0x5000_0000UL | (uint)i, 0UL, 20UL) == KernelStatus.Ok, $"Mux PortBind {i} failed");
            }
            TaskManager.TotalWakeupCount = 0u;
            ChannelStore.BeginWait(owner, 12u, 0u, 0UL, portEp, 1u, WaitMode.WaitAny, TicklessPolicy.NoDeadline, 30UL, out _, out _, out bool portBlocked);
            Assert(portBlocked, "Unsignaled EventPort wait must block");
            for (int i = 0; i < MuxCount; i++)
            {
                Assert(ChannelStore.Signal(peerTask, muxB[i], 31UL + (uint)i) == KernelStatus.Ok, $"Mux signal {i} failed");
            }
            Assert(TaskManager.TotalWakeupCount >= 1u && TaskManager.LastWokenThreadId == 12u && TaskManager.LastWokenStatus == KernelStatus.Ok, "EventPort signal must wake blocked waiter");
            bool[] seen = new bool[MuxCount];
            int drained = 0;
            while (TryPopEventPortPacket(owner, portEp, out ulong k, out uint ev))
            {
                int idx = (int)(k & 0xFFFFUL);
                Assert((k & 0xFFFF_FFFF_FFFF_0000UL) == 0x5000_0000UL && idx >= 0 && idx < MuxCount && !seen[idx] && ev == (uint)PortEvents.Readable, $"Unexpected mux packet key=0x{k:X} ev={ev}");
                seen[idx] = true;
                drained++;
            }
            Assert(drained == MuxCount, $"Expected {MuxCount} distinct mux packets, got {drained}");

            Assert(ChannelStore.CreateCrossTaskChannel(owner, peerTask, smallVmo, 16u, out ulong preSigA, out ulong preSigB) == KernelStatus.Ok, "Pre-signaled channel create failed");
            Assert(ChannelStore.Signal(peerTask, preSigB, 100UL) == KernelStatus.Ok, "Pre-signal failed");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, preSigA, 0UL, WaitMode.PortBind, 0x6001UL, 0UL, 101UL) == KernelStatus.Ok, "Pre-signaled bind failed");
            Assert(TryPopEventPortPacket(owner, portEp, out gotKey, out gotEv) && gotKey == 0x6001UL && gotEv == (uint)PortEvents.Readable, "Pre-signaled immediate Readable packet mismatch");

            Assert(ChannelStore.CreateCrossTaskChannel(owner, peerTask, smallVmo, 16u, out ulong preClsA, out ulong preClsB) == KernelStatus.Ok, "Pre-closed channel create failed");
            Assert(SyscallContractCore.DispatchCapRevoke(peerTask, preClsB, 0UL, 102UL) == KernelStatus.Ok, "Pre-close peer revoke failed");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, preClsA, 0UL, WaitMode.PortBind, 0x6002UL, 0UL, 103UL) == KernelStatus.Ok, "Pre-closed bind failed");
            Assert(TryPopEventPortPacket(owner, portEp, out gotKey, out gotEv) && gotKey == 0x6002UL && gotEv == (uint)PortEvents.PeerClosed, "Pre-closed immediate PeerClosed packet mismatch");

            Assert(ChannelStore.CreateCrossTaskChannel(owner, peerTask, smallVmo, 16u, out ulong mvCarrierA, out ulong mvCarrierB) == KernelStatus.Ok, "Transfer carrier create failed");
            Assert(ChannelStore.CreateCrossTaskChannel(owner, peerTask, smallVmo, 16u, out ulong mvEpA, out ulong mvEpB) == KernelStatus.Ok, "Transferred ep create failed");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, mvEpA, 0UL, WaitMode.PortBind, 0x6010UL, 0UL, 110UL) == KernelStatus.Ok, "Bind mvEpA failed");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, mvCarrierA, 0UL, WaitMode.PortBind, 0x6011UL, 0UL, 110UL) == KernelStatus.Ok, "Bind mvCarrierA failed");
            Assert(ChannelStore.TransferHandle(owner, mvCarrierA, mvEpA, 111UL, out _) == KernelStatus.Ok, "Transfer mvEpA failed");
            Assert(TryPopEventPortPacket(owner, portEp, out gotKey, out gotEv) && gotKey == 0x6010UL && gotEv == (uint)PortEvents.HandleMoved, "Transfer must emit HandleMoved on sender watcher");

            Assert(VmoStore.Create(peerTask, PageTables.Page4K, 0, out ulong peerSmallVmo) == KernelStatus.Ok, "Peer small ring VMO create failed");
            Assert(ChannelStore.CreateCrossTaskChannel(peerTask, owner, peerSmallVmo, 16u, out ulong peerWatchA, out ulong peerWatchB) == KernelStatus.Ok, "Peer watch channel create failed");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, peerWatchB, 0UL, WaitMode.PortBind, 0x6012UL, 0UL, 112UL) == KernelStatus.Ok, "Bind peerWatchB failed");
            Assert(VmoStore.Create(peerTask, PageTables.Page4K, 0, out ulong giftVmo) == KernelStatus.Ok, "Gift VMO create failed");
            Assert(ChannelStore.TransferHandle(peerTask, peerWatchA, giftVmo, 113UL, out _) == KernelStatus.Ok, "Transfer giftVmo failed");
            Assert(TryPopEventPortPacket(owner, portEp, out gotKey, out gotEv) && gotKey == 0x6012UL && gotEv == (uint)PortEvents.Readable, "Transfer must emit Readable on peer watcher");

            Assert(ChannelStore.CreateCrossTaskChannel(owner, peerTask, smallVmo, 16u, out ulong revA, out ulong revB) == KernelStatus.Ok, "Revoke test channel create failed");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, revA, 0UL, WaitMode.PortBind, 0x6020UL, 0UL, 120UL) == KernelStatus.Ok, "Bind revA failed");
            Assert(SyscallContractCore.DispatchCapRevoke(owner, revA, 0UL, 121UL) == KernelStatus.Ok, "Revoke revA failed");
            Assert(TryPopEventPortPacket(owner, portEp, out gotKey, out gotEv) && gotKey == 0x6020UL && gotEv == (uint)PortEvents.Revoked, "Local revoke must emit Revoked");
            Assert(ChannelStore.CreateCrossTaskChannel(owner, peerTask, smallVmo, 16u, out ulong pRevA, out ulong pRevB) == KernelStatus.Ok, "Peer revoke test channel create failed");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, pRevA, 0UL, WaitMode.PortBind, 0x6021UL, 0UL, 122UL) == KernelStatus.Ok, "Bind pRevA failed");
            Assert(SyscallContractCore.DispatchCapRevoke(peerTask, pRevB, 0UL, 123UL) == KernelStatus.Ok, "Revoke pRevB failed");
            Assert(TryPopEventPortPacket(owner, portEp, out gotKey, out gotEv) && gotKey == 0x6021UL && gotEv == (uint)PortEvents.PeerClosed, "Peer revoke must emit PeerClosed");

            IommuDomainStore.ResetAllForTests();
            DeviceDescriptor irqDesc = default;
            irqDesc.Bdf = (ushort)((5 << 3) | 0);
            irqDesc.VendorDeviceId = 0x0010_1B36u;
            irqDesc.ClassRev = 0x0108_0202u;
            irqDesc.MsixCapOffset = 0x80;
            irqDesc.MsixTableBir = 0;
            irqDesc.MsixPbaBir = 0;
            irqDesc.MsixTableCount = 4;
            irqDesc.MsixTableOffset = 0x2000;
            irqDesc.MsixPbaOffset = 0x3000;
            irqDesc.BarBasePhys[0] = 0x0008_0000UL;
            irqDesc.BarByteSize[0] = 4UL * PageTables.Page4K;
            uint irqDevId = IommuDomainStore.RegisterDiscoveredDevice(in irqDesc);
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true);
            Assert(IommuDomainStore.GrantDeviceToTask(owner, irqDevId, out ulong irqDevCap) == KernelStatus.Ok, "IRQ test device grant failed");
            Assert(IommuDomainStore.BindIrqEvent(owner, irqDevCap, 0u, out ulong irq0) == KernelStatus.Ok, "BindIrqEvent 0 failed");
            IommuDomainStore.SignalIrqEventFromIsr(1u, 130UL);
            Assert(EventPortStore.DispatchPortControl(owner, portEp, irq0, 0UL, WaitMode.PortBind, 0x6030UL, 0UL, 131UL) == KernelStatus.Ok, "Pre-signaled IRQ bind failed");
            Assert(TryPopEventPortPacket(owner, portEp, out gotKey, out gotEv) && gotKey == 0x6030UL && gotEv == (uint)PortEvents.Irq, "Pre-signaled IRQ must emit immediate Irq packet");
            IommuDomainStore.SignalIrqEventFromIsr(1u, 132UL);
            Assert(TryPopEventPortPacket(owner, portEp, out gotKey, out gotEv) && gotKey == 0x6030UL && gotEv == (uint)PortEvents.Irq, "ISR fire must emit Irq packet");
            Assert(SyscallContractCore.DispatchCapRevoke(owner, irq0, 0UL, 133UL) == KernelStatus.Ok, "Revoke irq0 failed");
            Assert(TryPopEventPortPacket(owner, portEp, out gotKey, out gotEv) && gotKey == 0x6030UL && gotEv == (uint)PortEvents.PeerClosed, "IRQ close must emit PeerClosed");
            Assert(!EventPortStore.HasIrqBindings(1u), "IRQ close must auto-unbind all watchers");

            TaskManager.HostThreadGenerations[14] = 1u;
            TaskManager.HostThreadGenerations[15] = 1u;
            TaskManager.HostThreadGenerations[16] = 1u;
            TaskManager.HostExitedThreadMask |= 1UL << 14;
            ulong thExited = 0UL;
            ulong thLive = 0UL;
            ulong thClose = 0UL;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(TaskManager.TryInsertHandleLocked(owner, ObjectKind.Thread, RightsMask.Read, 15u, 0, out thExited, out _), "Insert exited thread handle failed");
                Assert(TaskManager.TryInsertHandleLocked(owner, ObjectKind.Thread, RightsMask.Read, 16u, 0, out thLive, out _), "Insert live thread handle failed");
                Assert(TaskManager.TryInsertHandleLocked(owner, ObjectKind.Thread, RightsMask.Read, 17u, 0, out thClose, out _), "Insert close thread handle failed");
                IrqSpinLock.Release(tlk, tTok);
            }
            Assert(EventPortStore.DispatchPortControl(owner, portEp, thExited, 0UL, WaitMode.PortBind, 0x6040UL, 0UL, 140UL) == KernelStatus.Ok, "Exited thread bind failed");
            Assert(TryPopEventPortPacket(owner, portEp, out gotKey, out gotEv) && gotKey == 0x6040UL && gotEv == (uint)PortEvents.ThreadExited, "Already-exited thread must emit immediate ThreadExited");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, thLive, 0UL, WaitMode.PortBind, 0x6041UL, 0UL, 141UL) == KernelStatus.Ok, "Live thread bind failed");
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                EventPortStore.NotifyThreadExitedLocked(16u, 1u);
                IrqSpinLock.Release(tlk, tTok);
            }
            Assert(TryPopEventPortPacket(owner, portEp, out gotKey, out gotEv) && gotKey == 0x6041UL && gotEv == (uint)PortEvents.ThreadExited, "Thread exit notification mismatch");
            Assert(EventPortStore.DispatchPortControl(owner, portEp, thClose, 0UL, WaitMode.PortBind, 0x6042UL, 0UL, 142UL) == KernelStatus.Ok, "Close thread bind failed");
            Assert(SyscallContractCore.DispatchCapRevoke(owner, thClose, 0UL, 143UL) == KernelStatus.Ok, "Revoke thClose failed");
            TaskManager.HostExitedThreadMask &= ~(1UL << 14);
            TaskManager.HostThreadGenerations[14] = 0u;
            TaskManager.HostThreadGenerations[15] = 0u;
            TaskManager.HostThreadGenerations[16] = 0u;

            Assert(VmoStore.Create(owner, PageTables.Page4K, 0, out ulong ovVmo) == KernelStatus.Ok, "Overflow ring VMO create failed");
            Assert(ChannelStore.CreateChannel(owner, ovVmo, 4u, out ulong ovPortEp, out ulong ovPortWake) == KernelStatus.Ok, "Overflow EventPort create failed");
            ulong canary = 0xDEAD_BEEF_CAFE_BABEUL;
            WriteEventPortRingBytes(owner, ovPortEp, 128UL, (byte*)&canary, 8UL);
            ulong[] ovA = new ulong[6];
            ulong[] ovB = new ulong[6];
            for (int i = 0; i < 6; i++)
            {
                Assert(ChannelStore.CreateCrossTaskChannel(owner, peerTask, smallVmo, 16u, out ovA[i], out ovB[i]) == KernelStatus.Ok, $"Overflow channel {i} create failed");
                Assert(EventPortStore.DispatchPortControl(owner, ovPortEp, ovA[i], 0UL, WaitMode.PortBind, 0x7000UL | (uint)i, 0UL, 150UL) == KernelStatus.Ok, $"Overflow bind {i} failed");
                Assert(ChannelStore.Signal(peerTask, ovB[i], 151UL + (uint)i) == KernelStatus.Ok, $"Overflow signal {i} failed");
            }
            Assert(ReadEventPortOverflowCount(owner, ovPortEp) == 2u, "Expected OverflowCount == 2 after 6 events on 4-slot ring");
            ulong canaryAfter = 0UL;
            ReadEventPortRingBytes(owner, ovPortEp, 128UL, (byte*)&canaryAfter, 8UL);
            Assert(canaryAfter == canary, "Overflow ring write corrupted canary past capacity");

            Assert(SyscallContractCore.DispatchCapRevoke(owner, ovPortEp, 0UL, 160UL) == KernelStatus.Ok, "Close overflow port endpoint failed");
            Assert(SyscallContractCore.DispatchCapRevoke(owner, portEp, 0UL, 161UL) == KernelStatus.Ok, "Close main port endpoint failed");

            TaskControlBlock* raceTask = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(raceTask != null, "Race task create failed");
            Assert(VmoStore.Create(raceTask, 2UL * PageTables.Page4K, 0, out ulong raceRing) == KernelStatus.Ok, "Race ring create failed");
            Assert(VmoStore.Create(raceTask, PageTables.Page4K, 0, out ulong raceSmallVmo) == KernelStatus.Ok, "Race channel VMO create failed");
            Assert(ChannelStore.CreateChannel(raceTask, raceRing, 256u, out ulong racePortEp, out _) == KernelStatus.Ok, "Race port create failed");
            Thread[] workers = new Thread[4];
            Exception raceError = null;
            int okOps = 0;
            for (int w = 0; w < workers.Length; w++)
            {
                int workerId = w;
                workers[w] = new Thread(() =>
                {
                    try
                    {
                        for (int iter = 0; iter < 150; iter++)
                        {
                            if (ChannelStore.CreateChannel(raceTask, raceSmallVmo, 16u, out ulong cA, out ulong cB) != KernelStatus.Ok)
                            {
                                continue;
                            }
                            _ = EventPortStore.DispatchPortControl(raceTask, racePortEp, cA, 0UL, WaitMode.PortBind, ((ulong)(uint)workerId << 32) | (uint)iter, 0UL, 200UL + (uint)iter);
                            _ = ChannelStore.Signal(raceTask, cB, 300UL + (uint)iter);
                            if ((iter & 1) == 0)
                            {
                                _ = EventPortStore.DispatchPortControl(raceTask, racePortEp, cA, 0UL, WaitMode.PortUnbind, 0UL, 0UL, 400UL + (uint)iter);
                            }
                            _ = SyscallContractCore.DispatchCapRevoke(raceTask, cA, 0UL, 500UL + (uint)iter);
                            _ = SyscallContractCore.DispatchCapRevoke(raceTask, cB, 0UL, 501UL + (uint)iter);
                            Interlocked.Increment(ref okOps);
                        }
                    }
                    catch (Exception ex)
                    {
                        raceError = ex;
                    }
                });
                workers[w].Start();
            }
            for (int w = 0; w < workers.Length; w++)
            {
                workers[w].Join();
            }
            Assert(raceError == null, $"EventPort concurrent stress threw: {raceError?.Message}");
            Assert(okOps >= 100, $"EventPort concurrent stress executed too few iterations: {okOps}");

            AuditReport epAudit = KernelAudit.VerifyAll();
            Assert(epAudit.Passed && epAudit.FrameAccountingDelta == 0UL && epAudit.HandleIntegrityViolations == 0UL,
                $"EventPort audit failed: delta={epAudit.FrameAccountingDelta} handles={epAudit.HandleIntegrityViolations}");

            TaskManager.DestroyHostTask(raceTask);
            TaskManager.DestroyHostTask(peerTask);
            TaskManager.DestroyHostTask(owner);
            IommuDomainStore.ResetAllForTests();
            Assert(PhysicalAllocator.FreeFrameCount == baseline,
                $"EventPort lifecycle leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Pops one <see cref="EventPortPacket"/> from an Event Port channel endpoint's ring VMO during host tests.</summary>
        /// <param name="task">Task owning <paramref name="portEp"/>.</param>
        /// <param name="portEp">Event Port channel endpoint handle.</param>
        /// <param name="userKey">Receives the packet correlation key.</param>
        /// <param name="events">Receives the packet event flags.</param>
        /// <returns>True when a packet was popped, or false when the ring is empty.</returns>
        private static bool TryPopEventPortPacket(TaskControlBlock* task, ulong portEp, out ulong userKey, out uint events)
        {
            userKey = 0UL;
            events = 0u;
            uint writeSeq = 0u;
            uint readSeq = 0u;
            uint capMask = 0u;
            ReadEventPortRingBytes(task, portEp, 0x00UL, (byte*)&writeSeq, 4UL);
            ReadEventPortRingBytes(task, portEp, 0x04UL, (byte*)&readSeq, 4UL);
            ReadEventPortRingBytes(task, portEp, 0x08UL, (byte*)&capMask, 4UL);
            if (writeSeq == readSeq)
            {
                return false;
            }
            ulong slotOff = EventPortStore.RingHeaderBytes + ((ulong)(readSeq & capMask) * EventPortStore.PacketStride);
            EventPortPacket pkt = default;
            ReadEventPortRingBytes(task, portEp, slotOff, (byte*)&pkt, (ulong)sizeof(EventPortPacket));
            uint nextRead = readSeq + 1u;
            WriteEventPortRingBytes(task, portEp, 0x04UL, (byte*)&nextRead, 4UL);
            userKey = pkt.UserKey;
            events = pkt.Events;
            return true;
        }

        /// <summary>Reads the OverflowCount header word from an Event Port ring VMO during host tests.</summary>
        /// <param name="task">Task owning <paramref name="portEp"/>.</param>
        /// <param name="portEp">Event Port channel endpoint handle.</param>
        /// <returns>Current recorded ring overflow count.</returns>
        private static uint ReadEventPortOverflowCount(TaskControlBlock* task, ulong portEp)
        {
            uint overflow = 0u;
            ReadEventPortRingBytes(task, portEp, 0x0CUL, (byte*)&overflow, 4UL);
            return overflow;
        }

        /// <summary>Reads raw bytes from an Event Port endpoint's backing ring VMO under lock ordering.</summary>
        /// <param name="task">Task owning <paramref name="portEp"/>.</param>
        /// <param name="portEp">Event Port channel endpoint handle.</param>
        /// <param name="offset">Byte offset within the ring VMO.</param>
        /// <param name="dst">Destination byte pointer.</param>
        /// <param name="len">Number of bytes to read.</param>
        private static void ReadEventPortRingBytes(TaskControlBlock* task, ulong portEp, ulong offset, byte* dst, ulong len)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(TaskManager.TryResolveHandleLocked(task, portEp, ObjectKind.Channel, out CapabilitySlot* slot), "Resolve portEp for read failed");
                uint vmoId = ChannelStore.GetEndpointPtr(slot->ObjectId)->RingVmoId;
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                Assert(VmoStore.ReadBytesByIdLocked(vmoId, offset, dst, len) == KernelStatus.Ok, "ReadEventPortRingBytes failed");
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
        }

        /// <summary>Writes raw bytes into an Event Port endpoint's backing ring VMO under lock ordering.</summary>
        /// <param name="task">Task owning <paramref name="portEp"/>.</param>
        /// <param name="portEp">Event Port channel endpoint handle.</param>
        /// <param name="offset">Byte offset within the ring VMO.</param>
        /// <param name="src">Source byte pointer.</param>
        /// <param name="len">Number of bytes to write.</param>
        private static void WriteEventPortRingBytes(TaskControlBlock* task, ulong portEp, ulong offset, byte* src, ulong len)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(TaskManager.TryResolveHandleLocked(task, portEp, ObjectKind.Channel, out CapabilitySlot* slot), "Resolve portEp for write failed");
                uint vmoId = ChannelStore.GetEndpointPtr(slot->ObjectId)->RingVmoId;
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                Assert(VmoStore.WriteBytesByIdLocked(vmoId, offset, src, len) == KernelStatus.Ok, "WriteEventPortRingBytes failed");
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
        }

        /// <summary>Suite 22: Verifies ARM64 ACPI IORT parsing (ITS Group, SMMUv3, PCI Root Complex StreamID and ITS DeviceID mapping) and VMSAv8-64 SMMUv3 page-table attributes.</summary>
        private static void TestArm64AcpiIortAndSmmuV3()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            ulong acpiPhys = PhysicalAllocator.AllocZeroFrame4K();
            Assert(acpiPhys != 0UL, "Suite 22 failed to allocate synthetic ACPI frame");
            byte* acpiVirt = (byte*)KernelPlatform.PhysToVirt(acpiPhys);

            ulong rsdpPhys = acpiPhys;
            ulong xsdtPhys = acpiPhys + 64UL;
            ulong mcfgPhys = acpiPhys + 192UL;
            ulong iortPhys = acpiPhys + 320UL;

            *(ulong*)(acpiVirt + 0) = AcpiMadt.RsdpSignature;
            acpiVirt[15] = 2;
            *(uint*)(acpiVirt + 20) = 36u;
            *(ulong*)(acpiVirt + 24) = xsdtPhys;
            byte sum20 = 0;
            for (int i = 0; i < 20; i++)
            {
                if (i != 8)
                {
                    sum20 = (byte)(sum20 + acpiVirt[i]);
                }
            }
            acpiVirt[8] = (byte)(0 - sum20);
            byte sum36 = 0;
            for (int i = 0; i < 36; i++)
            {
                if (i != 32)
                {
                    sum36 = (byte)(sum36 + acpiVirt[i]);
                }
            }
            acpiVirt[32] = (byte)(0 - sum36);

            byte* xsdt = acpiVirt + 64;
            *(uint*)(xsdt + 0) = 0x54445358u;
            *(uint*)(xsdt + 4) = 52u;
            xsdt[8] = 1;
            *(ulong*)(xsdt + 36) = mcfgPhys;
            *(ulong*)(xsdt + 44) = iortPhys;
            byte xsdtSum = 0;
            for (int i = 0; i < 52; i++)
            {
                xsdtSum = (byte)(xsdtSum + xsdt[i]);
            }
            xsdt[9] = (byte)(0 - xsdtSum);

            byte* mcfg = acpiVirt + 192;
            *(uint*)(mcfg + 0) = 0x4746434Du;
            *(uint*)(mcfg + 4) = 60u;
            mcfg[8] = 1;
            *(ulong*)(mcfg + 44) = 0x40_1000_0000UL;
            *(ushort*)(mcfg + 52) = 0;
            mcfg[54] = 0;
            mcfg[55] = 255;
            byte mcfgSum = 0;
            for (int i = 0; i < 60; i++)
            {
                mcfgSum = (byte)(mcfgSum + mcfg[i]);
            }
            mcfg[9] = (byte)(0 - mcfgSum);

            const uint ItsNodeOff = 48u;
            const uint ItsNodeLen = 24u;
            const uint SmmuNodeOff = ItsNodeOff + ItsNodeLen;
            const uint SmmuNodeLen = 88u;
            const uint RcNodeOff = SmmuNodeOff + SmmuNodeLen;
            const uint RcNodeLen = 56u;
            const uint IortTotalLen = RcNodeOff + RcNodeLen;

            byte* iort = acpiVirt + 320;
            *(uint*)(iort + 0) = 0x54524F49u;
            *(uint*)(iort + 4) = IortTotalLen;
            iort[8] = 5;
            *(uint*)(iort + 36) = 3u;
            *(uint*)(iort + 40) = ItsNodeOff;

            byte* itsNode = iort + ItsNodeOff;
            itsNode[0] = 0;
            *(ushort*)(itsNode + 1) = (ushort)ItsNodeLen;
            *(uint*)(itsNode + 16) = 1u;
            *(uint*)(itsNode + 20) = 0x11u;

            byte* smmuNode = iort + SmmuNodeOff;
            smmuNode[0] = 4;
            *(ushort*)(smmuNode + 1) = (ushort)SmmuNodeLen;
            *(uint*)(smmuNode + 8) = 1u;
            *(uint*)(smmuNode + 12) = 68u;
            *(ulong*)(smmuNode + 16) = 0x0905_0000UL;
            *(uint*)(smmuNode + 24) = 0u;
            *(uint*)(smmuNode + 44) = 74u;
            *(uint*)(smmuNode + 48) = 75u;
            *(uint*)(smmuNode + 52) = 77u;
            *(uint*)(smmuNode + 56) = 76u;
            byte* smmuMap = smmuNode + 68;
            *(uint*)(smmuMap + 0) = 0u;
            *(uint*)(smmuMap + 4) = 0xFFFFu;
            *(uint*)(smmuMap + 8) = 0x1000u;
            *(uint*)(smmuMap + 12) = ItsNodeOff;
            *(uint*)(smmuMap + 16) = 0u;

            byte* rcNode = iort + RcNodeOff;
            rcNode[0] = 2;
            *(ushort*)(rcNode + 1) = (ushort)RcNodeLen;
            *(uint*)(rcNode + 8) = 1u;
            *(uint*)(rcNode + 12) = 36u;
            *(uint*)(rcNode + 28) = 0u;
            byte* rcMap = rcNode + 36;
            *(uint*)(rcMap + 0) = 0u;
            *(uint*)(rcMap + 4) = 0xFFFFu;
            *(uint*)(rcMap + 8) = 0u;
            *(uint*)(rcMap + 12) = SmmuNodeOff;
            *(uint*)(rcMap + 16) = 0u;

            byte iortSum = 0;
            for (uint i = 0; i < IortTotalLen; i++)
            {
                iortSum = (byte)(iortSum + iort[i]);
            }
            iort[9] = (byte)(0 - iortSum);

            ulong totalBeforeAcpiParse = PhysicalAllocator.TotalFrameCount;
            Assert(AcpiIommu.ParseFromRsdp(rsdpPhys), "Suite 22 AcpiIommu.ParseFromRsdp failed");
            baseline -= totalBeforeAcpiParse - PhysicalAllocator.TotalFrameCount;
            Assert(AcpiIommu.McfgFound && AcpiIommu.IortFound, "Suite 22 expected MCFG and IORT found");
            Assert(AcpiIommu.SmmuV3Count == 1u && AcpiIommu.IortPciMappingCount == 1u,
                $"Suite 22 unexpected SMMUv3/mapping counts ({AcpiIommu.SmmuV3Count}/{AcpiIommu.IortPciMappingCount})");
            IortSmmuV3Unit* unit = AcpiIommu.GetSmmuV3Unit(0u);
            Assert(unit != null && unit->BasePhys == 0x0905_0000UL && unit->EventGsiv == 74u && unit->GerrGsiv == 77u,
                "Suite 22 SMMUv3 unit fields mismatch");
            Assert(AcpiIommu.TryMatchSmmuV3Unit(0, 0x0018, out byte matchedUnit, out uint streamId, out uint itsDevId),
                "Suite 22 TryMatchSmmuV3Unit failed for BDF 00:03.0");
            Assert(matchedUnit == 0 && streamId == 0x0018u && itsDevId == 0x1018u,
                $"Suite 22 unexpected StreamID/ITS ID ({matchedUnit}, 0x{streamId:X}, 0x{itsDevId:X})");
            Assert(AcpiIommu.TryResolvePciToItsDeviceId(0, 0x0018, out uint directItsId) && directItsId == 0x1018u,
                $"Suite 22 TryResolvePciToItsDeviceId mismatch (0x{directItsId:X})");

            IommuDomainStore.ActivateHardware(IommuBackendKind.ArmSmmuV3, 4, 2, coherent: true);
            Assert(IommuDomainStore.IsHardwareActive && IommuDomainStore.BackendKind == IommuBackendKind.ArmSmmuV3,
                "Suite 22 failed to activate ArmSmmuV3 backend");

            ulong rootPhys = PhysicalAllocator.AllocZeroFrame4K();
            ulong dataPhys = PhysicalAllocator.AllocZeroFrame4K();
            Assert(rootPhys != 0UL && dataPhys != 0UL, "Suite 22 failed to allocate SMMUv3 test frames");

            uint ptFrames = 0u;
            Assert(IommuDomainStore.MapSlpt4K(rootPhys, 0x0000_0001_0000_0000UL, dataPhys, DmaRights.Read, &ptFrames),
                "Suite 22 MapSlpt4K read-only failed");
            Assert(IommuDomainStore.TryLookupSlptLeaf(rootPhys, 0x0000_0001_0000_0000UL, out ulong roLeaf),
                "Suite 22 TryLookupSlptLeaf read-only failed");
            Assert((roLeaf & 0x3UL) == 0x3UL && ((roLeaf >> 2) & 0x7UL) == 0UL && ((roLeaf >> 7) & 1UL) == 1UL && ((roLeaf >> 8) & 0x3UL) == 3UL && ((roLeaf >> 10) & 1UL) == 1UL && ((roLeaf >> 53) & 0x3UL) == 3UL,
                $"Suite 22 read-only VMSAv8-64 leaf flags wrong: 0x{roLeaf:X16}");

            Assert(IommuDomainStore.MapSlpt4K(rootPhys, 0x0000_0001_0000_1000UL, dataPhys, DmaRights.Read | DmaRights.Write, &ptFrames),
                "Suite 22 MapSlpt4K read-write failed");
            Assert(IommuDomainStore.TryLookupSlptLeaf(rootPhys, 0x0000_0001_0000_1000UL, out ulong rwLeaf),
                "Suite 22 TryLookupSlptLeaf read-write failed");
            Assert((rwLeaf & 0x3UL) == 0x3UL && ((rwLeaf >> 2) & 0x7UL) == 0UL && ((rwLeaf >> 7) & 1UL) == 0UL && ((rwLeaf >> 8) & 0x3UL) == 3UL && ((rwLeaf >> 53) & 0x3UL) == 3UL,
                $"Suite 22 read-write VMSAv8-64 leaf flags wrong: 0x{rwLeaf:X16}");

            Assert(IommuDomainStore.MapSlpt4K(rootPhys, 0x0808_0000UL, 0x0808_0000UL, DmaRights.Read | DmaRights.Write, &ptFrames, isDeviceMmio: true),
                "Suite 22 MapSlpt4K Device-nGnRnE RMRR failed");
            Assert(IommuDomainStore.TryLookupSlptLeaf(rootPhys, 0x0808_0000UL, out ulong devLeaf),
                "Suite 22 TryLookupSlptLeaf Device-nGnRnE failed");
            Assert((devLeaf & 0x3UL) == 0x3UL && ((devLeaf >> 2) & 0x7UL) == 1UL && ((devLeaf >> 7) & 1UL) == 0UL && ((devLeaf >> 8) & 0x3UL) == 0UL && ((devLeaf >> 10) & 1UL) == 1UL && ((devLeaf >> 53) & 0x3UL) == 3UL,
                $"Suite 22 Device-nGnRnE VMSAv8-64 leaf flags wrong: 0x{devLeaf:X16}");

            Assert(IommuDomainStore.UnmapSlpt4K(rootPhys, 0x0000_0001_0000_0000UL), "Suite 22 UnmapSlpt4K failed");
            Assert(!IommuDomainStore.TryLookupSlptLeaf(rootPhys, 0x0000_0001_0000_0000UL, out _), "Suite 22 unmapped leaf still present");

            ulong* rootTable = (ulong*)KernelPlatform.PhysToVirt(rootPhys);
            for (int i0 = 0; i0 < 512; i0++)
            {
                if ((rootTable[i0] & 0x3UL) != 0x3UL)
                {
                    continue;
                }
                ulong l1Phys = rootTable[i0] & 0x0000_FFFF_FFFF_F000UL;
                ulong* l1Table = (ulong*)KernelPlatform.PhysToVirt(l1Phys);
                for (int i1 = 0; i1 < 512; i1++)
                {
                    if ((l1Table[i1] & 0x3UL) != 0x3UL)
                    {
                        continue;
                    }
                    ulong l2Phys = l1Table[i1] & 0x0000_FFFF_FFFF_F000UL;
                    ulong* l2Table = (ulong*)KernelPlatform.PhysToVirt(l2Phys);
                    for (int i2 = 0; i2 < 512; i2++)
                    {
                        if ((l2Table[i2] & 0x3UL) != 0x3UL)
                        {
                            continue;
                        }
                        PhysicalAllocator.FreeFrame4K(l2Table[i2] & 0x0000_FFFF_FFFF_F000UL);
                    }
                    PhysicalAllocator.FreeFrame4K(l2Phys);
                }
                PhysicalAllocator.FreeFrame4K(l1Phys);
            }
            PhysicalAllocator.FreeFrame4K(rootPhys);
            PhysicalAllocator.FreeFrame4K(dataPhys);
            PhysicalAllocator.FreeFrame4K(acpiPhys);
            IommuDomainStore.ResetAllForTests();
            AcpiIommu.Reset();

            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && finalAudit.FrameAccountingDelta == 0UL,
                $"Suite 22 final audit failed: delta={finalAudit.FrameAccountingDelta}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline,
                $"Suite 22 frame conservation mismatch: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Computes and writes the ACPI 8-bit checksum byte at offset 9 so total table bytes sum to zero mod 256.</summary>
        /// <param name="table">Synthetic ACPI table buffer.</param>
        private static void FixAcpiChecksum(byte[] table)
        {
            table[9] = 0;
            byte sum = 0;
            for (int i = 0; i < table.Length; i++)
            {
                sum = (byte)(sum + table[i]);
            }
            table[9] = (byte)(0 - sum);
        }
    }
}
