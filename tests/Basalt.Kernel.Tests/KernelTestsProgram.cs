using System;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Basalt.Kernel;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Tests
{
    /// <summary>Runs deterministic host-side unit tests and a 50,000-step seeded fuzzer against pure Ring-0 kernel code.</summary>
    internal static unsafe class KernelTestsProgram
    {
        /// <summary>Default number of deterministic fuzz operations executed per run.</summary>
        private const int DefaultFuzzOps = 50000;

        /// <summary>Base Ring-3 virtual address used for host VMO mapping tests.</summary>
        private const ulong TestVirtBase = 0x0000_0080_0100_0000UL;

        /// <summary>Entry point parsing optional seed and op count arguments and executing every kernel test suite.</summary>
        /// <param name="args">Command-line arguments supporting --seed and --ops.</param>
        /// <returns>Zero when every unit test and seeded fuzz check passes, or 1 on failure.</returns>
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
                TestSeededFuzz(seed, fuzzOps);

                sw.Stop();
                Console.WriteLine($"[HOST-TEST] All 6 suites passed (fuzz_ops={fuzzOps}, seed=0x{seed:X16}, invlpg={KernelPlatform.InvlpgCount}, tlb_flush={KernelPlatform.TlbFlushCount}, elapsed={sw.ElapsedMilliseconds}ms)");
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

        /// <summary>Resets the 32 MiB host arena, physical allocator, kernel root PML4, and task tables to a clean baseline.</summary>
        private static void ResetKernelWorld()
        {
            KernelPlatform.ResetArena();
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
            Assert(cfg.Mode == BootMode.Boot && cfg.Stage == 0 && cfg.Seed == BootOptions.DefaultSeed && cfg.BootSmoke == 0, "Unexpected BootConfig defaults");

            byte[] ascii = Encoding.ASCII.GetBytes("# comment line\nmode=verify stage=2 seed=0x1234ABCD boot_smoke=1 unknown=foo\n");
            fixed (byte* ptr = ascii)
            {
                bool parsed = BootOptions.ParseAscii(ptr, ascii.Length, BootConfigSource.BootCfgFile, ref cfg);
                Assert(parsed, "ParseAscii should apply recognized keys");
            }
            Assert(cfg.Mode == BootMode.Verify, "Expected Verify mode");
            Assert(cfg.Stage == 2, "Expected stage=2");
            Assert(cfg.Seed == 0x1234ABCDUL, "Expected hex seed");
            Assert(cfg.BootSmoke == 1, "Expected boot_smoke=1");
            Assert(cfg.Source == BootConfigSource.BootCfgFile, "Expected BootCfgFile source");

            string utf16 = "BOOTX64.EFI MODE=boot stage=1 seed=999 boot_smoke=0";
            fixed (char* uptr = utf16)
            {
                bool parsed = BootOptions.ParseUtf16(uptr, utf16.Length, BootConfigSource.LoadOptions, ref cfg);
                Assert(parsed, "ParseUtf16 should override config");
            }
            Assert(cfg.Mode == BootMode.Boot, "LoadOptions should override mode");
            Assert(cfg.Stage == 1, "LoadOptions should override stage");
            Assert(cfg.Seed == 999UL, "LoadOptions should parse decimal seed");
            Assert(cfg.BootSmoke == 0, "LoadOptions should override boot_smoke");
            Assert(cfg.Source == BootConfigSource.LoadOptions, "Expected LoadOptions source");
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

        /// <summary>Verifies 4 KiB and 2 MiB zero-on-allocate, double-free safety, and bitmap popcount conservation.</summary>
        private static void TestPhysicalAllocatorAnd2M()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            ulong f1 = PhysicalAllocator.AllocZeroFrame4K();
            Assert(f1 != 0 && (f1 & 0xFFFUL) == 0, "4 KiB alloc failed");
            ulong* v1 = (ulong*)PhysicalAllocator.PhysToVirt(f1);
            for (int i = 0; i < 512; i++)
            {
                Assert(v1[i] == 0, "4 KiB frame not zeroed");
                v1[i] = 0xDEADBEEF_CAFEBABEUL;
            }
            PhysicalAllocator.FreeFrame4K(f1);
            PhysicalAllocator.FreeFrame4K(f1);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "4 KiB double-free corrupted counter");

            ulong f2 = PhysicalAllocator.AllocZeroFrame4K();
            Assert(f2 == f1, "Expected freed 4 KiB frame reuse");
            ulong* v2 = (ulong*)PhysicalAllocator.PhysToVirt(f2);
            Assert(v2[0] == 0 && v2[511] == 0, "Reallocated 4 KiB frame was not zeroed");
            PhysicalAllocator.FreeFrame4K(f2);

            ulong m1 = PhysicalAllocator.AllocZeroFrame2M();
            Assert(m1 != 0 && (m1 & 0x1F_FFFFUL) == 0, "2 MiB alloc failed");
            ulong* mv = (ulong*)PhysicalAllocator.PhysToVirt(m1);
            Assert(mv[0] == 0 && mv[(PhysicalAllocator.Page2M / 8UL) - 1] == 0, "2 MiB block not zeroed");
            PhysicalAllocator.FreeFrame2M(m1);
            PhysicalAllocator.FreeFrame2M(m1);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "2 MiB double-free corrupted counter");

            AuditReport report = KernelAudit.VerifyAll();
            Assert(report.Passed && report.FreeBitmapPopcount == baseline, "Allocator popcount audit failed");
        }

        /// <summary>Verifies PML4 W^X enforcement, user-range bounds, supervisor boundary auditing, and exact page-table reclamation.</summary>
        private static void TestPageTablesWxAndSupervisorBoundary()
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            ulong taskPml4 = PageTables.CreateTaskPml4();
            Assert(taskPml4 != 0, "CreateTaskPml4 failed");
            ulong frame = PhysicalAllocator.AllocZeroFrame4K();
            Assert(frame != 0, "AllocZeroFrame4K failed");

            Assert(!PageTables.MapUser4K(taskPml4, TestVirtBase, frame, writable: true, executable: true), "MapUser4K must reject RWX");
            Assert(!PageTables.MapUser4K(taskPml4, 0x1000UL, frame, writable: true, executable: false), "MapUser4K must reject PML4[0]");
            Assert(!PageTables.MapUser4K(taskPml4, PageTables.HigherHalfBase, frame, writable: true, executable: false), "MapUser4K must reject higher half");
            Assert(!PageTables.MapUser4K(taskPml4, TestVirtBase + 1UL, frame, writable: true, executable: false), "MapUser4K must reject unaligned vaddr");

            Assert(PageTables.MapUser4K(taskPml4, TestVirtBase, frame, writable: true, executable: false), "Valid RW+NX MapUser4K failed");
            Assert(PageTables.CountUserTableFrames(taskPml4) == 4, "Expected PML4 + PDPT + PD + PT = 4 table frames");
            Assert(PageTables.AuditTaskUserWx(taskPml4) == 0, "Expected 0 W^X violations");
            Assert(PageTables.AuditSupervisorBoundary(taskPml4) == 0, "Expected 0 supervisor violations");

            ulong* kernelPml4 = (ulong*)KernelPlatform.PhysToVirt(PageTables.Pml4Physical);
            kernelPml4[0] = PageTables.PtePresent | PageTables.PteUser;
            Assert(PageTables.AuditSupervisorBoundary(PageTables.Pml4Physical) >= 1, "Supervisor boundary audit must catch U=1 in PML4[0]");
            kernelPml4[0] = 0;

            Assert(PageTables.UnmapUser4K(taskPml4, TestVirtBase), "UnmapUser4K failed");
            Assert(!PageTables.UnmapUser4K(taskPml4, TestVirtBase), "Double unmap should return false");

            PageTables.DestroyTaskPml4(taskPml4);
            PhysicalAllocator.FreeFrame4K(frame);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "Task PML4 destruction leaked frames");
            Assert(KernelAudit.VerifyAll().Passed, "Final PageTables audit failed");
        }

        /// <summary>Verifies VMO creation, cross-task mapping, W^X rejection, monotonic attenuation, revocation, and zero-leak teardown.</summary>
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
            Assert(VmoStore.Revoke(owner, roCap) == KernelStatus.AccessDenied, "Derived handle cannot revoke");
            Assert(VmoStore.Revoke(owner, vmoCap) == KernelStatus.Ok, "Owner revoke failed");
            Assert(KernelPlatform.TlbFlushCount == flushBefore + 1, "Revoke must trigger global TLB flush");
            Assert(VmoStore.Map(owner, peerCap, roCap, TestVirtBase + 0x20_0000UL, 0, PageTables.Page4K, MapProt.Read, out _) == KernelStatus.InvalidHandle, "Revoked derived handle must be invalidated");

            TaskManager.DestroyHostTask(peer);
            TaskManager.DestroyHostTask(owner);
            Assert(PhysicalAllocator.FreeFrameCount == baseline, "VMO lifecycle leaked physical frames");
            Assert(KernelAudit.VerifyAll().Passed, "Post-teardown VMO audit failed");
        }

        /// <summary>Executes a deterministic seeded fuzz run verifying double-entry RAM, W^X, and handle integrity at scale.</summary>
        /// <param name="seed">Deterministic 64-bit PRNG seed.</param>
        /// <param name="ops">Total number of randomized kernel operations to execute.</param>
        private static void TestSeededFuzz(ulong seed, int ops)
        {
            ResetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;
            ulong prng = seed == 0 ? BootOptions.DefaultSeed : seed;

            const int MaxFuzzTasks = 8;
            const int HandlesPerTask = 16;

            TaskControlBlock** tasks = stackalloc TaskControlBlock*[MaxFuzzTasks];
            ulong* taskHandles = stackalloc ulong[MaxFuzzTasks * HandlesPerTask];
            int* handleCounts = stackalloc int[MaxFuzzTasks];

            for (int i = 0; i < MaxFuzzTasks; i++)
            {
                tasks[i] = null;
                handleCounts[i] = 0;
            }

            for (int step = 0; step < ops; step++)
            {
                ulong r = NextRand(ref prng);
                int slot = (int)(r & 7UL);
                uint action = (uint)((r >> 3) % 9UL);

                if (tasks[slot] == null || action == 0)
                {
                    if (tasks[slot] != null)
                    {
                        TaskManager.DestroyHostTask(tasks[slot]);
                        tasks[slot] = null;
                        handleCounts[slot] = 0;
                    }
                    else
                    {
                        tasks[slot] = TaskManager.CreateHostTask(((r >> 12) & 1UL) != 0 ? TaskFlags.FreezeOnFault : TaskFlags.None);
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
            Assert(finalReport.Passed, $"Final fuzz audit failed: delta={finalReport.FrameAccountingDelta} rwx={finalReport.RwxViolations} sup={finalReport.SupervisorBoundaryViolations} handles={finalReport.HandleIntegrityViolations}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Seeded fuzz leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }
    }
}
