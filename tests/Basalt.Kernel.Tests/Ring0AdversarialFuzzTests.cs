using System;
using System.Threading;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Tests
{
    /// <summary>Runs deterministic Ring-0 adversarial fuzzers targeting PE32+ loading, BootOptions parsing, IOMMU superpage splits, and 16-thread capability/quota race storms.</summary>
    internal static unsafe class Ring0AdversarialFuzzTests
    {
        /// <summary>Base Ring-3 virtual address used for host VMO mapping race attacks.</summary>
        private const ulong RaceVirtBase = 0x0000_0080_1000_0000UL;

        /// <summary>Default preferred PE32+ load base inside PML4[0].</summary>
        private const ulong DefaultPeBase = 0x0000_0001_4000_0000UL;

        /// <summary>Executes all host Ring-0 adversarial fuzz and concurrency stress suites using <paramref name="seed"/>.</summary>
        /// <param name="seed">Deterministic 64-bit PRNG seed.</param>
        /// <param name="fuzzOps">Baseline fuzz operation budget controlling mutation iteration counts.</param>
        /// <param name="resetKernelWorld">Callback resetting the host physical arena, allocator, PML4, and kernel stores.</param>
        internal static void Run(ulong seed, int fuzzOps, Action resetKernelWorld)
        {
            TestAdversarialPe32PlusLoaderFuzz(seed, fuzzOps, resetKernelWorld);
            TestAdversarialBootOptionsFuzz(seed, fuzzOps);
            TestAdversarialIommuSuperpageAndHoldingPenFuzz(seed, resetKernelWorld);
            TestConcurrent16ThreadCapabilityAndQuotaRaceStorm(seed, resetKernelWorld);
            Console.WriteLine("[HOST-TEST] Ring-0 adversarial fuzz suite (PE32+, BootOptions, IOMMU 2M split, 16-thread race storm) ok");
        }

        /// <summary>Asserts a Boolean invariant and throws with <paramref name="message"/> on failure.</summary>
        /// <param name="cond">Boolean condition.</param>
        /// <param name="message">Failure diagnostic message.</param>
        private static void Assert(bool cond, string message)
        {
            if (!cond)
            {
                throw new InvalidOperationException($"[Ring0AdvFuzz] {message}");
            }
        }

        /// <summary>Advances a deterministic 64-bit XorShift PRNG state.</summary>
        /// <param name="state">Mutable PRNG state.</param>
        /// <returns>Next pseudo-random 64-bit value.</returns>
        private static ulong NextRand(ref ulong state)
        {
            ulong x = state == 0UL ? 0x9E37_79B9_7F4A_7C15UL : state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            state = x;
            return x;
        }

        /// <summary>Writes a 16-bit unsigned little-endian integer into <paramref name="buf"/> at <paramref name="off"/>.</summary>
        /// <param name="buf">Target byte buffer.</param>
        /// <param name="off">Zero-based byte offset.</param>
        /// <param name="val">Value to write.</param>
        private static void PutU16(byte[] buf, int off, ushort val)
        {
            buf[off] = (byte)(val & 0xFF);
            buf[off + 1] = (byte)(val >> 8);
        }

        /// <summary>Writes a 32-bit unsigned little-endian integer into <paramref name="buf"/> at <paramref name="off"/>.</summary>
        /// <param name="buf">Target byte buffer.</param>
        /// <param name="off">Zero-based byte offset.</param>
        /// <param name="val">Value to write.</param>
        private static void PutU32(byte[] buf, int off, uint val)
        {
            buf[off] = (byte)(val & 0xFF);
            buf[off + 1] = (byte)((val >> 8) & 0xFF);
            buf[off + 2] = (byte)((val >> 16) & 0xFF);
            buf[off + 3] = (byte)((val >> 24) & 0xFF);
        }

        /// <summary>Writes a 64-bit unsigned little-endian integer into <paramref name="buf"/> at <paramref name="off"/>.</summary>
        /// <param name="buf">Target byte buffer.</param>
        /// <param name="off">Zero-based byte offset.</param>
        /// <param name="val">Value to write.</param>
        private static void PutU64(byte[] buf, int off, ulong val)
        {
            PutU32(buf, off, (uint)(val & 0xFFFF_FFFFUL));
            PutU32(buf, off + 4, (uint)(val >> 32));
        }

        /// <summary>Constructs a valid baseline 3-section PE32+ image (.text RX, .data RW, .reloc discardable) for targeted and random mutation fuzzing.</summary>
        /// <returns>Valid minimal PE32+ image buffer.</returns>
        private static byte[] BuildBaselinePe32Plus()
        {
            byte[] img = new byte[4096 * 4];
            PutU16(img, 0, 0x5A4D);
            PutU32(img, 0x3C, 0x80u);

            int pe = 0x80;
            PutU32(img, pe + 0, 0x00004550u);
            PutU16(img, pe + 4, PageTables.ExpectedPeMachine);
            PutU16(img, pe + 6, 3);
            PutU16(img, pe + 20, 240);

            PutU16(img, pe + 24, 0x020B);
            PutU32(img, pe + 40, 0x1000u);
            PutU64(img, pe + 48, DefaultPeBase);
            PutU32(img, pe + 80, 0x4000u);
            PutU32(img, pe + 132, 16u);
            PutU32(img, pe + 176, 0x3000u);
            PutU32(img, pe + 180, 12u);

            int sec0 = pe + 24 + 240;
            PutU32(img, sec0 + 8, 0x1000u);
            PutU32(img, sec0 + 12, 0x1000u);
            PutU32(img, sec0 + 16, 0x1000u);
            PutU32(img, sec0 + 20, 0x1000u);
            PutU32(img, sec0 + 36, 0x60000020u);

            int sec1 = sec0 + 40;
            PutU32(img, sec1 + 8, 0x1000u);
            PutU32(img, sec1 + 12, 0x2000u);
            PutU32(img, sec1 + 16, 0x1000u);
            PutU32(img, sec1 + 20, 0x2000u);
            PutU32(img, sec1 + 36, 0xC0000040u);

            int sec2 = sec1 + 40;
            PutU32(img, sec2 + 8, 0x1000u);
            PutU32(img, sec2 + 12, 0x3000u);
            PutU32(img, sec2 + 16, 0x1000u);
            PutU32(img, sec2 + 20, 0x3000u);
            PutU32(img, sec2 + 36, 0x42000040u);

            PutU64(img, 0x2000, DefaultPeBase + 0x1000UL);
            PutU32(img, 0x3000, 0x2000u);
            PutU32(img, 0x3004, 12u);
            PutU16(img, 0x3008, (ushort)((10 << 12) | 0));
            PutU16(img, 0x300A, 0);
            return img;
        }

        /// <summary>Executes targeted PE32+ exploit cases (overlapping sections, W+X, overflows, malformed relocs, OOM rollback) plus randomized mutation fuzzing.</summary>
        /// <param name="seed">Deterministic PRNG seed.</param>
        /// <param name="fuzzOps">Baseline fuzz budget.</param>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestAdversarialPe32PlusLoaderFuzz(ulong seed, int fuzzOps, Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "CreateHostTask failed for PE32+ targeted checks");

            byte[] overlapPe = BuildBaselinePe32Plus();
            int sec1 = 0x80 + 24 + 240 + 40;
            PutU32(overlapPe, sec1 + 12, 0x1000u);
            fixed (byte* p = overlapPe)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)overlapPe.Length, 0UL, out _, out _);
                Assert(st != KernelStatus.Ok, "Overlapping PE sections at identical RVA must be rejected");
            }
            byte[] partialOverlapPe = BuildBaselinePe32Plus();
            int sec0Off = 0x80 + 24 + 240;
            PutU32(partialOverlapPe, sec0Off + 8, 0x2000u);
            PutU32(partialOverlapPe, sec1 + 12, 0x2000u);
            fixed (byte* p = partialOverlapPe)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)partialOverlapPe.Length, DefaultPeBase + 0x100000UL, out _, out _);
                Assert(st != KernelStatus.Ok, "Partially overlapping PE sections during relocation must be rejected");
            }
            byte[] badPeOff = BuildBaselinePe32Plus();
            PutU32(badPeOff, 0x3C, 0xFFFF_FFF0u);
            fixed (byte* p = badPeOff)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)badPeOff.Length, 0UL, out _, out _);
                Assert(st == KernelStatus.InvalidArgument, "Wrapped peOffset must fail cleanly");
            }
            byte[] hugeRelocSize = BuildBaselinePe32Plus();
            PutU32(hugeRelocSize, 0x80 + 180, 0xFFFF_FFFFu);
            fixed (byte* p = hugeRelocSize)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)hugeRelocSize.Length, DefaultPeBase + 0x100000UL, out _, out _);
                Assert(st == KernelStatus.InvalidArgument, "Oversized relocSize must fail cleanly");
            }
            TaskManager.DestroyHostTask(task);
            AuditReport overlapAudit = KernelAudit.VerifyAll();
            Assert(overlapAudit.Passed && overlapAudit.FrameAccountingDelta == 0UL && overlapAudit.RwxViolations == 0UL,
                $"Overlapping PE rejection leaked frames or violated W^X (delta={overlapAudit.FrameAccountingDelta} rwx={overlapAudit.RwxViolations})");

            task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "CreateHostTask failed for W+X check");
            byte[] wxPe = BuildBaselinePe32Plus();
            int sec0 = 0x80 + 24 + 240;
            PutU32(wxPe, sec0 + 36, 0xE0000020u);
            fixed (byte* p = wxPe)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)wxPe.Length, 0UL, out _, out _);
                Assert(st == KernelStatus.WxViolation, $"W+X section must return WxViolation, got {st}");
            }

            byte[] relocOobPe = BuildBaselinePe32Plus();
            PutU16(relocOobPe, 0x3008, (ushort)((10 << 12) | 0xFFC));
            fixed (byte* p = relocOobPe)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)relocOobPe.Length, DefaultPeBase + 0x100000UL, out _, out _);
                Assert(st == KernelStatus.InvalidArgument, $"Relocation straddling section end must fail, got {st}");
            }

            byte[] relocBadTypePe = BuildBaselinePe32Plus();
            PutU16(relocBadTypePe, 0x3008, (ushort)((3 << 12) | 0));
            fixed (byte* p = relocBadTypePe)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)relocBadTypePe.Length, DefaultPeBase + 0x100000UL, out _, out _);
                Assert(st == KernelStatus.InvalidArgument, $"Unsupported relocation type must fail, got {st}");
            }

            byte[] relocZeroBlockPe = BuildBaselinePe32Plus();
            PutU32(relocZeroBlockPe, 0x3004, 0u);
            fixed (byte* p = relocZeroBlockPe)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)relocZeroBlockPe.Length, DefaultPeBase + 0x100000UL, out _, out _);
                Assert(st == KernelStatus.InvalidArgument, $"Zero-size relocation block must fail without infinite loop, got {st}");
            }

            byte[] relocOddBlockPe = BuildBaselinePe32Plus();
            PutU32(relocOddBlockPe, 0x3004, 9u);
            fixed (byte* p = relocOddBlockPe)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)relocOddBlockPe.Length, DefaultPeBase + 0x100000UL, out _, out _);
                Assert(st == KernelStatus.InvalidArgument, $"Odd-size relocation block must fail, got {st}");
            }

            byte[] kernelRangePe = BuildBaselinePe32Plus();
            PutU64(kernelRangePe, 0x80 + 48, 0xFFFF_8000_0000_0000UL);
            fixed (byte* p = kernelRangePe)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)kernelRangePe.Length, 0UL, out _, out _);
                Assert(st == KernelStatus.InvalidArgument, $"Higher-half preferred ImageBase must fail, got {st}");
            }

            byte[] wrapBasePe = BuildBaselinePe32Plus();
            PutU64(wrapBasePe, 0x80 + 48, VmoStore.UserMapMax - 0x1000UL);
            fixed (byte* p = wrapBasePe)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)wrapBasePe.Length, 0UL, out _, out _);
                Assert(st == KernelStatus.InvalidArgument, $"ImageBase crossing UserMapMax must fail, got {st}");
            }

            byte[] oomBombPe = BuildBaselinePe32Plus();
            PutU32(oomBombPe, 0x80 + 80, 0x4000_0000u);
            PutU32(oomBombPe, sec1 + 8, 0x2000_0000u);
            fixed (byte* p = oomBombPe)
            {
                KernelStatus st = PeImageLoader.LoadPe32Plus(task, p, (nuint)oomBombPe.Length, 0UL, out _, out _);
                Assert(st != KernelStatus.Ok, "Oversized BSS section bomb exceeding host arena must fail cleanly");
            }

            TaskManager.DestroyHostTask(task);
            AuditReport targetedAudit = KernelAudit.VerifyAll();
            Assert(targetedAudit.Passed && targetedAudit.FrameAccountingDelta == 0UL && targetedAudit.RwxViolations == 0UL,
                $"Targeted PE32+ exploit checks failed audit (delta={targetedAudit.FrameAccountingDelta})");

            ulong rng = seed ^ 0x5045_3332_4655_5A5AUL;
            int mutations = Math.Max(400, Math.Min(4000, fuzzOps / 25));
            byte[] baseline = BuildBaselinePe32Plus();
            byte[] mut = new byte[baseline.Length];
            for (int iter = 0; iter < mutations; iter++)
            {
                Buffer.BlockCopy(baseline, 0, mut, 0, baseline.Length);
                int flips = 1 + (int)(NextRand(ref rng) % 8UL);
                for (int f = 0; f < flips; f++)
                {
                    ulong pick = NextRand(ref rng);
                    int idx = (pick & 3UL) == 0UL
                        ? (int)(NextRand(ref rng) % 0x260UL)
                        : (int)(NextRand(ref rng) % (ulong)mut.Length);
                    mut[idx] = (byte)(NextRand(ref rng) & 0xFFUL);
                }

                int truncLen = (NextRand(ref rng) % 5UL) == 0UL
                    ? (int)(NextRand(ref rng) % (ulong)mut.Length)
                    : mut.Length;
                ulong overrideBase = (NextRand(ref rng) % 3UL) switch
                {
                    0UL => 0UL,
                    1UL => DefaultPeBase + 0x200000UL,
                    _ => NextRand(ref rng)
                };

                TaskControlBlock* fuzzTask = TaskManager.CreateHostTask(TaskFlags.None);
                Assert(fuzzTask != null, $"CreateHostTask failed at PE fuzz iter {iter}");
                fixed (byte* p = mut)
                {
                    KernelStatus st = PeImageLoader.LoadPe32Plus(fuzzTask, p, (nuint)truncLen, overrideBase, out ulong entry, out ulong loaded);
                    if (st == KernelStatus.Ok)
                    {
                        Assert(loaded >= PageTables.UserVirtMin && loaded < VmoStore.UserMapMax, "Loaded PE base outside Ring-3 range");
                        Assert(entry >= loaded && entry < VmoStore.UserMapMax, "Loaded PE entry outside Ring-3 range");
                        AuditReport mid = KernelAudit.VerifyAll();
                        Assert(mid.Passed && mid.RwxViolations == 0UL && mid.SupervisorBoundaryViolations == 0UL,
                            $"Mutated PE load violated audit at iter {iter}");
                    }
                }
                TaskManager.DestroyHostTask(fuzzTask);
            }

            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && finalAudit.FrameAccountingDelta == 0UL && finalAudit.RwxViolations == 0UL && finalAudit.SupervisorBoundaryViolations == 0UL,
                $"PE32+ mutation fuzzer leaked frames after {mutations} iterations (delta={finalAudit.FrameAccountingDelta})");
        }

        /// <summary>Fuzzes ASCII BOOT.CFG and UTF-16 LoadOptions parsing with malformed, boundary, and random inputs.</summary>
        /// <param name="seed">Deterministic PRNG seed.</param>
        /// <param name="fuzzOps">Baseline fuzz budget.</param>
        private static void TestAdversarialBootOptionsFuzz(ulong seed, int fuzzOps)
        {
            ulong rng = seed ^ 0x424F_4F54_4346_4721UL;
            int iterations = Math.Max(2000, Math.Min(10000, fuzzOps / 10));

            string[] crafted =
            [
                "",
                "\0\0\0",
                "profile=256 seed=0 auto_halt=9999999999999999999999",
                "profile=adversarial-r0 seed=0xFFFFFFFFFFFFFFFF kpti=on",
                "root=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=1",
                "=====",
                "#comment only\r\n\t  \n",
                "seed=0xZZZZZZZZZZZZZZZZ profile=18446744073709551616"
            ];

            foreach (string s in crafted)
            {
                BootConfig cfg = BootOptions.CreateDefault();
                byte[] ascii = System.Text.Encoding.ASCII.GetBytes(s);
                fixed (byte* ap = ascii)
                {
                    BootOptions.ParseAscii(ap, ascii.Length, BootConfigSource.BootCfgFile, ref cfg);
                }
                Assert(cfg.Profile <= 255u, "Crafted ASCII profile exceeded 255");

                cfg = BootOptions.CreateDefault();
                fixed (char* up = s)
                {
                    BootOptions.ParseUtf16(up, s.Length, BootConfigSource.LoadOptions, ref cfg);
                }
                Assert(cfg.Profile <= 255u, "Crafted UTF-16 profile exceeded 255");
            }

            byte[] asciiBuf = new byte[256];
            char[] utf16Buf = new char[256];
            for (int i = 0; i < iterations; i++)
            {
                int len = (int)(NextRand(ref rng) % 256UL);
                for (int j = 0; j < len; j++)
                {
                    byte b = (byte)(NextRand(ref rng) & 0xFFUL);
                    asciiBuf[j] = b;
                    utf16Buf[j] = (char)b;
                }

                BootConfig cfg = BootOptions.CreateDefault();
                fixed (byte* ap = asciiBuf)
                {
                    BootOptions.ParseAscii(ap, len, BootConfigSource.BootCfgFile, ref cfg);
                }
                Assert(cfg.Profile <= 255u, $"Fuzzed ASCII profile out of range at iter {i}");

                cfg = BootOptions.CreateDefault();
                fixed (char* up = utf16Buf)
                {
                    BootOptions.ParseUtf16(up, len, BootConfigSource.LoadOptions, ref cfg);
                }
                Assert(cfg.Profile <= 255u, $"Fuzzed UTF-16 profile out of range at iter {i}");
            }

            byte[] validKernel = new byte[256];
            validKernel[0] = (byte)'M';
            validKernel[1] = (byte)'Z';
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(validKernel.AsSpan(0x3C, 4), 0x80u);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(validKernel.AsSpan(0x80, 4), 0x00004550u);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(validKernel.AsSpan(0x84, 2), 0x8664);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(validKernel.AsSpan(0x98, 2), 0x020B);
            byte[][] validSips = new byte[7][];
            for (int s = 0; s < 7; s++)
            {
                validSips[s] = (byte[])validKernel.Clone();
                validSips[s][200] = (byte)(s + 1);
            }
            string validBootCfg = Basalt.ImageBuilder.BootSetManifestBuilder.BuildSignedBootCfg(
                isArm64: false,
                "root=SUPERVISOR profile=default auto_halt=0",
                "1.0.0",
                validKernel,
                validSips);
            byte[] baseSignedBytes = System.Text.Encoding.ASCII.GetBytes(validBootCfg);
            ulong[] sipTags =
            [
                0x0000_0000_4943_4841UL,
                0x0045_4C4F_534E_4F43UL,
                0x0000_0000_0000_5346UL,
                0x0000_0000_0054_454EUL,
                0x0000_0000_454D_564EUL,
                0x5349_5652_4550_5553UL,
                0x0000_0000_4943_4858UL
            ];
            byte** dataPtrs = stackalloc byte*[7];
            nuint* lens = stackalloc nuint[7];
            for (int i = 0; i < 200; i++)
            {
                int extraLen = 1 + (int)(NextRand(ref rng) % 64UL);
                byte[] extended = new byte[baseSignedBytes.Length + extraLen];
                Buffer.BlockCopy(baseSignedBytes, 0, extended, 0, baseSignedBytes.Length);
                for (int j = 0; j < extraLen; j++)
                {
                    extended[baseSignedBytes.Length + j] = (byte)(NextRand(ref rng) & 0xFFUL);
                }
                fixed (byte* extPtr = extended)
                fixed (byte* kernPtr = validKernel)
                fixed (ulong* tagPtr = sipTags)
                {
                    Assert(!Basalt.Kernel.Uefi.BootSetAuthenticator.TryGetSignedLength(extPtr, extended.Length, out _), $"Trailing fuzz bytes accepted by TryGetSignedLength at iter {i}");
                    BootConfig parsed = BootOptions.CreateDefault();
                    System.Runtime.InteropServices.GCHandle[] pins = new System.Runtime.InteropServices.GCHandle[7];
                    try
                    {
                        for (int s = 0; s < 7; s++)
                        {
                            pins[s] = System.Runtime.InteropServices.GCHandle.Alloc(validSips[s], System.Runtime.InteropServices.GCHandleType.Pinned);
                            dataPtrs[s] = (byte*)pins[s].AddrOfPinnedObject();
                            lens[s] = (nuint)validSips[s].Length;
                        }
                        Basalt.Kernel.Uefi.BootSetAuthResult res = Basalt.Kernel.Uefi.BootSetAuthenticator.VerifyBootSet(
                            extPtr,
                            extended.Length,
                            in parsed,
                            loadOptionsOverrideForbidden: false,
                            expectedPeMachine: 0x8664u,
                            kernPtr,
                            (nuint)validKernel.Length,
                            7u,
                            tagPtr,
                            dataPtrs,
                            lens);
                        Assert(res == Basalt.Kernel.Uefi.BootSetAuthResult.InvalidManifest, $"Trailing fuzz bytes accepted by VerifyBootSet ({res}) at iter {i}");
                    }
                    finally
                    {
                        for (int s = 0; s < 7; s++)
                        {
                            if (pins[s].IsAllocated)
                            {
                                pins[s].Free();
                            }
                        }
                    }
                }
            }
        }

        /// <summary>Exercises randomized 2 MB IOMMU superpage splits, unaligned/overlap attacks, and >256-frame holding-pen overflow across VT-d, AMD-Vi, and SMMUv3.</summary>
        /// <param name="seed">Deterministic PRNG seed.</param>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestAdversarialIommuSuperpageAndHoldingPenFuzz(ulong seed, Action resetKernelWorld)
        {
            IommuBackendKind[] backends = [IommuBackendKind.IntelVtd, IommuBackendKind.AmdVi, IommuBackendKind.ArmSmmuV3];
            ulong rng = seed ^ 0x494F_4D4D_5532_4D21UL;

            foreach (IommuBackendKind backend in backends)
            {
                resetKernelWorld();
                IommuDomainStore.ActivateHardware(backend, slptLevels: 4, agawCode: 2, coherent: true, supportsSuperpage2M: true);

                TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
                Assert(task != null, $"CreateHostTask failed for {backend}");

                DeviceDescriptor desc = default;
                desc.Active = 1u;
                desc.Segment = 0;
                desc.Bdf = PciConfig.PackBdf(0, 6, 0);
                desc.VendorDeviceId = 0x1234_8086u;
                desc.ClassRev = 0x0108_0200u;
                uint devId = IommuDomainStore.RegisterDiscoveredDevice(in desc);
                Assert(devId != 0u, $"RegisterDiscoveredDevice failed for {backend}");
                Assert(IommuDomainStore.GrantDeviceToTask(task, devId, out ulong devCap) == KernelStatus.Ok, "GrantDeviceToTask failed");

                ulong vmo2m = 0UL;
                Assert(VmoStore.Create(task, PageTables.Page2M, 0UL, out vmo2m) == KernelStatus.Ok, "2 MB contiguous VMO create failed");

                ulong unalignedIova = 0x0000_0001_0000_1000UL;
                Assert(IommuDomainStore.BindVmo(task, devCap, vmo2m, unalignedIova, DmaRights.ReadWrite) == KernelStatus.Ok, "Unaligned 2 MB VMO 4 KB fallback bind failed");
                Assert(IommuDomainStore.BindVmo(task, devCap, vmo2m, unalignedIova, DmaRights.None) == KernelStatus.Ok, "Unaligned 2 MB VMO unbind failed");

                ulong alignedIova = 0x0000_0002_0000_0000UL;
                Assert(IommuDomainStore.BindVmo(task, devCap, vmo2m, alignedIova, DmaRights.ReadWrite) == KernelStatus.Ok, "2 MB superpage bind failed");

                ulong vmo4k = 0UL;
                Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out vmo4k) == KernelStatus.Ok, "4 KB overlap VMO create failed");
                KernelStatus overlapSt = IommuDomainStore.BindVmo(task, devCap, vmo4k, alignedIova + (256UL * PageTables.Page4K), DmaRights.ReadWrite);
                Assert(overlapSt != KernelStatus.Ok, $"Overlapping 4 KB bind inside active 2 MB superpage must fail on {backend}");
                Assert(SyscallContractCore.DispatchCapRevoke(task, vmo4k, 1UL, 0UL) == KernelStatus.Ok, "Close 4 KB VMO failed");

                ulong[] splitOffsets = [0UL, PageTables.Page4K, 1024UL * 1024UL, PageTables.Page2M - PageTables.Page4K];
                ulong chosenSplit = splitOffsets[(int)(NextRand(ref rng) % (ulong)splitOffsets.Length)];
                DeviceDescriptor* devPtr = IommuDomainStore.GetDevicePtr(devId);
                Assert(devPtr != null && devPtr->SlptRootPhys != 0UL, "SLPT root missing");
                bool splitUnmapped = IommuDomainStore.UnmapSlptRange(
                    devPtr->SlptRootPhys,
                    alignedIova + chosenSplit,
                    1u,
                    &devPtr->SlptFrameCount,
                    devPtr->SlptQuotaGroupId,
                    out bool didSplit);
                Assert(splitUnmapped && didSplit, $"Atomic 2 MB superpage split at offset {chosenSplit} failed on {backend}");
                Assert(!IommuDomainStore.TryLookupSlptMapping(devPtr->SlptRootPhys, alignedIova + chosenSplit, out _, out _),
                    "Split 4 KB slice remained mapped after atomic split");

                ulong siblingOffset = chosenSplit == 0UL ? PageTables.Page4K : 0UL;
                Assert(IommuDomainStore.TryLookupSlptMapping(devPtr->SlptRootPhys, alignedIova + siblingOffset, out ulong sibPhys, out bool sibIs2m),
                    "Adjacent 4 KB slice lost during atomic 2 MB split");
                Assert(sibPhys != 0UL && !sibIs2m, "Adjacent 4 KB slice invalid after atomic 2 MB split");

                Assert(SyscallContractCore.DispatchCapRevoke(task, vmo2m, 1UL, 0UL) == KernelStatus.Ok, "Close 2 MB VMO after split failed");

                for (int k = 0; k < 300; k++)
                {
                    ulong tempVmo = 0UL;
                    Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out tempVmo) == KernelStatus.Ok, $"Temp VMO {k} create failed");
                    ulong tempIova = 0x0000_0004_0000_0000UL + ((ulong)k * PageTables.Page4K);
                    Assert(IommuDomainStore.BindVmo(task, devCap, tempVmo, tempIova, DmaRights.ReadWrite) == KernelStatus.Ok, $"Temp VMO {k} bind failed");
                    Assert(SyscallContractCore.DispatchCapRevoke(task, tempVmo, 1UL, 0UL) == KernelStatus.Ok, $"Temp VMO {k} destroy failed");
                }

                TaskManager.DestroyHostTask(task);
                AuditReport audit = KernelAudit.VerifyAll();
                Assert(audit.Passed && audit.FrameAccountingDelta == 0UL,
                    $"IOMMU adversarial fuzz failed audit on {backend} (delta={audit.FrameAccountingDelta})");
            }
        }

        /// <summary>Runs a 16-thread parallel race storm across VmoMap(Replace), CapGrant, CapRevoke, HandleTransfer, and nested ResourceQuota tasks.</summary>
        /// <param name="seed">Deterministic PRNG seed.</param>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestConcurrent16ThreadCapabilityAndQuotaRaceStorm(ulong seed, Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* root = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(root != null, "Root task create failed for 16-thread race storm");

            const int WorkerCount = 16;
            const int OpsPerWorker = 350;
            ulong[] sharedVmos = new ulong[8];
            ulong[] chanA = new ulong[4];
            ulong[] chanB = new ulong[4];

            for (int i = 0; i < sharedVmos.Length; i++)
            {
                Assert(VmoStore.Create(root, PageTables.Page4K * 2UL, 0UL, out sharedVmos[i]) == KernelStatus.Ok, "Shared VMO create failed");
            }
            for (int i = 0; i < chanA.Length; i++)
            {
                Assert(ChannelStore.CreateChannel(root, sharedVmos[i], 16u, out chanA[i], out chanB[i]) == KernelStatus.Ok, "Shared channel create failed");
            }

            Exception failure = null;
            int readyCount = 0;
            int goFlag = 0;
            Thread[] threads = new Thread[WorkerCount];

            for (int t = 0; t < WorkerCount; t++)
            {
                int workerId = t;
                threads[t] = new Thread(() =>
                {
                    try
                    {
                        ulong localRng = seed ^ ((ulong)(workerId + 1) * 0x9E37_79B9_7F4A_7C15UL);
                        Interlocked.Increment(ref readyCount);
                        while (Volatile.Read(ref goFlag) == 0)
                        {
                            Thread.Yield();
                        }

                        ulong myVaddr = RaceVirtBase + ((ulong)workerId * 0x10_0000UL);
                        for (int step = 0; step < OpsPerWorker; step++)
                        {
                            ulong op = NextRand(ref localRng) % 7UL;
                            ulong targetVmo = sharedVmos[(int)(NextRand(ref localRng) % (ulong)sharedVmos.Length)];

                            if (op == 0UL)
                            {
                                ulong prot = (NextRand(ref localRng) % 4UL) switch
                                {
                                    0UL => (ulong)MapProt.Read,
                                    1UL => (ulong)(MapProt.Read | MapProt.Write),
                                    2UL => (ulong)(MapProt.Read | MapProt.Execute),
                                    _ => (ulong)(MapProt.Read | MapProt.Write | MapProt.Execute)
                                };
                                if ((NextRand(ref localRng) & 1UL) != 0UL)
                                {
                                    prot |= (ulong)MapProt.Replace;
                                }
                                KernelStatus st = SyscallContractCore.DispatchVmoMap(root, 0UL, targetVmo, myVaddr, 0UL, PageTables.Page4K, prot, out _);
                                if ((prot & (ulong)(MapProt.Write | MapProt.Execute)) == (ulong)(MapProt.Write | MapProt.Execute))
                                {
                                    Assert(st == KernelStatus.WxViolation, "Concurrent W+X map must always return WxViolation");
                                }
                            }
                            else if (op == 1UL)
                            {
                                SyscallContractCore.DispatchVmoMap(root, 0UL, targetVmo, myVaddr, 0UL, PageTables.Page4K, (ulong)MapProt.None, out _);
                            }
                            else if (op == 2UL)
                            {
                                if (SyscallContractCore.DispatchCapGrant(root, targetVmo, (ulong)(RightsMask.Read | RightsMask.Map | RightsMask.Transfer), out ulong derived) == KernelStatus.Ok)
                                {
                                    int chIdx = (int)(NextRand(ref localRng) % (ulong)chanA.Length);
                                    if (ChannelStore.TransferHandle(root, chanA[chIdx], derived, (ulong)step, out _) != KernelStatus.Ok)
                                    {
                                        SyscallContractCore.DispatchCapRevoke(root, derived, 1UL, (ulong)step);
                                    }
                                }
                            }
                            else if (op == 3UL)
                            {
                                int chIdx = (int)(NextRand(ref localRng) % (ulong)chanB.Length);
                                if (ChannelStore.TransferHandle(root, chanB[chIdx], 0UL, (ulong)step, out ulong recvd) == KernelStatus.Ok && recvd != 0UL)
                                {
                                    SyscallContractCore.DispatchCapRevoke(root, recvd, 1UL, (ulong)step);
                                }
                            }
                            else if (op == 4UL)
                            {
                                SyscallContractCore.DispatchCapRevoke(root, targetVmo, 0UL, (ulong)step);
                            }
                            else if (op == 5UL)
                            {
                                ulong packedQuota = (4UL << 32) | 32UL;
                                KernelStatus tSt = SyscallContractCore.DispatchTaskCreate(
                                    root,
                                    (ulong)TaskFlags.ResourceQuota,
                                    0UL,
                                    0UL,
                                    0UL,
                                    out ulong childCap,
                                    out _,
                                    quotaMaxFrames: 32UL,
                                    quotaHandlesThreads: packedQuota);
                                if (tSt == KernelStatus.Ok && childCap != 0UL)
                                {
                                    SyscallContractCore.DispatchCapRevoke(root, childCap, 0UL, (ulong)step);
                                }
                            }
                            else
                            {
                                if (VmoStore.Create(root, PageTables.Page4K, 0UL, out ulong ephem) == KernelStatus.Ok)
                                {
                                    SyscallContractCore.DispatchVmoMap(root, 0UL, ephem, myVaddr + 0x4000UL, 0UL, PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Write), out _);
                                    SyscallContractCore.DispatchVmoMap(root, 0UL, ephem, myVaddr + 0x4000UL, 0UL, PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Execute | MapProt.Replace), out _);
                                    SyscallContractCore.DispatchCapRevoke(root, ephem, 1UL, (ulong)step);
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Interlocked.CompareExchange(ref failure, ex, null);
                    }
                });
                threads[t].Start();
            }

            while (Volatile.Read(ref readyCount) < WorkerCount)
            {
                Thread.Yield();
            }
            Volatile.Write(ref goFlag, 1);

            for (int t = 0; t < WorkerCount; t++)
            {
                threads[t].Join();
            }
            if (failure != null)
            {
                throw new InvalidOperationException($"16-thread race storm worker failed: {failure.Message}", failure);
            }

            TaskManager.DestroyHostTask(root);
            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && finalAudit.FrameAccountingDelta == 0UL && finalAudit.RwxViolations == 0UL && finalAudit.SupervisorBoundaryViolations == 0UL,
                $"16-thread capability/quota race storm failed audit (delta={finalAudit.FrameAccountingDelta} rwx={finalAudit.RwxViolations} sup={finalAudit.SupervisorBoundaryViolations})");
        }
    }
}
