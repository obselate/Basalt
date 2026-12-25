using System;
using System.Buffers.Binary;
using System.Text;
using System.Threading;
using Basalt.Kernel;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Io;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.ZeroCore;

namespace Basalt.Kernel.Tests
{
    /// <summary>Suite 25 covering adversarial multi-vendor ACPI FADT/DSDT S5, DMAR/IVRS/IORT/MCFG/MADT corpora, FlightRecorder integrity, and Version 4-L QR Code Reed-Solomon verification.</summary>
    internal static unsafe class AdversarialAcpiCorpusTests
    {
        /// <summary>Executes all adversarial ACPI, FlightRecorder, and QR code host unit verification suites.</summary>
        internal static void RunAll()
        {
            VerifyAcpiFadtAndDsdtS5Variants();
            VerifyAdversarialAcpiIommuAndMadtCorpus();
            VerifyFlightRecorderRingAndCrc32();
            VerifyQrCodeV4MatrixAndReedSolomonSyndromes();
            VerifyBootOptionsHwCheckProfile();
            VerifyBootOptionsOverflowAndLongUtf16();
            VerifyQrCodeV4RejectsOversizedPayload();
            VerifyFlightRecorderConcurrentRace();
            VerifyAcpiIommuDynamicGrowthAndIvhdUpgrade();
            Console.WriteLine("[HOST-TEST] Suite 25 (Adversarial ACPI corpus + S5 + FlightRecorder + QrCodeV4 RS) ok");
        }

        /// <summary>Verifies ACPI FADT and DSDT \_S5_ parsing across QEMU ICH9, Intel X_PM1a override, AMD Zen, HW-Reduced SoC, and malformed adversarial inputs.</summary>
        private static void VerifyAcpiFadtAndDsdtS5Variants()
        {
            byte[] fadtIch9 = BuildFadt(244, hwReduced: false, pm1a: 0x0604u, pm1b: 0u, xPm1a: 0UL, xPm1b: 0UL, slpCtlSpace: 0, slpCtlAddr: 0UL);
            byte[] dsdtIch9 = BuildDsdt([0x08, (byte)'_', (byte)'S', (byte)'5', (byte)'_', 0x12, 0x06, 0x04, 0x00, 0x00, 0x00, 0x00]);
            fixed (byte* fPtr = fadtIch9)
            fixed (byte* dPtr = dsdtIch9)
            {
                Assert(AcpiFadtS5.TryParseFadtAndDsdt(fPtr, (uint)fadtIch9.Length, dPtr, (uint)dsdtIch9.Length, out AcpiS5Config cfg), "ICH9 S5 parse failed");
                Assert(cfg.Valid && !cfg.HwReduced && cfg.Pm1aCntPort == 0x0604 && cfg.Pm1bCntPort == 0 && cfg.SlpTypA == 0 && cfg.SlpTypB == 0, "ICH9 S5 decoded values mismatch");
            }

            byte[] fadtIntel = BuildFadt(276, hwReduced: false, pm1a: 0x0404u, pm1b: 0u, xPm1a: 0x1804UL, xPm1b: 0x1808UL, slpCtlSpace: 0, slpCtlAddr: 0UL);
            byte[] dsdtIntel = BuildDsdt([0x08, (byte)'\\', (byte)'_', (byte)'S', (byte)'5', (byte)'_', 0x12, 0x48, 0x00, 0x04, 0x0A, 0x05, 0x0A, 0x07, 0x00, 0x00]);
            fixed (byte* fPtr = fadtIntel)
            fixed (byte* dPtr = dsdtIntel)
            {
                Assert(AcpiFadtS5.TryParseFadtAndDsdt(fPtr, (uint)fadtIntel.Length, dPtr, (uint)dsdtIntel.Length, out AcpiS5Config cfg), "Intel X_PM1a S5 parse failed");
                Assert(cfg.Valid && cfg.Pm1aCntPort == 0x1804 && cfg.Pm1bCntPort == 0x1808 && cfg.SlpTypA == 5 && cfg.SlpTypB == 7, "Intel X_PM1a override values mismatch");
            }

            byte[] fadtAmd = BuildFadt(244, hwReduced: false, pm1a: 0x0804u, pm1b: 0u, xPm1a: 0UL, xPm1b: 0UL, slpCtlSpace: 0, slpCtlAddr: 0UL);
            byte[] dsdtAmd = BuildDsdt([0x0D, (byte)'_', (byte)'S', (byte)'5', (byte)'_', 0x00, 0x08, (byte)'_', (byte)'S', (byte)'5', (byte)'_', 0x12, 0x05, 0x02, 0x0A, 0x05, 0x01]);
            fixed (byte* fPtr = fadtAmd)
            fixed (byte* dPtr = dsdtAmd)
            {
                Assert(AcpiFadtS5.TryParseFadtAndDsdt(fPtr, (uint)fadtAmd.Length, dPtr, (uint)dsdtAmd.Length, out AcpiS5Config cfg), "AMD S5 parse failed after decoy string");
                Assert(cfg.Valid && cfg.Pm1aCntPort == 0x0804 && cfg.SlpTypA == 5 && cfg.SlpTypB == 1, "AMD S5 values mismatch");
            }

            byte[] fadtHwrMmio = BuildFadt(276, hwReduced: true, pm1a: 0u, pm1b: 0u, xPm1a: 0UL, xPm1b: 0UL, slpCtlSpace: 0, slpCtlAddr: 0xFED80804UL);
            fixed (byte* fPtr = fadtHwrMmio)
            fixed (byte* dPtr = dsdtIntel)
            {
                Assert(AcpiFadtS5.TryParseFadtAndDsdt(fPtr, (uint)fadtHwrMmio.Length, dPtr, (uint)dsdtIntel.Length, out AcpiS5Config cfg), "HW-Reduced MMIO S5 parse failed");
                Assert(cfg.Valid && cfg.HwReduced && cfg.SleepControlSpace == 0 && cfg.SleepControlAddr == 0xFED80804UL && cfg.SlpTypA == 5, "HW-Reduced MMIO values mismatch");
            }

            byte[] fadtBadCsum = (byte[])fadtIch9.Clone();
            fadtBadCsum[64] ^= 0x01;
            fixed (byte* fPtr = fadtBadCsum)
            fixed (byte* dPtr = dsdtIch9)
            {
                Assert(!AcpiFadtS5.TryParseFadtAndDsdt(fPtr, (uint)fadtBadCsum.Length, dPtr, (uint)dsdtIch9.Length, out _), "Bad FADT checksum must be rejected");
            }

            byte[] dsdtTruncPkg = BuildDsdt([0x08, (byte)'_', (byte)'S', (byte)'5', (byte)'_', 0x12, 0x3F, 0x04, 0x0A, 0x05]);
            fixed (byte* fPtr = fadtIch9)
            fixed (byte* dPtr = dsdtTruncPkg)
            {
                Assert(!AcpiFadtS5.TryParseFadtAndDsdt(fPtr, (uint)fadtIch9.Length, dPtr, (uint)dsdtTruncPkg.Length, out _), "Out-of-bounds AML PkgLength must be rejected");
            }

            byte[] dsdtDecoyOnly = BuildDsdt([0x0D, (byte)'_', (byte)'S', (byte)'5', (byte)'_', 0x00, 0x00, 0x00, 0x00]);
            fixed (byte* fPtr = fadtIch9)
            fixed (byte* dPtr = dsdtDecoyOnly)
            {
                Assert(!AcpiFadtS5.TryParseFadtAndDsdt(fPtr, (uint)fadtIch9.Length, dPtr, (uint)dsdtDecoyOnly.Length, out _), "String-literal decoy _S5_ must be rejected");
            }
        }

        /// <summary>Exercises AcpiMadt, AcpiIommu, and AcpiFadtS5 against a synthetic multi-vendor adversarial ACPI corpus placed in the host physical arena.</summary>
        private static void VerifyAdversarialAcpiIommuAndMadtCorpus()
        {
            KernelPlatform.ResetArena();
            ulong basePhys = 0x0040_0000UL;
            ulong rsdpPhys = basePhys;
            ulong xsdtPhys = basePhys + 0x1000UL;
            ulong madtPhys = basePhys + 0x2000UL;
            ulong mcfgPhys = basePhys + 0x4000UL;
            ulong dmarPhys = basePhys + 0x5000UL;
            ulong ivrsPhys = basePhys + 0x7000UL;
            ulong fadtPhys = basePhys + 0x9000UL;
            ulong dsdtPhys = basePhys + 0xA000UL;

            byte[] madt = BuildSparseX2ApicMadt(bspApicId: 0x102u, extraX2Ids: [0x100u, 0x102u, 0x140u, 0x200u, 0xFFFF_FFFFu]);
            byte[] mcfg = BuildMultiSegmentMcfgWithTruncatedTail();
            byte[] dmar = BuildMultiDrhdDmarWithOverlappingRmrr();
            byte[] ivrs = BuildMixedIvrsWithTruncatedTail();
            byte[] dsdt = BuildDsdt([0x08, (byte)'_', (byte)'S', (byte)'5', (byte)'_', 0x12, 0x06, 0x04, 0x0A, 0x05, 0x0A, 0x05]);
            byte[] fadt = BuildFadtWithDsdt(276, dsdtPhys, pm1a: 0x0604u);

            CopyToArena(madtPhys, madt);
            CopyToArena(mcfgPhys, mcfg);
            CopyToArena(dmarPhys, dmar);
            CopyToArena(ivrsPhys, ivrs);
            CopyToArena(fadtPhys, fadt);
            CopyToArena(dsdtPhys, dsdt);

            byte[] xsdt = BuildXsdt([madtPhys, mcfgPhys, dmarPhys, fadtPhys]);
            CopyToArena(xsdtPhys, xsdt);
            byte[] rsdp = BuildRsdp(xsdtPhys);
            CopyToArena(rsdpPhys, rsdp);

            Assert(AcpiMadt.ParseFromRsdp(rsdpPhys, 0x102u), "Sparse x2APIC MADT parse failed");
            Assert(AcpiMadt.HasX2ApicEntries && AcpiMadt.DiscoveredCpuCount == 4u, $"Expected 4 unique enabled x2APIC CPUs, got {AcpiMadt.DiscoveredCpuCount}");
            Assert(AcpiMadt.GetApicId(0u) == 0x102u, "BSP x2APIC ID must stay in slot 0");
            AcpiMadt.SyncBspApicId(0x140u);
            Assert(AcpiMadt.GetApicId(0u) == 0x140u && AcpiMadt.DiscoveredCpuCount == 3u, "SyncBspApicId must compact duplicate slot cleanly");

            PhysicalAllocator.InitializeFromRange(0x0100_0000UL, KernelPlatform.ArenaSize);
            Assert(AcpiIommu.ParseFromRsdp(rsdpPhys), "Multi-segment MCFG + multi-DRHD DMAR parse failed");
            Assert(AcpiIommu.McfgSegmentCount == 2u, $"Expected 2 valid MCFG segments (ignoring truncated tail), got {AcpiIommu.McfgSegmentCount}");
            Assert(AcpiIommu.DmarFound && AcpiIommu.DrhdCount == 2u, $"Expected 2 DRHD units, got {AcpiIommu.DrhdCount}");
            Assert(AcpiFadtS5.ParseFromRsdp(rsdpPhys) && AcpiFadtS5.Current.Valid && AcpiFadtS5.Current.SlpTypA == 5, "Arena XSDT->FACP->DSDT S5 parse failed");

            byte[] xsdtAmd = BuildXsdt([mcfgPhys, ivrsPhys]);
            CopyToArena(xsdtPhys, xsdtAmd);
            Assert(AcpiIommu.ParseFromRsdp(rsdpPhys), "Mixed 0x10/0x11/0x40 IVRS parse failed");
            Assert(AcpiIommu.IvrsFound && AcpiIommu.IvhdCount >= 2u, $"Expected >= 2 IVHD units from mixed IVRS corpus, got {AcpiIommu.IvhdCount}");
        }

        /// <summary>Verifies 4 KB BFLT0001 flight recorder ring wrap-around, IEEE CRC-32 validation, tamper detection, and QR payload length.</summary>
        private static void VerifyFlightRecorderRingAndCrc32()
        {
            FlightRecorder.Reset(0x8664);
            FlightRecorder.UpdatePlatformState(bootSlot: 1, secureBoot: 1, setupMode: 0, hwCompat: 1, onlineCpus: 12u, cycleHz: 3_600_000_000UL, iommuBackend: 1, iommuUnits: 2, pcieDevices: 19);
            for (ulong i = 0; i < 80UL; i++)
            {
                FlightRecorder.Record(1000UL + i, FlightRecorder.PackTag4('B', 'O', 'O', 'T'), FlightRecorder.PackTag4('S', 'T', 'E', 'P'), i, i * 2UL);
            }
            FlightRecorder.RecordFault(9999UL, FlightRecorder.PackTag4('T', 'R', 'A', 'P'), 14UL, 0x2UL, 0x0000_0001_4000_1234UL);

            byte[] page = new byte[4096];
            fixed (byte* p = page)
            {
                FlightRecorder.CopyFinalizedPage(p, "HWCOMPAT", 0x3FUL);
                Assert(FlightRecorder.ValidateSnapshot(p), "Valid finalized BFLT0001 snapshot failed ValidateSnapshot");
                FlightRecorderPage* hdr = (FlightRecorderPage*)p;
                Assert(hdr->Magic == FlightRecorderPage.ExpectedMagic, "BFLT0001 magic mismatch");
                Assert(hdr->RecordWriteSeq == 81u, $"Expected 81 recorded events after wrap, got {hdr->RecordWriteSeq}");
                Assert(hdr->FaultRip == 0x0000_0001_4000_1234UL, "Recorded FaultRip mismatch");

                byte* qrBuf = stackalloc byte[96];
                int qrLen = FlightRecorder.BuildQrPayload(qrBuf, 96, "HWCOMPAT", 0x3FUL);
                Assert(qrLen > 24 && qrLen <= QrCodeV4.MaxPayloadBytes, $"QR payload length out of Version 4-L range: {qrLen}");
                string qrText = Encoding.ASCII.GetString(qrBuf, qrLen);
                Assert(qrText.StartsWith("BASALT1|X64|HWCOMPAT|0000003F|VTD|C12|P19|", StringComparison.Ordinal), $"Unexpected QR payload prefix: {qrText}");

                p[FlightRecorderPage.SummaryByteOffset + 5] ^= 0x01;
                Assert(!FlightRecorder.ValidateSnapshot(p), "1-bit tampered BFLT0001 snapshot must fail CRC-32 check");
            }
        }

        /// <summary>Verifies Version 4-L QR Code matrix structure (finders, timing, alignment, dark module) and GF(256) Reed-Solomon syndromes S_0..S_19 == 0.</summary>
        private static void VerifyQrCodeV4MatrixAndReedSolomonSyndromes()
        {
            byte[] payload = Encoding.ASCII.GetBytes("BASALT1|X64|HWCOMPAT|0000003F|VTD|C12|P19|DEADBEEF");
            byte[] codewords = new byte[QrCodeV4.TotalCodewordCount];
            fixed (byte* pPayload = payload)
            fixed (byte* pCw = codewords)
            {
                QrCodeV4.BuildCodewords(pPayload, payload.Length, pCw);
                Assert((codewords[0] >> 4) == 0x4, "Byte mode indicator must be 0100");
                byte alpha = 1;
                for (int j = 0; j < QrCodeV4.EccCodewordCount; j++)
                {
                    byte syndrome = 0;
                    for (int k = 0; k < QrCodeV4.TotalCodewordCount; k++)
                    {
                        syndrome = (byte)(QrCodeV4.GfMul(syndrome, alpha) ^ codewords[k]);
                    }
                    Assert(syndrome == 0, $"Reed-Solomon GF(256) syndrome S_{j} non-zero (0x{syndrome:X2})");
                    alpha = QrCodeV4.GfMul(alpha, 2);
                }

                Assert(QrCodeV4.Encode(pPayload, payload.Length, out QrMatrix33 matrix), "QrCodeV4.Encode returned false");
                Assert(QrCodeV4.GetModule(in matrix, 0, 0) && QrCodeV4.GetModule(in matrix, 3, 3) && !QrCodeV4.GetModule(in matrix, 1, 1), "Top-left finder pattern invalid");
                Assert(QrCodeV4.GetModule(in matrix, 26, 0) && QrCodeV4.GetModule(in matrix, 29, 3) && !QrCodeV4.GetModule(in matrix, 27, 1), "Top-right finder pattern invalid");
                Assert(QrCodeV4.GetModule(in matrix, 0, 26) && QrCodeV4.GetModule(in matrix, 3, 29) && !QrCodeV4.GetModule(in matrix, 1, 27), "Bottom-left finder pattern invalid");
                Assert(QrCodeV4.GetModule(in matrix, 24, 24) && !QrCodeV4.GetModule(in matrix, 23, 24) && QrCodeV4.GetModule(in matrix, 22, 22), "Version 4 alignment pattern at (24,24) invalid");
                Assert(QrCodeV4.GetModule(in matrix, 8, 25), "Version 4 dark module (8,25) must be set");
                Assert(QrCodeV4.GetModule(in matrix, 8, 6) && !QrCodeV4.GetModule(in matrix, 9, 6), "Timing pattern alternation invalid");
            }
        }

        /// <summary>Verifies BootOptions parsing for profile=hwcheck with interactive default and explicit auto_halt=1 override.</summary>
        private static void VerifyBootOptionsHwCheckProfile()
        {
            BootConfig cfg = BootOptions.CreateDefault();
            byte[] optInteractive = Encoding.ASCII.GetBytes("root=SUPERVISOR profile=hwcheck");
            fixed (byte* p = optInteractive)
            {
                Assert(BootOptions.ParseAscii(p, optInteractive.Length, BootConfigSource.BootCfgFile, ref cfg), "profile=hwcheck failed to parse");
                Assert(cfg.Profile == 11u && cfg.HardwareCompat == 1 && cfg.AutoHalt == 0, "profile=hwcheck must set HardwareCompat=1 while keeping AutoHalt=0 by default");
            }

            BootConfig cfgAuto = BootOptions.CreateDefault();
            byte[] optAuto = Encoding.ASCII.GetBytes("root=SUPERVISOR profile=hwcheck auto_halt=1");
            fixed (byte* p = optAuto)
            {
                Assert(BootOptions.ParseAscii(p, optAuto.Length, BootConfigSource.BootCfgFile, ref cfgAuto), "profile=hwcheck auto_halt=1 failed to parse");
                Assert(cfgAuto.Profile == 11u && cfgAuto.HardwareCompat == 1 && cfgAuto.AutoHalt == 1, "profile=hwcheck auto_halt=1 must enable both HardwareCompat and AutoHalt");
            }
        }

        /// <summary>Verifies F11 ulong overflow rejection and F12 zero-truncation UTF-16 LoadOptions parsing past 512 characters.</summary>
        private static void VerifyBootOptionsOverflowAndLongUtf16()
        {
            BootConfig cfg = BootOptions.CreateDefault();
            ulong origSeed = cfg.Seed;
            byte[] overflowBytes = Encoding.ASCII.GetBytes("profile=18446744073709551616 seed=18446744073709551617 auto_halt=18446744073709551616 seed=0x10000000000000000");
            fixed (byte* p = overflowBytes)
            {
                Assert(!BootOptions.ParseAscii(p, overflowBytes.Length, BootConfigSource.LoadOptions, ref cfg), "Overflowed numeric options must not be accepted");
                Assert(cfg.Profile == 0u && cfg.Seed == origSeed && cfg.AutoHalt == 0, "Overflowed numeric options must leave config unchanged");
            }

            byte[] maxBytes = Encoding.ASCII.GetBytes("seed=18446744073709551615");
            fixed (byte* p = maxBytes)
            {
                Assert(BootOptions.ParseAscii(p, maxBytes.Length, BootConfigSource.LoadOptions, ref cfg), "ulong.MaxValue seed must parse cleanly");
                Assert(cfg.Seed == ulong.MaxValue, "Parsed seed must equal ulong.MaxValue");
            }

            BootConfig longCfg = BootOptions.CreateDefault();
            string longOpt = new string(' ', 560) + "kpti=on";
            fixed (char* p = longOpt)
            {
                Assert(BootOptions.ParseUtf16(p, longOpt.Length, BootConfigSource.LoadOptions, ref longCfg), "UTF-16 LoadOptions past 512 chars must parse");
                Assert(longCfg.ForceKpti == 1, "kpti=on past char 512 must not be truncated");
            }
        }

        /// <summary>Verifies F49 QrCodeV4.Encode accepts 78 bytes and rejects 79 bytes instead of silently truncating.</summary>
        private static void VerifyQrCodeV4RejectsOversizedPayload()
        {
            byte[] exact = new byte[QrCodeV4.MaxPayloadBytes];
            byte[] tooLong = new byte[QrCodeV4.MaxPayloadBytes + 1];
            for (int i = 0; i < tooLong.Length; i++)
            {
                tooLong[i] = (byte)('A' + (i % 26));
                if (i < exact.Length)
                {
                    exact[i] = tooLong[i];
                }
            }
            fixed (byte* pExact = exact)
            fixed (byte* pLong = tooLong)
            {
                Assert(QrCodeV4.Encode(pExact, exact.Length, out _), "78-byte payload must encode cleanly");
                Assert(!QrCodeV4.Encode(pLong, tooLong.Length, out _), "79-byte payload must return false");
            }
        }

        /// <summary>Verifies F17 FlightRecorder concurrent Record and FinalizeSnapshot maintain valid IEEE CRC-32 across 4 threads.</summary>
        private static void VerifyFlightRecorderConcurrentRace()
        {
            FlightRecorder.Reset(0x8664);
            int failures = 0;
            ManualResetEventSlim go = new ManualResetEventSlim(false);
            Thread[] threads = new Thread[4];
            for (int t = 0; t < threads.Length; t++)
            {
                int tid = t;
                threads[t] = new Thread(() =>
                {
                    byte[] localSnap = new byte[4096];
                    go.Wait();
                    fixed (byte* p = localSnap)
                    {
                        for (int i = 0; i < 500; i++)
                        {
                            FlightRecorder.Record((ulong)i, FlightRecorder.PackTag4('R', 'A', 'C', 'E'), (uint)tid, (ulong)i, (ulong)tid);
                            if ((i & 7) == 0)
                            {
                                FlightRecorder.CopyFinalizedPage(p, "RACE", (ulong)i);
                                if (!FlightRecorder.ValidateSnapshot(p))
                                {
                                    Interlocked.Increment(ref failures);
                                }
                            }
                        }
                    }
                });
                threads[t].Start();
            }
            go.Set();
            for (int t = 0; t < threads.Length; t++)
            {
                Assert(threads[t].Join(10000), "FlightRecorder race worker timed out");
            }
            Assert(failures == 0, $"FlightRecorder CRC race detected {failures} failures");
        }

        /// <summary>Verifies F50, F51, F52, F57, F58, F59, F60, and F61 dynamic AcpiIommu growth, IVHD upgrade past 8 units, and IORT ITS resolution without fixed caps.</summary>
        private static void VerifyAcpiIommuDynamicGrowthAndIvhdUpgrade()
        {
            KernelPlatform.ResetArena();
            PhysicalAllocator.InitializeFromRange(0x0040_0000UL, KernelPlatform.ArenaSize);
            AcpiIommu.Reset();

            byte[] mcfg5 = new byte[44 + (5 * 16)];
            Encoding.ASCII.GetBytes("MCFG").CopyTo(mcfg5, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(mcfg5.AsSpan(4, 4), (uint)mcfg5.Length);
            mcfg5[8] = 1;
            for (int i = 0; i < 5; i++)
            {
                int o = 44 + (i * 16);
                BinaryPrimitives.WriteUInt64LittleEndian(mcfg5.AsSpan(o, 8), 0xB000_0000UL + ((ulong)i * 0x1000_0000UL));
                BinaryPrimitives.WriteUInt16LittleEndian(mcfg5.AsSpan(o + 8, 2), (ushort)i);
                mcfg5[o + 10] = 0;
                mcfg5[o + 11] = 0x0F;
            }
            mcfg5[9] = ComputeComplement(mcfg5, mcfg5.Length);
            fixed (byte* p = mcfg5)
            {
                AcpiIommu.ParseMcfgTable(p, (uint)mcfg5.Length);
            }
            Assert(AcpiIommu.McfgSegmentCount == 5u && !AcpiIommu.McfgOverflowed, $"Expected 5 MCFG segments, got {AcpiIommu.McfgSegmentCount}");

            byte[] dmar17 = new byte[48 + (17 * 16) + (17 * 24)];
            Encoding.ASCII.GetBytes("DMAR").CopyTo(dmar17, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(dmar17.AsSpan(4, 4), (uint)dmar17.Length);
            dmar17[8] = 1;
            dmar17[36] = 38;
            int dOff = 48;
            for (int i = 0; i < 17; i++)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(dmar17.AsSpan(dOff, 2), 0);
                BinaryPrimitives.WriteUInt16LittleEndian(dmar17.AsSpan(dOff + 2, 2), 16);
                BinaryPrimitives.WriteUInt16LittleEndian(dmar17.AsSpan(dOff + 6, 2), (ushort)i);
                BinaryPrimitives.WriteUInt64LittleEndian(dmar17.AsSpan(dOff + 8, 8), 0xFED9_0000UL + ((ulong)i * 0x1000UL));
                dOff += 16;
            }
            for (int i = 0; i < 17; i++)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(dmar17.AsSpan(dOff, 2), 1);
                BinaryPrimitives.WriteUInt16LittleEndian(dmar17.AsSpan(dOff + 2, 2), 24);
                BinaryPrimitives.WriteUInt16LittleEndian(dmar17.AsSpan(dOff + 6, 2), (ushort)i);
                BinaryPrimitives.WriteUInt64LittleEndian(dmar17.AsSpan(dOff + 8, 8), 0x7000_0000UL + ((ulong)i * 0x10000UL));
                BinaryPrimitives.WriteUInt64LittleEndian(dmar17.AsSpan(dOff + 16, 8), 0x7000_0FFFUL + ((ulong)i * 0x10000UL));
                dOff += 24;
            }
            dmar17[9] = ComputeComplement(dmar17, dmar17.Length);
            fixed (byte* p = dmar17)
            {
                AcpiIommu.ParseDmarTable(p, (uint)dmar17.Length);
            }
            Assert(AcpiIommu.DrhdCount == 17u && !AcpiIommu.DrhdOverflowed, $"Expected 17 DRHD units, got {AcpiIommu.DrhdCount}");
            Assert(AcpiIommu.RmrrRegionCount == 17u && !AcpiIommu.RmrrOverflowed, $"Expected 17 DMAR RMRR regions, got {AcpiIommu.RmrrRegionCount}");

            AcpiIommu.Reset();
            byte[] ivrs = new byte[48 + (8 * 24) + 40 + (17 * 32)];
            Encoding.ASCII.GetBytes("IVRS").CopyTo(ivrs, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(ivrs.AsSpan(4, 4), (uint)ivrs.Length);
            ivrs[8] = 2;
            int vOff = 48;
            for (int i = 0; i < 8; i++)
            {
                ivrs[vOff] = 0x10;
                BinaryPrimitives.WriteUInt16LittleEndian(ivrs.AsSpan(vOff + 2, 2), 24);
                BinaryPrimitives.WriteUInt64LittleEndian(ivrs.AsSpan(vOff + 8, 8), 0xFEDC_0000UL + ((ulong)i * 0x4000UL));
                BinaryPrimitives.WriteUInt16LittleEndian(ivrs.AsSpan(vOff + 16, 2), 0);
                vOff += 24;
            }
            ivrs[vOff] = 0x11;
            BinaryPrimitives.WriteUInt16LittleEndian(ivrs.AsSpan(vOff + 2, 2), 40);
            BinaryPrimitives.WriteUInt64LittleEndian(ivrs.AsSpan(vOff + 8, 8), 0xFEDC_0000UL);
            BinaryPrimitives.WriteUInt16LittleEndian(ivrs.AsSpan(vOff + 16, 2), 0);
            BinaryPrimitives.WriteUInt64LittleEndian(ivrs.AsSpan(vOff + 24, 8), 0x1234_5678_9ABC_DEF0UL);
            vOff += 40;
            for (int i = 0; i < 17; i++)
            {
                ivrs[vOff] = 0x20;
                ivrs[vOff + 1] = 0x01;
                BinaryPrimitives.WriteUInt16LittleEndian(ivrs.AsSpan(vOff + 2, 2), 32);
                BinaryPrimitives.WriteUInt64LittleEndian(ivrs.AsSpan(vOff + 16, 8), 0x8000_0000UL + ((ulong)i * 0x10000UL));
                BinaryPrimitives.WriteUInt64LittleEndian(ivrs.AsSpan(vOff + 24, 8), 0x1000UL);
                vOff += 32;
            }
            ivrs[9] = ComputeComplement(ivrs, ivrs.Length);
            fixed (byte* p = ivrs)
            {
                AcpiIommu.ParseIvrsTable(p, (uint)ivrs.Length);
            }
            Assert(AcpiIommu.IvhdCount == 8u && !AcpiIommu.IvhdOverflowed, $"Expected 8 upgraded IVHD units, got {AcpiIommu.IvhdCount}");
            IvrsIvhdUnit* unit0 = AcpiIommu.GetIvhdUnit(0u);
            Assert(unit0 != null && unit0->BlockType == 0x11 && unit0->EfrImage == 0x1234_5678_9ABC_DEF0UL, "IVHD 0x11 upgrade after 8 units was dropped");
            Assert(AcpiIommu.RmrrRegionCount == 17u && !AcpiIommu.RmrrOverflowed, $"Expected 17 IVMD regions, got {AcpiIommu.RmrrRegionCount}");

            AcpiIommu.Reset();
            int itsCount = 17;
            int smmuCount = 9;
            int pciMapCount = 33;
            int pciRcLen = 32 + (pciMapCount * 20);
            int iortLen = 48 + (itsCount * 24) + (smmuCount * 60) + pciRcLen;
            byte[] iort = new byte[iortLen];
            Encoding.ASCII.GetBytes("IORT").CopyTo(iort, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(4, 4), (uint)iort.Length);
            iort[8] = 3;
            BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(36, 4), (uint)(itsCount + smmuCount + 1));
            BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(40, 4), 48u);
            int iOff = 48;
            int lastItsOff = 0;
            for (int i = 0; i < itsCount; i++)
            {
                lastItsOff = iOff;
                iort[iOff] = 0;
                BinaryPrimitives.WriteUInt16LittleEndian(iort.AsSpan(iOff + 1, 2), 24);
                BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(iOff + 16, 4), 1u);
                BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(iOff + 20, 4), (uint)(100 + i));
                iOff += 24;
            }
            for (int i = 0; i < smmuCount; i++)
            {
                iort[iOff] = 4;
                BinaryPrimitives.WriteUInt16LittleEndian(iort.AsSpan(iOff + 1, 2), 60);
                BinaryPrimitives.WriteUInt64LittleEndian(iort.AsSpan(iOff + 16, 8), 0x0905_0000UL + ((ulong)i * 0x10_0000UL));
                iOff += 60;
            }
            iort[iOff] = 2;
            BinaryPrimitives.WriteUInt16LittleEndian(iort.AsSpan(iOff + 1, 2), (ushort)pciRcLen);
            BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(iOff + 8, 4), (uint)pciMapCount);
            BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(iOff + 12, 4), 32u);
            BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(iOff + 28, 4), 0u);
            for (int m = 0; m < pciMapCount; m++)
            {
                int mo = iOff + 32 + (m * 20);
                BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(mo + 0, 4), (uint)(m * 8));
                BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(mo + 4, 4), 0u);
                BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(mo + 8, 4), (uint)(m * 8));
                BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(mo + 12, 4), (uint)lastItsOff);
                BinaryPrimitives.WriteUInt32LittleEndian(iort.AsSpan(mo + 16, 4), 0u);
            }
            iort[9] = ComputeComplement(iort, iort.Length);
            fixed (byte* p = iort)
            {
                AcpiIommu.ParseIortTable(p, (uint)iort.Length);
            }
            Assert(AcpiIommu.SmmuV3Count == 9u && !AcpiIommu.SmmuV3Overflowed, $"Expected 9 SMMUv3 units, got {AcpiIommu.SmmuV3Count}");
            Assert(AcpiIommu.IortPciMappingCount == 33u && !AcpiIommu.IortPciMappingOverflowed, $"Expected 33 IORT PCI mappings, got {AcpiIommu.IortPciMappingCount}");
            IortPciMapping* map32 = AcpiIommu.GetIortPciMapping(32u);
            Assert(map32 != null && map32->TargetKind == 2 && map32->DirectItsId == 116u, "IORT mapping targeting ITS group #17 must resolve cleanly");
            AcpiIommu.Reset();
        }

        /// <summary>Copies a managed byte array into the host physical arena at <paramref name="physAddr"/>.</summary>
        /// <param name="physAddr">Target physical address inside the 32 MB host arena.</param>
        /// <param name="data">Source bytes.</param>
        private static void CopyToArena(ulong physAddr, byte[] data)
        {
            byte* dst = (byte*)KernelPlatform.PhysToVirt(physAddr);
            for (int i = 0; i < data.Length; i++)
            {
                dst[i] = data[i];
            }
        }

        /// <summary>Builds a checksummed ACPI 2.0 RSDP pointing at <paramref name="xsdtPhys"/>.</summary>
        /// <param name="xsdtPhys">Physical address of XSDT.</param>
        /// <returns>36-byte ACPI 2.0 RSDP.</returns>
        private static byte[] BuildRsdp(ulong xsdtPhys)
        {
            byte[] r = new byte[36];
            Encoding.ASCII.GetBytes("RSD PTR ").CopyTo(r, 0);
            r[15] = 2;
            BinaryPrimitives.WriteUInt32LittleEndian(r.AsSpan(20, 4), 36u);
            BinaryPrimitives.WriteUInt64LittleEndian(r.AsSpan(24, 8), xsdtPhys);
            r[8] = ComputeComplement(r, 20);
            r[32] = ComputeComplement(r, 36);
            return r;
        }

        /// <summary>Builds a checksummed ACPI XSDT containing <paramref name="tableAddrs"/>.</summary>
        /// <param name="tableAddrs">Physical table addresses.</param>
        /// <returns>Checksummed XSDT bytes.</returns>
        private static byte[] BuildXsdt(ulong[] tableAddrs)
        {
            byte[] t = new byte[36 + (tableAddrs.Length * 8)];
            Encoding.ASCII.GetBytes("XSDT").CopyTo(t, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(4, 4), (uint)t.Length);
            t[8] = 1;
            for (int i = 0; i < tableAddrs.Length; i++)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(36 + (i * 8), 8), tableAddrs[i]);
            }
            t[9] = ComputeComplement(t, t.Length);
            return t;
        }

        /// <summary>Builds a checksummed ACPI FADT table with configurable PM1a/PM1b, X_PM1a/X_PM1b, and HW-Reduced SLEEP_CONTROL_REG fields.</summary>
        /// <param name="len">Total FADT byte length (at least 116).</param>
        /// <param name="hwReduced">True to set FADT Flags bit 20.</param>
        /// <param name="pm1a">Legacy PM1a_CNT_BLK I/O port.</param>
        /// <param name="pm1b">Legacy PM1b_CNT_BLK I/O port.</param>
        /// <param name="xPm1a">64-bit X_PM1a_CNT_BLK override I/O port, or 0.</param>
        /// <param name="xPm1b">64-bit X_PM1b_CNT_BLK override I/O port, or 0.</param>
        /// <param name="slpCtlSpace">HW-Reduced SLEEP_CONTROL_REG address space ID.</param>
        /// <param name="slpCtlAddr">HW-Reduced SLEEP_CONTROL_REG address.</param>
        /// <returns>Checksummed FACP byte array.</returns>
        private static byte[] BuildFadt(int len, bool hwReduced, uint pm1a, uint pm1b, ulong xPm1a, ulong xPm1b, byte slpCtlSpace, ulong slpCtlAddr)
        {
            byte[] t = new byte[len];
            Encoding.ASCII.GetBytes("FACP").CopyTo(t, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(4, 4), (uint)len);
            t[8] = 5;
            BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(64, 4), pm1a);
            BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(68, 4), pm1b);
            if (hwReduced)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(112, 4), 1u << 20);
            }
            if (len >= 184 && xPm1a != 0UL)
            {
                t[172] = 1;
                BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(176, 8), xPm1a);
            }
            if (len >= 196 && xPm1b != 0UL)
            {
                t[184] = 1;
                BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(188, 8), xPm1b);
            }
            if (len >= 256 && slpCtlAddr != 0UL)
            {
                t[244] = slpCtlSpace;
                BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(248, 8), slpCtlAddr);
            }
            t[9] = ComputeComplement(t, len);
            return t;
        }

        /// <summary>Builds a checksummed ACPI FADT referencing a DSDT at <paramref name="dsdtPhys"/>.</summary>
        /// <param name="len">Total FADT byte length.</param>
        /// <param name="dsdtPhys">Physical address of the DSDT table.</param>
        /// <param name="pm1a">PM1a_CNT_BLK I/O port.</param>
        /// <returns>Checksummed FACP byte array.</returns>
        private static byte[] BuildFadtWithDsdt(int len, ulong dsdtPhys, uint pm1a)
        {
            byte[] t = BuildFadt(len, hwReduced: false, pm1a: pm1a, pm1b: 0u, xPm1a: 0UL, xPm1b: 0UL, slpCtlSpace: 0, slpCtlAddr: 0UL);
            t[9] = 0;
            BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(40, 4), (uint)dsdtPhys);
            if (len >= 148)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(140, 8), dsdtPhys);
            }
            t[9] = ComputeComplement(t, len);
            return t;
        }

        /// <summary>Builds a checksummed ACPI DSDT wrapping an AML bytecode body.</summary>
        /// <param name="amlBody">AML payload bytes.</param>
        /// <returns>Checksummed DSDT byte array.</returns>
        private static byte[] BuildDsdt(byte[] amlBody)
        {
            byte[] t = new byte[36 + amlBody.Length];
            Encoding.ASCII.GetBytes("DSDT").CopyTo(t, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(4, 4), (uint)t.Length);
            t[8] = 2;
            Buffer.BlockCopy(amlBody, 0, t, 36, amlBody.Length);
            t[9] = ComputeComplement(t, t.Length);
            return t;
        }

        /// <summary>Builds a checksummed MADT with sparse x2APIC IDs and broadcast 0xFFFFFFFF entries.</summary>
        /// <param name="bspApicId">BSP x2APIC ID.</param>
        /// <param name="extraX2Ids">Array of Type-9 x2APIC IDs including duplicates and broadcast sentinel.</param>
        /// <returns>Checksummed MADT byte array.</returns>
        private static byte[] BuildSparseX2ApicMadt(uint bspApicId, uint[] extraX2Ids)
        {
            int len = 44 + (extraX2Ids.Length * 16);
            byte[] t = new byte[len];
            Encoding.ASCII.GetBytes("APIC").CopyTo(t, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(4, 4), (uint)len);
            t[8] = 4;
            BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(36, 4), 0xFEE0_0000u);
            int off = 44;
            for (int i = 0; i < extraX2Ids.Length; i++)
            {
                t[off + 0] = 9;
                t[off + 1] = 16;
                BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(off + 4, 4), extraX2Ids[i]);
                BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(off + 8, 4), 1u);
                off += 16;
            }
            if (bspApicId == 0u)
            {
                t[44 + 4] = 0;
            }
            t[9] = ComputeComplement(t, len);
            return t;
        }

        /// <summary>Builds a multi-segment MCFG table containing 2 valid 16-byte allocations plus a 6-byte truncated tail.</summary>
        /// <returns>Checksummed MCFG byte array.</returns>
        private static byte[] BuildMultiSegmentMcfgWithTruncatedTail()
        {
            int len = 44 + 32 + 6;
            byte[] t = new byte[len];
            Encoding.ASCII.GetBytes("MCFG").CopyTo(t, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(4, 4), (uint)len);
            t[8] = 1;
            BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(44, 8), 0xB000_0000UL);
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(52, 2), 0);
            t[54] = 0;
            t[55] = 0x3F;
            BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(60, 8), 0xC000_0000UL);
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(68, 2), 1);
            t[70] = 0;
            t[71] = 0x1F;
            t[9] = ComputeComplement(t, len);
            return t;
        }

        /// <summary>Builds a multi-DRHD DMAR table with two segments and an RMRR region.</summary>
        /// <returns>Checksummed DMAR byte array.</returns>
        private static byte[] BuildMultiDrhdDmarWithOverlappingRmrr()
        {
            int len = 48 + 16 + 16 + 24;
            byte[] t = new byte[len];
            Encoding.ASCII.GetBytes("DMAR").CopyTo(t, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(4, 4), (uint)len);
            t[8] = 1;
            t[36] = 38;
            t[37] = 1;

            int o = 48;
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 0, 2), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 2, 2), 16);
            t[o + 4] = 1;
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 6, 2), 0);
            BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(o + 8, 8), 0xFED9_0000UL);
            o += 16;

            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 0, 2), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 2, 2), 16);
            t[o + 4] = 1;
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 6, 2), 1);
            BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(o + 8, 8), 0xFED9_1000UL);
            o += 16;

            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 0, 2), 1);
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 2, 2), 24);
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 6, 2), 0);
            BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(o + 8, 8), 0x7A00_0000UL);
            BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(o + 16, 8), 0x7A00_FFFFUL);

            t[9] = ComputeComplement(t, len);
            return t;
        }

        /// <summary>Builds an AMD IVRS table mixing 0x10 and 0x11 IVHD blocks plus a short trailing block.</summary>
        /// <returns>Checksummed IVRS byte array.</returns>
        private static byte[] BuildMixedIvrsWithTruncatedTail()
        {
            int len = 48 + 24 + 40 + 4;
            byte[] t = new byte[len];
            Encoding.ASCII.GetBytes("IVRS").CopyTo(t, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(4, 4), (uint)len);
            t[8] = 2;

            int o = 48;
            t[o + 0] = 0x10;
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 2, 2), 24);
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 4, 2), 0x0002);
            BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(o + 8, 8), 0xFEDC_0000UL);
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 16, 2), 0);
            o += 24;

            t[o + 0] = 0x11;
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 2, 2), 40);
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 4, 2), 0x0004);
            BinaryPrimitives.WriteUInt64LittleEndian(t.AsSpan(o + 8, 8), 0xFEDC_4000UL);
            BinaryPrimitives.WriteUInt16LittleEndian(t.AsSpan(o + 16, 2), 1);

            t[9] = ComputeComplement(t, len);
            return t;
        }

        /// <summary>Computes the byte value needed so the sum of <paramref name="len"/> bytes equals 0 modulo 256.</summary>
        /// <param name="buf">Target ACPI byte array with checksum slot currently zero.</param>
        /// <param name="len">Number of bytes to sum.</param>
        /// <returns>Twos-complement checksum byte.</returns>
        private static byte ComputeComplement(byte[] buf, int len)
        {
            byte sum = 0;
            for (int i = 0; i < len; i++)
            {
                sum = (byte)(sum + buf[i]);
            }
            return (byte)(0 - sum);
        }

        /// <summary>Asserts a Boolean invariant and throws with <paramref name="message"/> on failure.</summary>
        /// <param name="condition">Condition that must hold true.</param>
        /// <param name="message">Diagnostic failure description.</param>
        private static void Assert(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException("Suite 25 (Adversarial ACPI/S5/FlightRecorder/QR): " + message);
            }
        }
    }
}
