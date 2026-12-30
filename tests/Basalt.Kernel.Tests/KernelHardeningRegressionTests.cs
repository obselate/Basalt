using System;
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

namespace Basalt.Kernel.Tests
{
    /// <summary>Suite 20 deterministic host regressions covering multi-DRHD/RMRR, MSI IOVA blocking, MMIO rights, per-task epoch isolation, IPC Task-Manage cycles, and MADT/FADT hardening.</summary>
    internal static unsafe class KernelHardeningRegressionTests
    {
        /// <summary>Runs all Suite 20 Ring-0 security and bare-metal hardware hardening regression checks.</summary>
        /// <param name="resetKernelWorld">Callback resetting the 32 MB host arena, allocator, PML4, and task tables.</param>
        internal static void Run(Action resetKernelWorld)
        {
            TestMultiDrhdRmrrAndMsiIovaWindows(resetKernelWorld);
            TestMmioVmoRightsAndExecuteDenial(resetKernelWorld);
            TestPerTaskPml4MutationEpochIsolation(resetKernelWorld);
            TestChannelStoreTaskManageCycleRejection(resetKernelWorld);
            TestMadtOfflineCoreSentinelAndFadtReset(resetKernelWorld);
            TestAmdViFaultSourceBdfAndAutoRebootBootOption(resetKernelWorld);
            TestThreadLifecycleAndDispatchGuards();
            TestVmoWxDualMappingAliasRejection(resetKernelWorld);
            TestCloseRegistrationOverflowAndFullTableSafety(resetKernelWorld);
            TestVmoFragmentedSpanVerification(resetKernelWorld);
            TestEventPortHashLookupAndChurn(resetKernelWorld);
            TestBulkVmoOutOfLockZeroingAndConcurrentAudit(resetKernelWorld);
            TestLockFreePicoReflectDekkerAndConcurrentUnmap(resetKernelWorld);
            TestDetachedIommuBindUnbindAndTimeoutQuarantine(resetKernelWorld);
            TestPerCpuTimedWaitersDecentralizedOffCpu0(resetKernelWorld);
            TestCrossTaskSharedVmoFutexAndTimeouts(resetKernelWorld);
            TestPicoSynchronousExceptionReflectionAndContainment(resetKernelWorld);
            TestReadOnlyEcamMappingAndLifecycle(resetKernelWorld);
            TestPhysicalAllocator2MSummarySegregation(resetKernelWorld);
            TestUser2MLargePageMappingAndSplit(resetKernelWorld);
            TestDemandPagedVmoAndChannelChunkReclamation(resetKernelWorld);
            TestPerTaskAndPerVmoShootdownTrackingIsolation(resetKernelWorld);
            TestExpandedContextTagCacheCapacitiesAndLru(resetKernelWorld);
            TaskQuotaAndSchedulerHardeningTests.Run(resetKernelWorld);
            EntropyAndUtcClockTests.Run();
            ContextIsolationTests.Run(resetKernelWorld);
            IommuSuperpageBatchTests.Run(resetKernelWorld);
            MagazinesAndShardingTests.Run(resetKernelWorld);
        }

        /// <summary>Asserts a Boolean invariant and throws with <paramref name="message"/> on failure.</summary>
        /// <param name="cond">Boolean condition.</param>
        /// <param name="message">Failure diagnostic message.</param>
        private static void Assert(bool cond, string message)
        {
            if (!cond)
            {
                throw new InvalidOperationException($"[Suite20] {message}");
            }
        }

        /// <summary>Verifies multi-DRHD scoping, non-PCI RMRR rejection, IGD RMRR parsing, and MSI/HT IOVA window blocking.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestMultiDrhdRmrrAndMsiIovaWindows(Action resetKernelWorld)
        {
            resetKernelWorld();
            byte* dmar = stackalloc byte[512];
            for (int i = 0; i < 512; i++)
            {
                dmar[i] = 0;
            }
            dmar[0] = (byte)'D';
            dmar[1] = (byte)'M';
            dmar[2] = (byte)'A';
            dmar[3] = (byte)'R';
            dmar[36] = 38;
            dmar[37] = 1;

            int pos = 48;
            *(ushort*)(dmar + pos + 0) = 0;
            *(ushort*)(dmar + pos + 2) = 24;
            dmar[pos + 4] = 0;
            *(ushort*)(dmar + pos + 6) = 0;
            *(ulong*)(dmar + pos + 8) = 0xFED9_0000UL;
            dmar[pos + 16] = 1;
            dmar[pos + 17] = 8;
            dmar[pos + 20] = 0;
            dmar[pos + 22] = 2;
            dmar[pos + 23] = 0;
            pos += 24;

            *(ushort*)(dmar + pos + 0) = 0;
            *(ushort*)(dmar + pos + 2) = 24;
            dmar[pos + 4] = 1;
            *(ushort*)(dmar + pos + 6) = 0;
            *(ulong*)(dmar + pos + 8) = 0xFED9_1000UL;
            dmar[pos + 16] = 2;
            dmar[pos + 17] = 8;
            dmar[pos + 20] = 0;
            dmar[pos + 22] = 0x1C;
            dmar[pos + 23] = 0;
            pos += 24;

            *(ushort*)(dmar + pos + 0) = 1;
            *(ushort*)(dmar + pos + 2) = 32;
            *(ushort*)(dmar + pos + 6) = 0;
            *(ulong*)(dmar + pos + 8) = 0x0040_0000UL;
            *(ulong*)(dmar + pos + 16) = 0x0040_1FFFUL;
            dmar[pos + 24] = 1;
            dmar[pos + 25] = 8;
            dmar[pos + 28] = 0;
            dmar[pos + 30] = 2;
            dmar[pos + 31] = 0;
            pos += 32;

            *(ushort*)(dmar + pos + 0) = 1;
            *(ushort*)(dmar + pos + 2) = 32;
            *(ushort*)(dmar + pos + 6) = 0;
            *(ulong*)(dmar + pos + 8) = 0x0050_0000UL;
            *(ulong*)(dmar + pos + 16) = 0x0050_0FFFUL;
            dmar[pos + 24] = 3;
            dmar[pos + 25] = 8;
            dmar[pos + 28] = 0;
            dmar[pos + 30] = 0;
            dmar[pos + 31] = 0;
            pos += 32;

            *(uint*)(dmar + 4) = (uint)pos;
            byte sum = 0;
            for (int i = 0; i < pos; i++)
            {
                sum = (byte)(sum + dmar[i]);
            }
            dmar[9] = (byte)(0 - sum);

            AcpiIommu.Reset();
            AcpiIommu.ParseDmarTable(dmar, (uint)pos);
            Assert(AcpiIommu.DmarFound, "DMAR parse with 2 DRHDs + 2 RMRRs failed");
            Assert(AcpiIommu.DrhdCount == 2u, $"Expected 2 DRHDs, got {AcpiIommu.DrhdCount}");
            Assert(AcpiIommu.RmrrRegionCount == 2u, $"Expected 2 parsed RMRR records, got {AcpiIommu.RmrrRegionCount}");
            Assert(AcpiIommu.TryMatchDrhdUnit(0, (ushort)0x0010, out byte igdUnit) && igdUnit == 0, "IGD 00:02.0 should resolve to DRHD 0");
            Assert(AcpiIommu.TryMatchDrhdUnit(0, (ushort)0x0100, out byte otherUnit) && otherUnit == 1, "Other PCI device should resolve to INCLUDE_PCI_ALL DRHD 1");
            Assert(AcpiIommu.HasRmrrForBdf(0, (ushort)0x0010), "IGD 00:02.0 should report RMRR coverage");
            Assert(!AcpiIommu.HasRmrrForBdf(0, (ushort)0x0000) && !AcpiIommu.HasRmrrForBdf(0, (ushort)0x0100), "Non-PCI RMRR scope must not match unrelated PCI devices");
            Assert(AcpiIommu.DoesIovaOverlapRmrr(0, (ushort)0x0010, 0x0040_1000UL, 0x0040_2000UL), "IOVA overlapping RMRR must be detected");
            Assert(!AcpiIommu.DoesIovaOverlapRmrr(0, (ushort)0x0000, 0x0050_0000UL, 0x0050_1000UL), "Non-PCI RMRR must not claim PCI IOVA space");

            IommuDomainStore.ResetAllForTests();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, 4, 2, coherent: true);
            DeviceDescriptor desc = default;
            desc.Segment = 0;
            desc.Bdf = (ushort)0x0010;
            desc.VendorDeviceId = 0x1234_8086u;
            desc.ClassRev = 0x0300_0000u;
            desc.UnitIndex = 0;
            desc.HasRmrr = 1;
            uint devId = IommuDomainStore.RegisterDiscoveredDevice(in desc);
            Assert(devId == 1u, "RegisterDiscoveredDevice failed");

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(IommuDomainStore.GrantDeviceToTask(task, devId, out ulong devCap) == KernelStatus.Ok, "GrantDeviceToTask failed");
            Assert(VmoStore.Create(task, 4096UL, 0, out ulong vmo) == KernelStatus.Ok, "VmoCreate failed");
            Assert(IommuDomainStore.BindVmo(task, devCap, vmo, 0x0000_0000_FEE0_0000UL, DmaRights.Read | DmaRights.Write) == KernelStatus.InvalidArgument, "0xFEE0_0000 MSI IOVA window must be rejected");
            Assert(IommuDomainStore.BindVmo(task, devCap, vmo, 0x0000_00FD_0000_0000UL, DmaRights.Read | DmaRights.Write) == KernelStatus.InvalidArgument, "AMD HyperTransport 0xFD_0000_0000 window must be rejected");
            Assert(IommuDomainStore.BindVmo(task, devCap, vmo, 0x0000_0000_0040_0000UL, DmaRights.Read | DmaRights.Write) == KernelStatus.Busy, "IOVA overlapping RMRR must fail with Busy");
            Assert(IommuDomainStore.BindVmo(task, devCap, vmo, 0x0000_0001_0000_0000UL, DmaRights.Read | DmaRights.Write) == KernelStatus.Ok, "Valid non-MSI IOVA bind should succeed");
            Assert(IommuDomainStore.BindVmo(task, devCap, vmo, 0x0000_0001_0000_0000UL, DmaRights.None) == KernelStatus.Ok, "Selective unbind via DmaRights.None should succeed");

            TaskManager.DestroyHostTask(task);
            IommuDomainStore.ResetAllForTests();
            AcpiIommu.Reset();
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after multi-DRHD/MSI IOVA test");
        }

        /// <summary>Verifies CreatePhysicalMmio excludes Execute rights and Replace mapping rejects MapProt.Execute without RightsMask.Execute.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestMmioVmoRightsAndExecuteDenial(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(VmoStore.CreatePhysicalMmio(task, 0x0000_0000_E000_0000UL, 4096UL, writeCombining: true, out ulong mmioHandle) == KernelStatus.Ok, "CreatePhysicalMmio failed");
            Assert((HandleCodec.GetRights(mmioHandle) & RightsMask.Execute) == 0, "Physical MMIO VMO must never grant RightsMask.Execute");
            Assert(VmoStore.Map(task, 0, mmioHandle, 0x0000_0080_0100_0000UL, 0, 4096UL, MapProt.Read | MapProt.Execute, out _) == KernelStatus.AccessDenied, "Mapping MMIO VMO executable must fail with AccessDenied");
            Assert(VmoStore.Map(task, 0, mmioHandle, 0x0000_0080_0100_0000UL, 0, 4096UL, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Mapping MMIO VMO RW must succeed");
            Assert(VmoStore.Map(task, 0, mmioHandle, 0x0000_0080_0100_0000UL, 0, 4096UL, MapProt.Read | MapProt.Execute | MapProt.Replace, out _) == KernelStatus.AccessDenied, "In-place Replace upgrading MMIO VMO to Execute must fail with AccessDenied");

            Assert(VmoStore.Create(task, 4096UL, 0, out ulong ramVmo) == KernelStatus.Ok, "VmoCreate failed");
            Assert(VmoStore.Grant(task, ramVmo, RightsMask.Read | RightsMask.Write | RightsMask.Map, out ulong rwOnlyGrant) == KernelStatus.Ok, "VmoGrant failed");
            Assert(VmoStore.Map(task, 0, rwOnlyGrant, 0x0000_0080_0200_0000UL, 0, 4096UL, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "RW map failed");
            Assert(VmoStore.Map(task, 0, rwOnlyGrant, 0x0000_0080_0200_0000UL, 0, 4096UL, MapProt.Read | MapProt.Execute | MapProt.Replace, out _) == KernelStatus.AccessDenied, "In-place Replace without RightsMask.Execute must fail with AccessDenied");

            TaskManager.DestroyHostTask(task);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after MMIO/Execute denial test");
        }

        /// <summary>Verifies per-task Pml4MutationEpoch increments only on the mutated task and never invalidates sibling tasks.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestPerTaskPml4MutationEpochIsolation(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* t1 = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* t2 = TaskManager.CreateHostTask(TaskFlags.None);
            ulong e1Before = t1->Pml4MutationEpoch;
            ulong e2Before = t2->Pml4MutationEpoch;

            Assert(VmoStore.Create(t1, 4096UL, 0, out ulong vmo) == KernelStatus.Ok, "VmoCreate failed");
            Assert(VmoStore.Map(t1, 0, vmo, 0x0000_0080_0300_0000UL, 0, 4096UL, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "VmoMap failed");
            Assert(VmoStore.Map(t1, 0, vmo, 0x0000_0080_0300_0000UL, 0, 4096UL, MapProt.None, out _) == KernelStatus.Ok, "VmoUnmap failed");

            Assert(t1->Pml4MutationEpoch > e1Before, "Task 1 Pml4MutationEpoch must advance on unmap");
            Assert(t2->Pml4MutationEpoch == e2Before, "Task 2 Pml4MutationEpoch must remain unchanged when Task 1 mutates");

            TaskManager.DestroyHostTask(t1);
            TaskManager.DestroyHostTask(t2);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after per-task epoch test");
        }

        /// <summary>Verifies ChannelStore rejects transferring a Task handle with Manage right into its own task to prevent self-ownership cycles.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestChannelStoreTaskManageCycleRejection(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* parent = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* child = TaskManager.CreateHostTask(TaskFlags.None);
            child->IsRootTask = 0u;
            child->ParentTaskId = parent->TaskId;

            Assert(TaskManager.TryInsertHandle(parent, ObjectKind.Task, RightsMask.AllTask, child->TaskId, 0, out ulong childManageHandle, out _), "Insert child Manage handle failed");
            Assert(VmoStore.Create(parent, 4096UL, 0, out ulong ringVmo) == KernelStatus.Ok, "Ring VMO create failed");
            Assert(ChannelStore.CreateCrossTaskChannel(parent, child, ringVmo, 16u, out ulong epParent, out ulong epChild) == KernelStatus.Ok, "CreateCrossTaskChannel failed");

            KernelStatus selfCycle = ChannelStore.TransferHandle(parent, epParent, childManageHandle, 100UL, out _);
            Assert(selfCycle == KernelStatus.InvalidArgument, $"Sending Task handle with Manage right to that task itself must return InvalidArgument, got {selfCycle}");

            Assert(TaskManager.TryInsertHandle(parent, ObjectKind.Task, RightsMask.Map | RightsMask.Transfer, child->TaskId, 1, out ulong nonManageHandle, out _), "Insert non-Manage handle failed");
            Assert(ChannelStore.TransferHandle(parent, epParent, nonManageHandle, 101UL, out _) == KernelStatus.Ok, "Transferring non-Manage Task handle should succeed");
            _ = epChild;

            TaskManager.DestroyHostTask(parent);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after Task-Manage cycle test");
        }

        /// <summary>Verifies AcpiMadt filters disabled APIC entries (Flags==0) and 0xFF/0xFFFFFFFF sentinels while parsing FADT RESET_REG.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestMadtOfflineCoreSentinelAndFadtReset(Action resetKernelWorld)
        {
            resetKernelWorld();
            const ulong RsdpPhys = 0x0010_0000UL;
            const ulong XsdtPhys = 0x0010_1000UL;
            const ulong MadtPhys = 0x0010_2000UL;
            const ulong FadtPhys = 0x0010_3000UL;

            byte* rsdp = (byte*)KernelPlatform.PhysToVirt(RsdpPhys);
            byte* xsdt = (byte*)KernelPlatform.PhysToVirt(XsdtPhys);
            byte* madt = (byte*)KernelPlatform.PhysToVirt(MadtPhys);
            byte* fadt = (byte*)KernelPlatform.PhysToVirt(FadtPhys);

            for (int i = 0; i < 256; i++)
            {
                rsdp[i] = 0;
                xsdt[i] = 0;
                madt[i] = 0;
                fadt[i] = 0;
            }

            *(uint*)(madt + 0) = AcpiMadt.MadtSignature;
            *(uint*)(madt + 36) = 0xFEE0_0000u;
            int pos = 44;

            madt[pos + 0] = 0;
            madt[pos + 1] = 8;
            madt[pos + 2] = 0;
            madt[pos + 3] = 0;
            *(uint*)(madt + pos + 4) = 1u;
            pos += 8;

            madt[pos + 0] = 0;
            madt[pos + 1] = 8;
            madt[pos + 2] = 1;
            madt[pos + 3] = 2;
            *(uint*)(madt + pos + 4) = 0u;
            pos += 8;

            madt[pos + 0] = 0;
            madt[pos + 1] = 8;
            madt[pos + 2] = 2;
            madt[pos + 3] = 0xFF;
            *(uint*)(madt + pos + 4) = 1u;
            pos += 8;

            madt[pos + 0] = 9;
            madt[pos + 1] = 16;
            *(uint*)(madt + pos + 4) = 0xFFFF_FFFFu;
            *(uint*)(madt + pos + 8) = 1u;
            pos += 16;

            madt[pos + 0] = 9;
            madt[pos + 1] = 16;
            *(uint*)(madt + pos + 4) = 4u;
            *(uint*)(madt + pos + 8) = 1u;
            pos += 16;

            madt[pos + 0] = 9;
            madt[pos + 1] = 16;
            *(uint*)(madt + pos + 4) = 6u;
            *(uint*)(madt + pos + 8) = 2u;
            pos += 16;

            *(uint*)(madt + 4) = (uint)pos;
            madt[9] = ComputeChecksum(madt, (uint)pos);

            *(uint*)(fadt + 0) = AcpiMadt.FadtSignature;
            *(uint*)(fadt + 4) = 144u;
            *(uint*)(fadt + 76) = 0x0608u;
            *(uint*)(fadt + 112) = 1u << 10;
            fadt[116] = 1;
            *(ulong*)(fadt + 120) = 0x0CF9UL;
            fadt[128] = 0x06;
            fadt[9] = ComputeChecksum(fadt, 144u);

            *(uint*)(xsdt + 0) = AcpiMadt.XsdtSignature;
            *(uint*)(xsdt + 4) = 36u + 16u;
            *(ulong*)(xsdt + 36) = MadtPhys;
            *(ulong*)(xsdt + 44) = FadtPhys;
            xsdt[9] = ComputeChecksum(xsdt, 52u);

            *(ulong*)(rsdp + 0) = AcpiMadt.RsdpSignature;
            rsdp[15] = 2;
            *(uint*)(rsdp + 20) = 36u;
            *(ulong*)(rsdp + 24) = XsdtPhys;
            rsdp[8] = ComputeChecksum(rsdp, 20u);
            rsdp[32] = ComputeChecksum(rsdp, 36u);

            Assert(AcpiMadt.ParseFromRsdp(RsdpPhys, 0u), "ParseFromRsdp failed");
            Assert(AcpiMadt.DiscoveredCpuCount == 2u, $"Expected 2 valid CPUs (APIC 0 and x2APIC 4, filtering offline bit1-only APIC 6 and sentinels), got {AcpiMadt.DiscoveredCpuCount}");
            Assert(AcpiMadt.GetApicId(0) == 0u && AcpiMadt.GetApicId(1) == 4u, "Expected APIC IDs 0 and 4");
            Assert(AcpiMadt.ResetRegSupported && AcpiMadt.ResetRegSpace == 1 && AcpiMadt.ResetRegAddr == 0x0CF9UL && AcpiMadt.ResetValue == 0x06, "FADT RESET_REG fields mismatch");
        }

        /// <summary>Verifies AMD-Vi non-zero PCIe bus Event Log DomainId fallback resolution and BootOptions auto_halt=2 parsing.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestAmdViFaultSourceBdfAndAutoRebootBootOption(Action resetKernelWorld)
        {
            resetKernelWorld();
            IommuDomainStore.ResetAllForTests();
            IommuDomainStore.ActivateHardware(IommuBackendKind.AmdVi, 4, 2, coherent: true);

            DeviceDescriptor desc = default;
            desc.Segment = 0;
            desc.Bdf = 0x0100;
            desc.VendorDeviceId = 0x5845_1B36u;
            desc.ClassRev = 0x0108_0200u;
            desc.UnitIndex = 0;
            uint devId = IommuDomainStore.RegisterDiscoveredDevice(in desc);
            Assert(devId == 1u, "RegisterDiscoveredDevice for bus 1 NVMe failed");

            DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(devId);
            ushort domId = dev->DomainId;
            Assert(domId != 0, "Expected non-zero AMD-Vi DomainId");

            ulong evExact = ((ulong)2 << 60) | ((ulong)domId << 32) | 0x0100UL;
            Assert(IommuDomainStore.ResolveAmdViFaultSourceBdf(0, 2, evExact) == 0x0100, "Exact BDF match failed");

            ulong evBusOmitted = ((ulong)2 << 60) | ((ulong)domId << 32) | 0x0000UL;
            Assert(IommuDomainStore.ResolveAmdViFaultSourceBdf(0, 2, evBusOmitted) == 0x0100, "DomainId + devfn fallback must resolve 01:00.0");

            ulong evWrongDevFn = ((ulong)2 << 60) | ((ulong)domId << 32) | 0x0008UL;
            Assert(IommuDomainStore.ResolveAmdViFaultSourceBdf(0, 2, evWrongDevFn) == 0x0008, "Mismatched devfn must not remap to 01:00.0");

            ulong evNonPageFault = ((ulong)1 << 60) | ((ulong)domId << 32) | 0x0000UL;
            Assert(IommuDomainStore.ResolveAmdViFaultSourceBdf(0, 1, evNonPageFault) == 0x0000, "Non-IO_PAGE_FAULT event must not use DomainId fallback");

            IommuDomainStore.ResetAllForTests();

            BootConfig cfg = BootOptions.CreateDefault();
            byte* ascii = stackalloc byte[64];
            string text = "root=KERNCHK profile=memory-caps auto_halt=2\n";
            for (int i = 0; i < text.Length; i++)
            {
                ascii[i] = (byte)text[i];
            }
            Assert(BootOptions.ParseAscii(ascii, text.Length, BootConfigSource.BootCfgFile, ref cfg), "ParseAscii auto_halt=2 failed");
            Assert(cfg.AutoHalt == 2, $"Expected AutoHalt == 2, got {cfg.AutoHalt}");
        }

        /// <summary>Verifies Ring-0 thread finalization, generation-checked requeue, and post-fault RunThread detach guards.</summary>
        private static void TestThreadLifecycleAndDispatchGuards()
        {
            Assert(!TicklessPolicy.ShouldFinalizeExitedThread(TicklessPolicy.ThreadStateRunning, 5u, 0u, ownerTaskAlive: true), "Wildcard generation 0 must never finalize a running thread");
            Assert(!TicklessPolicy.ShouldFinalizeExitedThread(TicklessPolicy.ThreadStateFrozen, 5u, 0u, ownerTaskAlive: true), "Wildcard generation 0 must never finalize a frozen thread");
            Assert(!TicklessPolicy.ShouldFinalizeExitedThread(TicklessPolicy.ThreadStateFrozen, 5u, 5u, ownerTaskAlive: true), "Matching generation must never finalize a frozen thread");
            Assert(!TicklessPolicy.ShouldFinalizeExitedThread(TicklessPolicy.ThreadStateFree, 5u, 5u, ownerTaskAlive: true), "Free thread slot must not finalize");
            Assert(!TicklessPolicy.ShouldFinalizeExitedThread(TicklessPolicy.ThreadStateReady, 5u, 5u, ownerTaskAlive: true), "Ready thread slot must not finalize");
            Assert(!TicklessPolicy.ShouldFinalizeExitedThread(4u, 5u, 5u, ownerTaskAlive: true), "Already exited thread slot must not double-finalize");
            Assert(!TicklessPolicy.ShouldFinalizeExitedThread(TicklessPolicy.ThreadStateRunning, 6u, 5u, ownerTaskAlive: true), "Stale generation must not finalize a recycled thread slot");
            Assert(!TicklessPolicy.ShouldFinalizeExitedThread(TicklessPolicy.ThreadStateRunning, 5u, 5u, ownerTaskAlive: false), "Frozen or stopping owner task must not finalize exiting thread");
            Assert(TicklessPolicy.ShouldFinalizeExitedThread(TicklessPolicy.ThreadStateRunning, 5u, 5u, ownerTaskAlive: true), "Matching non-zero generation on Call 8 exiting thread must finalize");

            Assert(!TicklessPolicy.ShouldRequeueAfterDispatch(TicklessPolicy.RunOutcomeYielded, TicklessPolicy.ThreadStateReady, 6u, 5u, ownerTaskAlive: true), "Recycled thread slot generation mismatch must not requeue");
            Assert(!TicklessPolicy.ShouldRequeueAfterDispatch(TicklessPolicy.RunOutcomePreempted, TicklessPolicy.ThreadStateReady, 5u, 0u, ownerTaskAlive: true), "Zero executed generation must not requeue");
            Assert(!TicklessPolicy.ShouldRequeueAfterDispatch(TicklessPolicy.RunOutcomePreempted, TicklessPolicy.ThreadStateReady, 5u, 5u, ownerTaskAlive: false), "Dead or frozen owner task must not requeue");
            Assert(!TicklessPolicy.ShouldRequeueAfterDispatch(TicklessPolicy.RunOutcomeKilledOnFault, TicklessPolicy.ThreadStateReady, 5u, 5u, ownerTaskAlive: true), "KilledOnFault outcome must not requeue");
            Assert(TicklessPolicy.ShouldRequeueAfterDispatch(TicklessPolicy.RunOutcomeYielded, TicklessPolicy.ThreadStateReady, 5u, 5u, ownerTaskAlive: true), "Matching Yielded Ready thread on live task must requeue");
            Assert(TicklessPolicy.ShouldRequeueAfterDispatch(TicklessPolicy.RunOutcomePreempted, TicklessPolicy.ThreadStateReady, 5u, 5u, ownerTaskAlive: true), "Matching Preempted Ready thread on live task must requeue");

            Assert(!TicklessPolicy.ShouldTouchThreadAfterDispatch(0UL, 0x1000UL), "Detached CurrentThread==0 after HandleRing3Exception must skip post-dispatch writes");
            Assert(!TicklessPolicy.ShouldTouchThreadAfterDispatch(0x1000UL, 0UL), "Detached CurrentTask==0 after HandleRing3Exception must skip post-dispatch writes");
            Assert(TicklessPolicy.ShouldTouchThreadAfterDispatch(0x1000UL, 0x2000UL), "Attached CPU pointers must allow normal post-dispatch cleanup");
            Assert(!TicklessPolicy.ShouldAccountBurstAfterDispatch(TicklessPolicy.RunOutcomeKilledOnFault), "KilledOnFault must skip burst accounting");
            Assert(!TicklessPolicy.ShouldAccountBurstAfterDispatch(TicklessPolicy.RunOutcomeFrozenOnFault), "FrozenOnFault must skip burst accounting");
            Assert(TicklessPolicy.ShouldAccountBurstAfterDispatch(TicklessPolicy.RunOutcomeYielded), "Yielded must allow burst accounting");
        }

        /// <summary>Verifies VmoMap and MapProt.Replace reject same-task and cross-task concurrent RW and RX aliases of overlapping backing pages while allowing disjoint pages and in-place RW-to-RX transitions.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestVmoWxDualMappingAliasRejection(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* taskA = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* taskB = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(taskA != null && taskB != null, "CreateHostTask failed");

            const ulong Va0 = 0x0000_0080_0400_0000UL;
            const ulong Va1 = 0x0000_0080_0410_0000UL;
            const ulong Va2 = 0x0000_0080_0420_0000UL;

            Assert(VmoStore.Create(taskA, 2UL * PageTables.Page4K, 0UL, out ulong vmo) == KernelStatus.Ok, "VmoCreate 2 pages failed");
            Assert(VmoStore.Map(taskA, 0UL, vmo, Va0, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Page 0 RW map failed");
            Assert(VmoStore.Map(taskA, 0UL, vmo, Va1, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Execute, out _) == KernelStatus.WxViolation, "Same-task RW+RX alias on page 0 must fail WxViolation");
            Assert(VmoStore.Map(taskA, 0UL, vmo, Va1, PageTables.Page4K, PageTables.Page4K, MapProt.Read | MapProt.Execute, out _) == KernelStatus.Ok, "Disjoint page 1 RX alongside page 0 RW must succeed");
            Assert(VmoStore.Map(taskA, 0UL, vmo, Va2, PageTables.Page4K, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.WxViolation, "Same-task RX+RW alias on page 1 must fail WxViolation");

            Assert(VmoStore.Map(taskA, 0UL, vmo, Va2, 0UL, PageTables.Page4K, MapProt.Read, out _) == KernelStatus.Ok, "Page 0 RO alias alongside RW must succeed");
            Assert(VmoStore.Map(taskA, 0UL, vmo, Va2, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Execute | MapProt.Replace, out _) == KernelStatus.WxViolation, "Replace upgrading RO alias to RX while RW alias exists must fail WxViolation");
            Assert(VmoStore.Map(taskA, 0UL, vmo, Va2, 0UL, PageTables.Page4K, MapProt.None, out _) == KernelStatus.Ok, "Unmap RO alias failed");

            Assert(VmoStore.Map(taskA, 0UL, vmo, Va0, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Execute | MapProt.Replace, out _) == KernelStatus.Ok, "Sole in-place RW->RX Replace on page 0 must succeed");
            Assert(VmoStore.Map(taskA, 0UL, vmo, Va0, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write | MapProt.Replace, out _) == KernelStatus.Ok, "Sole in-place RX->RW Replace on page 0 must succeed");

            Assert(VmoStore.Create(taskA, PageTables.Page4K, 0UL, out ulong ringVmo) == KernelStatus.Ok, "Ring VMO create failed");
            Assert(ChannelStore.CreateCrossTaskChannel(taskA, taskB, ringVmo, 16u, out ulong epA, out ulong epB) == KernelStatus.Ok, "Cross-task channel failed");
            Assert(VmoStore.Grant(taskA, vmo, RightsMask.Read | RightsMask.Execute | RightsMask.Map | RightsMask.Transfer, out ulong rxGrant) == KernelStatus.Ok, "Grant RX VMO failed");
            Assert(ChannelStore.TransferHandle(taskA, epA, rxGrant, 10UL, out _) == KernelStatus.Ok, "Transfer RX VMO failed");
            Assert(ChannelStore.TransferHandle(taskB, epB, 0UL, 11UL, out ulong recvRx) == KernelStatus.Ok && recvRx != 0UL, "Recv RX VMO failed");

            Assert(VmoStore.Map(taskB, 0UL, recvRx, Va0, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Execute, out _) == KernelStatus.WxViolation, "Cross-task RX alias against taskA RW mapping must fail WxViolation");
            Assert(VmoStore.Map(taskA, 0UL, vmo, Va0, 0UL, PageTables.Page4K, MapProt.None, out _) == KernelStatus.Ok, "Unmap taskA RW page 0 failed");
            Assert(VmoStore.Map(taskB, 0UL, recvRx, Va0, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Execute, out _) == KernelStatus.Ok, "Cross-task RX map after RW unmap must succeed");
            Assert(VmoStore.Map(taskA, 0UL, vmo, Va0, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.WxViolation, "Re-mapping RW in taskA while taskB holds RX mapping must fail WxViolation");

            TaskManager.DestroyHostTask(taskB);
            TaskManager.DestroyHostTask(taskA);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after W^X dual-mapping alias test");
        }

        /// <summary>Verifies CapRevoke preserves Task Manage handles when close registrations are full and drains overflow batches completely.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestCloseRegistrationOverflowAndFullTableSafety(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* parent = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(parent != null, "Create parent failed");

            Assert(SyscallContractCore.DispatchDualTargetCall(parent, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 1UL, out ulong childHandle, out _) == KernelStatus.Ok, "TaskCreate child failed");
            int reserved = TaskManager.ReserveDummyCloseRegistrationsForHostTest(9999u, parent, leaveFreeSlots: 0);
            Assert(reserved > 0, "Expected dummy close registrations reserved");

            KernelStatus fullSt = SyscallContractCore.DispatchDualTargetCall(parent, 3UL, childHandle, 0UL, 0UL, 0UL, 0UL, 0UL, 2UL, out _, out _);
            Assert(fullSt == KernelStatus.OutOfMemory, $"CapRevoke(Task) with exhausted close registrations must return OutOfMemory, got {fullSt}");
            Assert(TaskManager.TryResolveHandle(parent, childHandle, ObjectKind.Task, out _), "Failed CapRevoke(Task) must preserve parent Manage handle so child is never orphaned");

            TaskManager.ReleaseDummyCloseRegistrationsForHostTest(9999u);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after full close-registration rejection");
            Assert(SyscallContractCore.DispatchDualTargetCall(parent, 3UL, childHandle, 0UL, 0UL, 0UL, 0UL, 0UL, 3UL, out _, out _) == KernelStatus.Ok, "CapRevoke(Task) must succeed once slots free");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after delayed child revoke");

            const int ChildCount = 12;
            const int SmallBatch = 4;
            ulong* childHandles = stackalloc ulong[ChildCount];
            for (int i = 0; i < ChildCount; i++)
            {
                Assert(SyscallContractCore.DispatchDualTargetCall(parent, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, (ulong)(10 + i), out childHandles[i], out _) == KernelStatus.Ok, "TaskCreate overflow child failed");
            }

            uint* batchBuf = stackalloc uint[SmallBatch];
            int batchCount = 0;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                for (int i = 0; i < ChildCount; i++)
                {
                    uint slotIdx = HandleCodec.GetSlotIndex(childHandles[i]);
                    Assert(TaskManager.InvalidateHandleSlotLocked(parent, slotIdx, parent, batchBuf, ref batchCount, SmallBatch), "InvalidateHandleSlotLocked failed");
                }
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
            Assert(batchCount == SmallBatch, $"Expected saturated initial batch of {SmallBatch}, got {batchCount}");
            Assert(TaskManager.DrainCallerCloseBatch(parent, batchBuf, batchCount, SmallBatch), "DrainCallerCloseBatch overflow drain failed");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after overflow close-registration drain (all 12 children must be reclaimed)");

            TaskManager.DestroyHostTask(parent);
            Assert(KernelAudit.VerifyAll().Passed, "Final audit failed after close-registration test");
        }

        /// <summary>Verifies F18 single-pass VMO contiguous span verification across 256 fragmented mappings including gap rejection and full unmap.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestVmoFragmentedSpanVerification(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            const int SegCount = 256;
            ulong totalBytes = (ulong)SegCount * PageTables.Page4K;
            Assert(VmoStore.Create(task, totalBytes, 0UL, out ulong vmo) == KernelStatus.Ok, "Fragmented VMO create failed");
            Assert(VmoStore.Grant(task, vmo, RightsMask.Read | RightsMask.Write | RightsMask.Map, out ulong vmoGrant) == KernelStatus.Ok, "Fragmented VMO grant failed");
            ulong baseVa = 0x0000_0080_1000_0000UL;
            for (int i = 0; i < SegCount; i++)
            {
                ulong off = (ulong)i * PageTables.Page4K;
                ulong handle = (i & 1) == 0 ? vmo : vmoGrant;
                Assert(VmoStore.Map(task, 0, handle, baseVa + off, off, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, $"Map segment {i} failed");
            }
            Assert(VmoStore.Map(task, 0, vmo, baseVa, 0UL, totalBytes, MapProt.Read, out _) == KernelStatus.Busy, "Duplicate non-replace map must reject with Busy");
            Assert(VmoStore.Map(task, 0, vmoGrant, baseVa, 0UL, totalBytes, MapProt.None, out _) == KernelStatus.AccessDenied, "Derived unmap spanning root entries must reject with AccessDenied");
            Assert(VmoStore.Map(task, 0, vmo, baseVa, PageTables.Page4K, totalBytes - PageTables.Page4K, MapProt.None, out _) == KernelStatus.InvalidArgument, "Mismatched VMO page offset unmap must reject");
            Assert(VmoStore.Map(task, 0, vmo, baseVa, 0UL, totalBytes, MapProt.None, out _) == KernelStatus.Ok, "Single-pass unmap across 256 fragmented segments failed");
            TaskManager.DestroyHostTask(task);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after fragmented VMO span test");
        }

        /// <summary>Verifies F55 open-addressed EventPort binding lookup, duplicate rejection, and backward-shift unbind across 128 endpoints.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestEventPortHashLookupAndChurn(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out ulong portRing) == KernelStatus.Ok, "Port ring VMO create failed");
            Assert(ChannelStore.CreateCrossTaskChannel(task, task, portRing, 64u, out ulong portRx, out ulong portTx) == KernelStatus.Ok, "Port channel create failed");
            _ = portTx;

            const int EpCount = 128;
            ulong[] eps = new ulong[EpCount];
            for (int i = 0; i < EpCount; i++)
            {
                Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out ulong ring) == KernelStatus.Ok, $"Ring {i} create failed");
                Assert(ChannelStore.CreateCrossTaskChannel(task, task, ring, 16u, out eps[i], out _) == KernelStatus.Ok, $"Channel {i} create failed");
                Assert(EventPortStore.DispatchPortControl(task, portRx, eps[i], (ulong)PortEvents.Readable, WaitMode.PortBind, (ulong)(i + 1), 0UL, 0UL) == KernelStatus.Ok, $"PortBind {i} failed");
            }
            Assert(EventPortStore.DispatchPortControl(task, portRx, eps[64], (ulong)PortEvents.Readable, WaitMode.PortBind, 999UL, 0UL, 0UL) == KernelStatus.Ok, "Idempotent re-bind must succeed via hash lookup");

            uint[] epIds = new uint[EpCount];
            uint portEpId = 0u;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(TaskManager.TryResolveHandleLocked(task, portRx, ObjectKind.Channel, out CapabilitySlot* pSlot), "Resolve portRx failed");
                portEpId = pSlot->ObjectId;
                for (int i = 0; i < EpCount; i++)
                {
                    Assert(TaskManager.TryResolveHandleLocked(task, eps[i], ObjectKind.Channel, out CapabilitySlot* eSlot), $"Resolve ep {i} failed");
                    epIds[i] = eSlot->ObjectId;
                    Assert(EventPortStore.HasEndpointBindings(epIds[i]), $"Endpoint {i} missing binding");
                }
                Assert(EventPortStore.AuditBindingsLocked() == 0UL, "EventPort audit failed after 128 binds");
                IrqSpinLock.Release(tlk, tok);
            }

            for (int i = 0; i < EpCount; i += 2)
            {
                Assert(EventPortStore.DispatchPortControl(task, portRx, eps[i], 0UL, WaitMode.PortUnbind, 0UL, 0UL, 0UL) == KernelStatus.Ok, $"PortUnbind even {i} failed");
                Assert(EventPortStore.DispatchPortControl(task, portRx, eps[i], 0UL, WaitMode.PortUnbind, 0UL, 0UL, 0UL) == KernelStatus.Ok, $"Idempotent PortUnbind even {i} must return Ok");
                Assert(!EventPortStore.HasEndpointBindings(epIds[i]), $"Even endpoint {i} still bound after unbind");
            }
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(EventPortStore.AuditBindingsLocked() == 0UL, "EventPort audit failed after even backward-shift unbinds");
                for (int i = 1; i < EpCount; i += 2)
                {
                    Assert(EventPortStore.HasEndpointBindings(epIds[i]), $"Odd endpoint {i} lost binding after even backward-shift deletes");
                }
                IrqSpinLock.Release(tlk, tok);
            }
            for (int i = 1; i < EpCount; i += 2)
            {
                Assert(EventPortStore.DispatchPortControl(task, portRx, eps[i], 0UL, WaitMode.PortUnbind, 0UL, 0UL, 0UL) == KernelStatus.Ok, $"PortUnbind odd {i} failed");
                Assert(!EventPortStore.HasEndpointBindings(epIds[i]), $"Odd endpoint {i} still bound after unbind");
            }
            Assert(!EventPortStore.HasPortBindings(portEpId), "Port still has bindings after unbinding all 128 endpoints");

            TaskManager.DestroyHostTask(task);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after EventPort hash lookup test");
        }

        /// <summary>Verifies staged bulk VMO creation (&gt; 8 pages) zeroes all frames outside TaskLock and VmoLock while maintaining KernelAudit conservation under concurrent audits.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestBulkVmoOutOfLockZeroingAndConcurrentAudit(Action resetKernelWorld)
        {
            resetKernelWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "CreateHostTask failed for bulk VMO test");

            Exception workerError = null;
            bool stopAudit = false;
            System.Threading.Thread auditor = new System.Threading.Thread(() =>
            {
                try
                {
                    while (!System.Threading.Volatile.Read(ref stopAudit))
                    {
                        AuditReport r = KernelAudit.VerifyAll();
                        if (!r.Passed || r.FrameAccountingDelta != 0UL || r.HandleIntegrityViolations != 0UL)
                        {
                            throw new InvalidOperationException($"Concurrent audit failed during bulk VMO create: delta={r.FrameAccountingDelta} h={r.HandleIntegrityViolations}");
                        }
                    }
                }
                catch (Exception ex)
                {
                    System.Threading.Interlocked.CompareExchange(ref workerError, ex, null);
                }
            });
            auditor.Start();

            byte* sample = stackalloc byte[16];
            for (int iter = 0; iter < 6; iter++)
            {
                ulong bulkBytes = 4UL * 1024UL * 1024UL;
                Assert(VmoStore.Create(task, bulkBytes, 0UL, out ulong vmoHandle) == KernelStatus.Ok, $"Bulk 4 MB VmoCreate failed on iter {iter}");
                for (int i = 0; i < 16; i++)
                {
                    sample[i] = 0xAA;
                }
                Assert(VmoStore.ReadBytes(task, vmoHandle, 0UL, sample, 16UL) == KernelStatus.Ok, "ReadBytes start failed");
                for (int i = 0; i < 16; i++)
                {
                    Assert(sample[i] == 0, "Bulk VMO start byte not zeroed");
                }
                Assert(VmoStore.ReadBytes(task, vmoHandle, bulkBytes - 16UL, sample, 16UL) == KernelStatus.Ok, "ReadBytes end failed");
                for (int i = 0; i < 16; i++)
                {
                    Assert(sample[i] == 0, "Bulk VMO tail byte not zeroed");
                }
                Assert(SyscallContractCore.DispatchCapRevoke(task, vmoHandle, 1UL, 0UL) == KernelStatus.Ok, $"Bulk VMO close failed on iter {iter}");
            }

            System.Threading.Volatile.Write(ref stopAudit, true);
            Assert(auditor.Join(10000), "Bulk VMO concurrent auditor timed out");
            Assert(workerError == null, $"Bulk VMO concurrent auditor error: {workerError}");

            TaskManager.DestroyHostTask(task);
            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && finalAudit.FrameAccountingDelta == 0UL, "Final audit failed after bulk VMO test");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Bulk VMO frame leak: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Verifies lock-free Pico fast-path reflection Dekker coordination against concurrent VmoMap reprotect and unmap.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestLockFreePicoReflectDekkerAndConcurrentUnmap(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.PicoProcess);
            Assert(task != null, "CreateHostTask(PicoProcess) failed");

            Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out ulong codeVmo) == KernelStatus.Ok, "Code VMO create failed");
            Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out ulong frameVmo) == KernelStatus.Ok, "Frame VMO create failed");
            Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out ulong stackVmo) == KernelStatus.Ok, "Stack VMO create failed");

            ulong codeVirt = 0x0000_0080_1000_0000UL;
            ulong frameVirt = 0x0000_0080_1001_0000UL;
            ulong stackVirt = 0x0000_0080_1002_0000UL;
            Assert(VmoStore.Map(task, 0UL, codeVmo, codeVirt, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Execute, out _) == KernelStatus.Ok, "Map code failed");
            Assert(VmoStore.Map(task, 0UL, frameVmo, frameVirt, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Map frame failed");
            Assert(VmoStore.Map(task, 0UL, stackVmo, stackVirt, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Map stack failed");

            Assert(PicoTrap.ValidateRegistrationAndResolve(task->Flags, task->Pml4Physical, codeVirt, frameVirt, out ulong framePhys) == KernelStatus.Ok, "Pico registration failed");
            ulong cachedEpoch = task->Pml4MutationEpoch;
            ulong cachedStackPage = (stackVirt + PageTables.Page4K - 64UL) >> 12;

            SyscallFrame sf = default;
            sf.CallId = 39UL;
            sf.UserRip = codeVirt + 0x10UL;
            sf.UserRsp = stackVirt + PageTables.Page4K - 16UL;
            sf.UserRflags = 0x202UL;

            KernelPlatform.AtomicFetchAddU32(&task->InFlightPicoReflect, 1u);
            ulong curEpoch = KernelPlatform.AtomicLoadAcquireU64(&task->Pml4MutationEpoch);
            bool hit = curEpoch == cachedEpoch &&
                       PicoTrap.TryReflectSyscallFast(task->Flags, task->Pml4Physical, curEpoch, codeVirt, frameVirt, &sf, cachedEpoch, framePhys, cachedStackPage);
            KernelPlatform.AtomicFetchAddU32(&task->InFlightPicoReflect, 0xFFFF_FFFFu);
            Assert(hit, "Lock-free Pico fast reflection must succeed on matching epoch");

            PicoTrapFrame* tf = (PicoTrapFrame*)KernelPlatform.PhysToVirt(framePhys);
            tf->ActiveFlag = 0u;

            Assert(VmoStore.Map(task, 0UL, frameVmo, frameVirt, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Replace, out _) == KernelStatus.Ok, "Reprotect frame RO failed");
            ulong postEpoch = KernelPlatform.AtomicLoadAcquireU64(&task->Pml4MutationEpoch);
            Assert(postEpoch != cachedEpoch, "Reprotect must advance Pml4MutationEpoch");
            Assert(task->InFlightPicoReflect == 0u, "InFlightPicoReflect must be 0 after reprotect");

            bool staleHit = PicoTrap.TryReflectSyscallFast(task->Flags, task->Pml4Physical, postEpoch, codeVirt, frameVirt, &sf, cachedEpoch, framePhys, cachedStackPage);
            Assert(!staleHit, "Stale cachedEpoch must reject lock-free Pico fast reflection after reprotect");

            TaskManager.DestroyHostTask(task);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after lock-free Pico reflection test");
        }

        /// <summary>Verifies detached Call 12 IOMMU bind and unbind execute IOTLB flushes outside locks and quarantine cleanly on timeout.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestDetachedIommuBindUnbindAndTimeoutQuarantine(Action resetKernelWorld)
        {
            resetKernelWorld();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true, supportsSuperpage2M: true);
            DeviceDescriptor desc = default;
            desc.Segment = 0;
            desc.Bdf = 0x0010;
            desc.VendorDeviceId = 0x100E8086u;
            desc.ClassRev = 0x02000000u;
            desc.BarBasePhys[0] = 0xFE00_0000UL;
            desc.BarByteSize[0] = 0x10000UL;
            desc.MsixTableCount = 4;
            desc.MsixTableBir = 0;
            desc.MsixTableOffset = 0x2000u;
            uint devId = IommuDomainStore.RegisterDiscoveredDevice(in desc);
            Assert(devId != 0u, "RegisterDiscoveredDevice failed");

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "CreateHostTask failed for detached IOMMU test");
            Assert(IommuDomainStore.GrantDeviceToTask(task, devId, out ulong devCap) == KernelStatus.Ok, "GrantDeviceToTask failed");
            Assert(VmoStore.Create(task, 2UL * PageTables.Page4K, 0UL, out ulong vmo1) == KernelStatus.Ok, "Create vmo1 failed");
            Assert(VmoStore.Create(task, 2UL * PageTables.Page4K, 0UL, out ulong vmo2) == KernelStatus.Ok, "Create vmo2 failed");

            Assert(IommuDomainStore.BindVmo(task, devCap, vmo1, 0x1_0000_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "First root-creating bind failed");
            Assert(IommuDomainStore.BindVmo(task, devCap, vmo2, 0x1_0001_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "Second detached steady-state bind failed");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after detached bind");

            Assert(IommuDomainStore.BindVmo(task, devCap, vmo2, 0x1_0001_0000UL, DmaRights.None) == KernelStatus.Ok, "Detached unbind of vmo2 failed");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after detached unbind");

            Assert(IommuDomainStore.BindVmo(task, devCap, vmo2, 0x1_0001_0000UL, DmaRights.Read) == KernelStatus.Ok, "Rebind vmo2 failed");
            KernelPlatform.FailNextIommuIotlbFlush = true;
            KernelStatus timeoutSt = IommuDomainStore.BindVmo(task, devCap, vmo2, 0x1_0001_0000UL, DmaRights.None);
            KernelPlatform.FailNextIommuIotlbFlush = false;
            Assert(timeoutSt == KernelStatus.HardwareError, $"Expected HardwareError on detached unbind timeout, got {timeoutSt}");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after detached unbind timeout quarantine");

            TaskManager.DestroyHostTask(task);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after detached IOMMU task teardown");
        }

        /// <summary>Verifies timed WaitSetWait deadlines stay isolated per CPU, expire independently off CPU 0, and unlink cleanly on early signal.</summary>
        /// <param name="resetKernelWorld">Callback resetting the kernel host arena.</param>
        private static void TestPerCpuTimedWaitersDecentralizedOffCpu0(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "CreateHostTask failed");
            Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out ulong ringVmo) == KernelStatus.Ok, "Create ringVmo failed");
            Assert(ChannelStore.CreateChannel(task, ringVmo, 16u, out ulong epA, out ulong epB) == KernelStatus.Ok, "Create channel failed");

            ChannelStore.BeginWait(task, 2u, 2u, 0UL, epA, 1u, WaitMode.WaitAny, 500UL, 1000UL, out KernelStatus st2, out _, out bool block2);
            Assert(st2 == KernelStatus.Ok && block2, "CPU 2 timed wait must block");
            ChannelStore.BeginWait(task, 3u, 3u, 0UL, 0UL, 0u, WaitMode.WaitAny, 800UL, 1000UL, out KernelStatus st3, out _, out bool block3);
            Assert(st3 == KernelStatus.Ok && block3, "CPU 3 pure timed wait must block");

            Assert(!ChannelStore.HasTimedWaitersOnCpu(0u), "CPU 0 must have zero timed waiters");
            Assert(ChannelStore.PeekEarliestTimedDeadlineOnCpu(0u) == TicklessPolicy.NoDeadline, "CPU 0 deadline must remain NoDeadline");
            Assert(ChannelStore.PeekEarliestTimedDeadlineOnCpu(2u) == 1500UL, "CPU 2 deadline must equal 1500");
            Assert(ChannelStore.PeekEarliestTimedDeadlineOnCpu(3u) == 1800UL, "CPU 3 deadline must equal 1800");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed with live per-CPU timed waiters");

            Assert(ChannelStore.Signal(task, epB, 1100UL) == KernelStatus.Ok, "Early signal on epB failed");
            Assert(!ChannelStore.HasTimedWaitersOnCpu(2u), "Early signal must unlink CPU 2 timed waiter");
            Assert(ChannelStore.HasTimedWaitersOnCpu(3u), "CPU 3 timed waiter must remain active");

            Assert(ChannelStore.WakeExpiredWaitersOnCpu(3u, 1799UL) == 1800UL, "CPU 3 must not expire early");
            Assert(ChannelStore.WakeExpiredWaitersOnCpu(3u, 1800UL) == TicklessPolicy.NoDeadline, "CPU 3 must expire at deadline 1800");
            Assert(!ChannelStore.HasTimedWaiters, "No timed waiters may remain");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after per-CPU timed waiter expiry");

            TaskManager.DestroyHostTask(task);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after per-CPU timed waiter teardown");
        }

        /// <summary>Verifies physical-address Call 9 FutexWait/FutexWake across tasks with distinct VAs and read-only waiter mapping.</summary>
        /// <param name="resetKernelWorld">Callback resetting the kernel host arena.</param>
        private static void TestCrossTaskSharedVmoFutexAndTimeouts(Action resetKernelWorld)
        {
            resetKernelWorld();
            ulong freeBefore = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* taskA = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* taskB = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(taskA != null && taskB != null, "CreateHostTask failed");

            const ulong vaA = 0x0000_0040_0000_0000UL;
            const ulong vaB = 0x0000_0050_0000_0000UL;
            const ulong vaExec = 0x0000_0060_0000_0000UL;

            Assert(VmoStore.Create(taskA, PageTables.Page4K, 0UL, out ulong sharedVmo) == KernelStatus.Ok, "Create sharedVmo failed");
            Assert(VmoStore.Map(taskA, 0UL, sharedVmo, vaA, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Map sharedVmo RW in taskA failed");
            Assert(VmoStore.Create(taskA, PageTables.Page4K, 0UL, out ulong codeVmo) == KernelStatus.Ok, "Create codeVmo failed");
            Assert(VmoStore.Map(taskA, 0UL, codeVmo, vaExec, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Execute, out _) == KernelStatus.Ok, "Map codeVmo RX in taskA failed");
            Assert(VmoStore.Grant(taskA, sharedVmo, RightsMask.Read | RightsMask.Map | RightsMask.Transfer, out ulong roHandle) == KernelStatus.Ok, "Grant RO sharedVmo failed");
            Assert(VmoStore.Create(taskA, PageTables.Page4K, 0UL, out ulong chRing) == KernelStatus.Ok, "Create chRing failed");
            Assert(ChannelStore.CreateCrossTaskChannel(taskA, taskB, chRing, 16u, out ulong epA, out ulong epB) == KernelStatus.Ok, "Create cross-task channel failed");
            Assert(ChannelStore.TransferHandle(taskA, epA, roHandle, 1UL, out _) == KernelStatus.Ok, "Transfer roHandle to channel failed");
            Assert(ChannelStore.TransferHandle(taskB, epB, 0UL, 2UL, out ulong roHandleB) == KernelStatus.Ok, "Receive roHandle in taskB failed");
            Assert(VmoStore.Map(taskB, 0UL, roHandleB, vaB, 0UL, PageTables.Page4K, MapProt.Read, out _) == KernelStatus.Ok, "Map sharedVmo RO in taskB failed");

            FutexStore.BeginWait(taskA, 2u, 0u, vaA + 2UL, 0UL, 0UL, TicklessPolicy.NoDeadline, 0UL, 0UL, out KernelStatus badAlign, out _);
            Assert(badAlign == KernelStatus.InvalidArgument, "Misaligned futex must fail");
            FutexStore.BeginWait(taskA, 2u, 0u, 0x0000_0070_0000_0000UL, 0UL, 0UL, TicklessPolicy.NoDeadline, 0UL, 0UL, out KernelStatus badMap, out _);
            Assert(badMap == KernelStatus.InvalidArgument, "Unmapped futex must fail");
            FutexStore.BeginWait(taskA, 2u, 0u, vaExec, 0UL, 0UL, TicklessPolicy.NoDeadline, 0UL, 0UL, out KernelStatus badExec, out _);
            Assert(badExec == KernelStatus.InvalidArgument, "Executable page futex must fail");

            Assert(PageTables.TryLookupUserPte(taskA->Pml4Physical, vaA, out ulong pteA), "Lookup vaA PTE failed");
            uint* wordPtr = (uint*)PhysicalAllocator.PhysToVirt(pteA & PageTables.AddrMask);
            KernelPlatform.AtomicStoreReleaseU32(wordPtr, 0x1234_5678u);

            FutexStore.BeginWait(taskB, 2u, 2u, vaB, 0x0000_0001UL, 0UL, TicklessPolicy.NoDeadline, 0UL, 1000UL, out KernelStatus mismatchSt, out _);
            Assert(mismatchSt == KernelStatus.Busy, "FutexWait mismatch must return Busy");

            FutexStore.BeginWait(taskB, 2u, 2u, vaB, 0x1234_5678UL, 0UL, 0UL, 0UL, 1000UL, out KernelStatus zeroTimeoutSt, out _);
            Assert(zeroTimeoutSt == KernelStatus.TimedOut, "Zero-timeout matching FutexWait must return TimedOut");

            FutexStore.BeginWait(taskB, 2u, 2u, vaB, 0x1234_5678UL, 0UL, TicklessPolicy.NoDeadline, 0UL, 1000UL, out KernelStatus waitSt, out bool waitBlock);
            Assert(waitSt == KernelStatus.Ok && waitBlock, "Matching cross-task RO FutexWait must block");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed with active futex waiter");

            KernelPlatform.AtomicStoreReleaseU32(wordPtr, 0x9999_0001u);
            KernelStatus wakeSt = FutexStore.Wake(taskA, vaA, 1UL, 0UL, 0UL, 0UL, 1100UL, out ulong wokenCount, out uint handoffTid, out _);
            Assert(wakeSt == KernelStatus.Ok && wokenCount == 1UL && handoffTid == 2u, "Cross-task FutexWake must wake blocked waiter");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after cross-task FutexWake");

            FutexStore.BeginWait(taskB, 3u, 3u, vaB, 0x9999_0001UL, 0UL, 500UL, 0UL, 2000UL, out KernelStatus timedWaitSt, out bool timedBlock);
            Assert(timedWaitSt == KernelStatus.Ok && timedBlock, "Timed FutexWait must block");
            Assert(ChannelStore.PeekEarliestTimedDeadlineOnCpu(0u) == TicklessPolicy.NoDeadline, "Timed FutexWait on CPU 3 must not touch CPU 0");
            Assert(ChannelStore.WakeExpiredWaitersOnCpu(3u, 2499UL) == 2500UL, "Timed FutexWait must not expire early");
            Assert(ChannelStore.WakeExpiredWaitersOnCpu(3u, 2500UL) == TicklessPolicy.NoDeadline, "Timed FutexWait must expire on CPU 3");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after timed FutexWait expiry");

            TaskManager.DestroyHostTask(taskB);
            TaskManager.DestroyHostTask(taskA);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after futex test teardown");
            Assert(PhysicalAllocator.FreeFrameCount == freeBefore, "Futex test leaked physical frames");
        }

        /// <summary>Verifies Call 11 synchronous Pico exception registration bounds, masked reflection, unmasked/re-entrant fallback, and post-revoke containment.</summary>
        /// <param name="resetKernelWorld">Callback resetting the kernel host arena.</param>
        private static void TestPicoSynchronousExceptionReflectionAndContainment(Action resetKernelWorld)
        {
            resetKernelWorld();
            ulong freeBefore = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* sipTask = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* picoTask = TaskManager.CreateHostTask(TaskFlags.PicoProcess);
            Assert(sipTask != null && picoTask != null, "CreateHostTask failed");

            const ulong handlerVa = 0x0000_0040_0000_0000UL;
            const ulong trapFrameVa = 0x0000_0040_0001_0000UL;
            const ulong faultFrameVa = 0x0000_0040_0002_0000UL;
            const ulong handlerStackVa = 0x0000_0040_0003_0000UL;
            const ulong handlerStackTop = handlerStackVa + PageTables.Page4K;

            Assert(VmoStore.Create(picoTask, PageTables.Page4K, 0UL, out ulong codeVmo) == KernelStatus.Ok, "Create codeVmo failed");
            Assert(VmoStore.Map(picoTask, 0UL, codeVmo, handlerVa, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Execute, out _) == KernelStatus.Ok, "Map codeVmo failed");
            Assert(VmoStore.Create(picoTask, PageTables.Page4K, 0UL, out ulong trapVmo) == KernelStatus.Ok, "Create trapVmo failed");
            Assert(VmoStore.Map(picoTask, 0UL, trapVmo, trapFrameVa, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Map trapVmo failed");
            Assert(VmoStore.Create(picoTask, PageTables.Page4K, 0UL, out ulong faultVmo) == KernelStatus.Ok, "Create faultVmo failed");
            Assert(VmoStore.Map(picoTask, 0UL, faultVmo, faultFrameVa, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Map faultVmo failed");
            Assert(VmoStore.Create(picoTask, PageTables.Page4K, 0UL, out ulong stackVmo) == KernelStatus.Ok, "Create stackVmo failed");
            Assert(VmoStore.Map(picoTask, 0UL, stackVmo, handlerStackVa, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Map stackVmo failed");

            Assert(PicoTrap.ValidateFaultRegistration(TaskFlags.None, sipTask->Pml4Physical, trapFrameVa, handlerVa, faultFrameVa, PicoTrap.FaultMaskPageFault, 0UL) == KernelStatus.AccessDenied, "Non-Pico task must fail AccessDenied");
            Assert(PicoTrap.ValidateFaultRegistration(picoTask->Flags, picoTask->Pml4Physical, trapFrameVa, 1UL, 0UL, 0UL, 0UL) == KernelStatus.InvalidArgument, "Partial fault args must fail InvalidArgument");
            Assert(PicoTrap.ValidateFaultRegistration(picoTask->Flags, picoTask->Pml4Physical, trapFrameVa, handlerVa, faultFrameVa, 1UL << 2, 0UL) == KernelStatus.InvalidArgument, "Unsupported fault mask bit must fail InvalidArgument");
            Assert(PicoTrap.ValidateFaultRegistration(picoTask->Flags, picoTask->Pml4Physical, trapFrameVa, handlerVa, trapFrameVa + 64UL, PicoTrap.FaultMaskPageFault, 0UL) == KernelStatus.InvalidArgument, "Overlapping trap/fault frames must fail InvalidArgument");
            Assert(PicoTrap.ValidateFaultRegistration(picoTask->Flags, picoTask->Pml4Physical, trapFrameVa, handlerVa, faultFrameVa, PicoTrap.FaultMaskPageFault | PicoTrap.FaultMaskInvalidOpcode, 1UL) == KernelStatus.InvalidArgument, "Non-zero reserved arg5 must fail InvalidArgument");
            Assert(PicoTrap.ValidateFaultRegistration(picoTask->Flags, picoTask->Pml4Physical, trapFrameVa, handlerVa, faultFrameVa, PicoTrap.FaultMaskPageFault | PicoTrap.FaultMaskInvalidOpcode, 0UL) == KernelStatus.Ok, "Valid Pico fault registration must succeed");

            Assert(PageTables.TryLookupUserPte(picoTask->Pml4Physical, faultFrameVa, out ulong ffPte), "Lookup faultFrameVa failed");
            PicoFaultFrame* ff = (PicoFaultFrame*)KernelPlatform.PhysToVirt(ffPte & PageTables.AddrMask);
            ff->HandlerRsp = handlerStackTop;

            TrapFrame tf = default;
            tf.Vector = 14UL;
            tf.ErrorCode = 6UL;
            tf.Rip = 0x0000_0040_0000_0123UL;
            tf.Rsp = handlerStackTop - 128UL;
            tf.Rflags = 0x0000_0246UL;
            tf.Rax = 0x1122_3344_5566_7788UL;
            tf.R15 = 0xDEAD_BEEF_CAFE_BABEUL;
            ulong mask = PicoTrap.FaultMaskPageFault | PicoTrap.FaultMaskInvalidOpcode;
            Assert(PicoTrap.TryReflectException(picoTask, handlerVa, faultFrameVa, mask, 0x0000_0000_BAD0_1000UL, &tf), "Subscribed #PF must reflect");
            Assert(ff->ActiveFlag == 1u && ff->FaultCount == 1u && ff->FaultVector == 14u && ff->ErrorCode == 6u, "PicoFaultFrame metadata mismatch");
            Assert(ff->FaultAddress == 0x0000_0000_BAD0_1000UL && ff->Regs[0] == 0x1122_3344_5566_7788UL && ff->Regs[14] == 0xDEAD_BEEF_CAFE_BABEUL, "PicoFaultFrame GPR/addr capture mismatch");
            Assert(tf.Rip == handlerVa && tf.Rsp == handlerStackTop && tf.Rdi == faultFrameVa && tf.Rsi == 14UL && tf.Rdx == 0x0000_0000_BAD0_1000UL, "Redirected TrapFrame mismatch");

            tf.Vector = 6UL;
            Assert(!PicoTrap.TryReflectException(picoTask, handlerVa, faultFrameVa, mask, 0UL, &tf), "Re-entrant fault while ActiveFlag=1 must fall through");

            ff->ActiveFlag = 0u;
            tf.Vector = 0UL;
            Assert(!PicoTrap.TryReflectException(picoTask, handlerVa, faultFrameVa, mask, 0UL, &tf), "Unmasked #DE must fall through");

            tf.Vector = 6UL;
            Assert(PicoTrap.TryReflectException(picoTask, handlerVa, faultFrameVa, mask, 0UL, &tf), "Subscribed #UD must reflect");
            Assert(ff->FaultCount == 2u && ff->FaultVector == 6u && ff->FaultAddress == 0UL, "Second reflected fault metadata mismatch");

            ff->ActiveFlag = 0u;
            Assert(VmoStore.Map(picoTask, 0UL, faultVmo, faultFrameVa, 0UL, PageTables.Page4K, MapProt.None, out _) == KernelStatus.Ok, "Unmap faultVmo failed");
            tf.Vector = 14UL;
            Assert(!PicoTrap.TryReflectException(picoTask, handlerVa, faultFrameVa, mask, 0x1234UL, &tf), "Post-unmap fault must fall through");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after Pico fault reflection test");

            TaskManager.DestroyHostTask(picoTask);
            TaskManager.DestroyHostTask(sipTask);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after Pico fault reflection teardown");
            Assert(PhysicalAllocator.FreeFrameCount == freeBefore, "Pico fault reflection test leaked physical frames");
        }

        /// <summary>Verifies Call 13 read-only ECAM config space mapping, Read-right enforcement, transfer blocking, and clean unmap on release.</summary>
        /// <param name="resetKernelWorld">Callback resetting the kernel host arena.</param>
        private static void TestReadOnlyEcamMappingAndLifecycle(Action resetKernelWorld)
        {
            resetKernelWorld();
            ulong freeBefore = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* root = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* drv = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(root != null && drv != null, "CreateHostTask failed");

            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true);
            ulong ecamFrame = PhysicalAllocator.AllocZeroFrame4K();
            Assert(ecamFrame != 0UL, "Alloc ecamFrame failed");
            DeviceDescriptor desc = default;
            desc.Segment = 0;
            desc.Bdf = PciConfig.PackBdf(2, 0, 0);
            desc.VendorDeviceId = 0x1041_1AF4u;
            desc.ClassRev = 0x0200_0000u;
            desc.EcamPhys = ecamFrame;
            uint devId = IommuDomainStore.RegisterDiscoveredDevice(in desc);
            ulong rootCap = 0UL;
            Assert(devId != 0u && IommuDomainStore.GrantDeviceToTask(root, devId, out rootCap) == KernelStatus.Ok, "Device setup failed");

            const ulong ecamVa = 0x0000_0080_0300_0000UL;
            Assert(SyscallContractCore.DispatchMmioMapBar(root, rootCap, 6UL, ecamVa, out _) == KernelStatus.InvalidArgument, "BAR 6 must still fail InvalidArgument");

            Assert(SyscallContractCore.DispatchCapGrant(root, rootCap, (ulong)(RightsMask.Map | RightsMask.Transfer), out ulong noReadCap) == KernelStatus.Ok, "Derive no-Read DeviceCap failed");
            Assert(SyscallContractCore.DispatchMmioMapBar(root, noReadCap, IommuDomainStore.EcamConfigBarSelect, ecamVa, out _) == KernelStatus.AccessDenied, "ECAM map without Read right must fail AccessDenied");
            Assert(SyscallContractCore.DispatchCapRevoke(root, noReadCap, 0UL, 1UL) == KernelStatus.Ok, "Revoke noReadCap failed");

            Assert(SyscallContractCore.DispatchMmioMapBar(root, rootCap, IommuDomainStore.EcamConfigBarSelect, ecamVa, out ulong mappedVa) == KernelStatus.Ok && mappedVa == ecamVa, "Read-only ECAM map failed");
            Assert(PageTables.TryLookupUserPte(root->Pml4Physical, ecamVa, out ulong pte), "ECAM PTE missing");
            Assert((pte & PageTables.AddrMask) == desc.EcamPhys, "ECAM PTE physical address mismatch");
            Assert((pte & (PageTables.PtePresent | PageTables.PteUser | PageTables.PtePcd | PageTables.PtePwt | PageTables.PteNx)) == (PageTables.PtePresent | PageTables.PteUser | PageTables.PtePcd | PageTables.PtePwt | PageTables.PteNx), "ECAM PTE must be UC+NX+User+Present");
            Assert((pte & PageTables.PteWrite) == 0UL, "ECAM PTE must be read-only");
            Assert(SyscallContractCore.DispatchMmioMapBar(root, rootCap, IommuDomainStore.EcamConfigBarSelect, ecamVa + PageTables.Page4K, out _) == KernelStatus.Busy, "Duplicate ECAM map must fail Busy");

            Assert(VmoStore.Create(root, PageTables.Page4K, 0UL, out ulong chVmo) == KernelStatus.Ok, "Create chVmo failed");
            Assert(ChannelStore.CreateCrossTaskChannel(root, drv, chVmo, 16u, out ulong chA, out _) == KernelStatus.Ok, "Create channel failed");
            Assert(ChannelStore.TransferHandle(root, chA, rootCap, 2UL, out _) == KernelStatus.Busy, "DeviceCap transfer with active ECAM mapping must fail Busy");

            TaskManager.DestroyHostTask(drv);
            TaskManager.DestroyHostTask(root);
            PhysicalAllocator.FreeFrame4K(ecamFrame);
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after ECAM test teardown");
            Assert(PhysicalAllocator.FreeFrameCount == freeBefore, "ECAM test leaked physical frames");
        }

        /// <summary>Verifies that 4 KB refills prefer partially used 2 MB blocks so intact 2 MB blocks remain preserved in the summary bitmap.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestPhysicalAllocator2MSummarySegregation(Action resetKernelWorld)
        {
            resetKernelWorld();
            _ = PhysicalAllocator.DrainAllMagazinesToBitmap();
            ulong initialSummary = PhysicalAllocator.CountSummary2MFreeBlocks();
            Assert(initialSummary >= 2UL, "Expected at least 2 intact 2 MB blocks in host arena");

            ulong partialSeed = PhysicalAllocator.AllocZeroFrame4K();
            Assert(partialSeed != 0UL, "Initial 4 KB frame alloc failed");
            ulong afterSeedSummary = PhysicalAllocator.CountSummary2MFreeBlocks();
            Assert(afterSeedSummary == initialSummary || afterSeedSummary == initialSummary - 1UL, "Seed allocation must touch at most one 2 MB block");

            ulong[] extra = new ulong[8];
            for (int i = 0; i < extra.Length; i++)
            {
                extra[i] = PhysicalAllocator.AllocZeroFrame4K();
                Assert(extra[i] != 0UL, "Subsequent 4 KB alloc failed");
            }
            Assert(PhysicalAllocator.CountSummary2MFreeBlocks() == afterSeedSummary, "4 KB allocations must stay segregated inside partially used 2 MB blocks");

            ulong hugeBlock = PhysicalAllocator.AllocZeroFrame2M();
            Assert(hugeBlock != 0UL && (hugeBlock & (PhysicalAllocator.Page2M - 1UL)) == 0UL, "2 MB alloc from summary bitmap failed");
            Assert(PhysicalAllocator.CountSummary2MFreeBlocks() == afterSeedSummary - 1UL, "2 MB alloc must clear exactly one summary bit");
            Assert(!PhysicalAllocator.IsSummary2MBlockFree(hugeBlock), "Allocated 2 MB block must have summary bit clear");

            PhysicalAllocator.FreeFrame2M(hugeBlock);
            Assert(PhysicalAllocator.IsSummary2MBlockFree(hugeBlock), "Freed 2 MB block must have summary bit set");
            Assert(PhysicalAllocator.CountSummary2MFreeBlocks() == afterSeedSummary, "2 MB free must restore summary bit");
            for (int i = 0; i < extra.Length; i++)
            {
                PhysicalAllocator.FreeFrame4K(extra[i]);
            }
            PhysicalAllocator.FreeFrame4K(partialSeed);
            _ = PhysicalAllocator.DrainAllMagazinesToBitmap();
            Assert(PhysicalAllocator.CountSummary2MFreeBlocks() == initialSummary, "Summary 2 MB count must return to initial value after frees");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after 2 MB summary segregation teardown");
        }

        /// <summary>Verifies 2 MB user VMO huge-page mappings and clean 2 MB to 4 KB splitting on partial reprotect and partial unmap.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestUser2MLargePageMappingAndSplit(Action resetKernelWorld)
        {
            resetKernelWorld();
            _ = PhysicalAllocator.DrainAllMagazinesToBitmap();
            ulong freeBefore = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "CreateHostTask failed");

            const ulong vmoBytes = 4UL * 1024UL * 1024UL;
            const ulong mapVa = 0x0000_0040_0000_0000UL;
            Assert(VmoStore.Create(task, vmoBytes, 0UL, out ulong vmoHandle) == KernelStatus.Ok, "4 MB VMO create failed");
            Assert(VmoStore.Map(task, 0UL, vmoHandle, mapVa, 0UL, vmoBytes, MapProt.Read | MapProt.Write, out ulong mappedVa) == KernelStatus.Ok && mappedVa == mapVa, "4 MB VMO map failed");

            Assert(PageTables.HasUser2MLargePageAt(task->Pml4Physical, mapVa), "First 2 MB half must use a 2 MB large leaf");
            Assert(PageTables.HasUser2MLargePageAt(task->Pml4Physical, mapVa + PageTables.Page2M), "Second 2 MB half must use a 2 MB large leaf");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed on live 2 MB user VMO mappings");

            Assert(VmoStore.Map(task, 0UL, vmoHandle, mapVa + PageTables.Page4K, PageTables.Page4K, PageTables.Page4K, MapProt.Read | MapProt.Replace, out _) == KernelStatus.Ok, "Partial RO reprotect failed");
            Assert(!PageTables.HasUser2MLargePageAt(task->Pml4Physical, mapVa), "First 2 MB half must split to 4 KB on partial reprotect");
            Assert(PageTables.HasUser2MLargePageAt(task->Pml4Physical, mapVa + PageTables.Page2M), "Second 2 MB half must remain 2 MB");
            Assert(PageTables.TryLookupUserPte(task->Pml4Physical, mapVa + PageTables.Page4K, out ulong roPte) && (roPte & PageTables.PteWrite) == 0UL, "Reprotected page must be RO");
            Assert(PageTables.TryLookupUserPte(task->Pml4Physical, mapVa, out ulong rwPte) && (rwPte & PageTables.PteWrite) != 0UL, "Adjacent page must remain RW after split");

            Assert(VmoStore.Map(task, 0UL, vmoHandle, mapVa + PageTables.Page2M + PageTables.Page4K, PageTables.Page2M + PageTables.Page4K, PageTables.Page4K, MapProt.None, out _) == KernelStatus.Ok, "Partial unmap failed");
            Assert(!PageTables.HasUser2MLargePageAt(task->Pml4Physical, mapVa + PageTables.Page2M), "Second 2 MB half must split to 4 KB on partial unmap");
            Assert(!PageTables.TryLookupUserPte(task->Pml4Physical, mapVa + PageTables.Page2M + PageTables.Page4K, out _), "Unmapped hole must not resolve");
            Assert(PageTables.TryLookupUserPte(task->Pml4Physical, mapVa + PageTables.Page2M, out _), "Page before hole must remain mapped");
            Assert(PageTables.TryLookupUserPte(task->Pml4Physical, mapVa + PageTables.Page2M + (2UL * PageTables.Page4K), out _), "Page after hole must remain mapped");
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after 2 MB split reprotect and unmap");

            Assert(SyscallContractCore.DispatchCapRevoke(task, vmoHandle, 1UL, 0UL) == KernelStatus.Ok, "4 MB VMO close failed");
            TaskManager.DestroyHostTask(task);
            _ = PhysicalAllocator.DrainAllMagazinesToBitmap();
            Assert(KernelAudit.VerifyAll().Passed, "Audit failed after 2 MB user VMO teardown");
            Assert(PhysicalAllocator.FreeFrameCount == freeBefore, $"2 MB user VMO test leaked frames: expected {freeBefore}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Verifies demand-paged 2-level VMO and ChannelEndpoint chunk allocation, audit accounting, and full reclamation on close.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestDemandPagedVmoAndChannelChunkReclamation(Action resetKernelWorld)
        {
            resetKernelWorld();
            Assert(VmoStore.TableFrameCount == 0UL, "VmoStore must start with zero demand-paged chunk frames");
            Assert(ChannelStore.TableFrameCount == 0UL, "ChannelStore must start with zero demand-paged chunk frames");
            ulong freeBefore = PhysicalAllocator.FreeFrameCount;

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "CreateHostTask failed");

            const int objectCount = 48;
            ulong[] vmoHandles = new ulong[objectCount];
            ulong[] chA = new ulong[objectCount];
            ulong[] chB = new ulong[objectCount];
            for (int i = 0; i < objectCount; i++)
            {
                Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out vmoHandles[i]) == KernelStatus.Ok, $"VmoCreate {i} failed");
                Assert(ChannelStore.CreateChannel(task, vmoHandles[i], 16u, out chA[i], out chB[i]) == KernelStatus.Ok, $"ChannelCreate {i} failed");
            }

            Assert(VmoStore.TableFrameCount >= 8UL, "Expected multiple demand-paged VMO table frames");
            Assert(ChannelStore.TableFrameCount >= 4UL, "Expected multiple demand-paged channel table frames");
            AuditReport liveAudit = KernelAudit.VerifyAll();
            Assert(liveAudit.Passed && liveAudit.IpcFrames == ChannelStore.TableFrameCount, "Live audit failed for demand-paged VMO and channel tables");

            for (int i = 0; i < objectCount; i++)
            {
                Assert(SyscallContractCore.DispatchCapRevoke(task, chA[i], 1UL, 0UL) == KernelStatus.Ok, $"Close chA {i} failed");
                Assert(SyscallContractCore.DispatchCapRevoke(task, chB[i], 1UL, 0UL) == KernelStatus.Ok, $"Close chB {i} failed");
                Assert(SyscallContractCore.DispatchCapRevoke(task, vmoHandles[i], 1UL, 0UL) == KernelStatus.Ok, $"Close vmo {i} failed");
            }

            Assert(VmoStore.TableFrameCount == 0UL, $"Expected 0 VMO table frames after close, got {VmoStore.TableFrameCount}");
            Assert(ChannelStore.TableFrameCount == 0UL, $"Expected 0 channel table frames after close, got {ChannelStore.TableFrameCount}");
            TaskManager.DestroyHostTask(task);
            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && finalAudit.IpcFrames == 0UL, "Final audit failed after demand-paged chunk reclamation");
            Assert(PhysicalAllocator.FreeFrameCount == freeBefore, $"Demand-paged chunk test leaked frames: expected {freeBefore}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Verifies deferred per-task and per-VMO shootdown counters pin affected objects without interfering with unrelated VMOs or tasks.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestPerTaskAndPerVmoShootdownTrackingIsolation(Action resetKernelWorld)
        {
            resetKernelWorld();
            ulong freeBefore = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* taskA = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* taskB = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(taskA != null && taskB != null, "CreateHostTask failed");

            uint localCpu = KernelPlatform.GetCurrentCpuId();
            uint remoteCpu = (localCpu + 1u) & 63u;
            CpuMask.AtomicSet(&taskA->ActiveCpuMask, remoteCpu);
            CpuMask.AtomicSet(&taskA->EverLoadedCpuMask, remoteCpu);
            CpuMask.AtomicSet(&taskB->ActiveCpuMask, remoteCpu);
            CpuMask.AtomicSet(&taskB->EverLoadedCpuMask, remoteCpu);

            Assert(VmoStore.Create(taskA, PageTables.Page4K, 0UL, out ulong vmoAHandle) == KernelStatus.Ok, "VmoCreate A failed");
            Assert(VmoStore.Create(taskB, PageTables.Page4K, 0UL, out ulong vmoBHandle) == KernelStatus.Ok, "VmoCreate B failed");
            ulong virtBase = 0x0000_0040_0000_0000UL;
            Assert(VmoStore.Map(taskA, 0UL, vmoAHandle, virtBase, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "VmoMap A failed");
            Assert(VmoStore.Map(taskB, 0UL, vmoBHandle, virtBase, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "VmoMap B failed");

            DeferredVmoRelease deferred = default;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                Assert(TaskManager.TryResolveHandleLocked(taskA, vmoAHandle, ObjectKind.Vmo, out CapabilitySlot* slotA), "Resolve A failed");
                VmoObject* vmoA = VmoStore.GetVmoPtr(slotA->ObjectId);
                Assert(vmoA != null, "vmoA pointer null");
                Assert(VmoStore.MapLocked(taskA, 0UL, vmoAHandle, virtBase, 0UL, PageTables.Page4K, MapProt.None, false, &deferred, out _) == KernelStatus.Ok, "Deferred unmap A failed");
                Assert(deferred.HasShootdown && deferred.ShootdownVmo == vmoA, "Deferred unmap A must pin vmoA");
                Assert(taskA->InFlightShootdowns == 1u && vmoA->InFlightShootdowns == 1u, "Task A and VMO A counters must increment");
                Assert(taskB->InFlightShootdowns == 0u, "Unrelated task B must not be pinned");
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }

            Assert(SyscallContractCore.DispatchCapRevoke(taskB, vmoBHandle, 1UL, 0UL) == KernelStatus.Ok, "Unrelated task B VMO close must succeed while A shootdown is pending");
            VmoStore.ExecuteDeferredRelease(ref deferred);
            Assert(taskA->InFlightShootdowns == 0u && !deferred.HasShootdown && deferred.ShootdownVmo == null, "ExecuteDeferredRelease must decrement counters and clear pointers");

            TaskManager.DestroyHostTask(taskB);
            TaskManager.DestroyHostTask(taskA);
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.FrameAccountingDelta == 0UL, "Shootdown isolation test failed audit");
            Assert(PhysicalAllocator.FreeFrameCount == freeBefore, $"Shootdown isolation test leaked frames: expected {freeBefore}, got {PhysicalAllocator.FreeFrameCount}");
        }

        /// <summary>Verifies 255, 2,047, and 4,096 tag capacities, cross-CPU isolation, and LRU replacement across all three hardware ceilings.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestExpandedContextTagCacheCapacitiesAndLru(Action resetKernelWorld)
        {
            resetKernelWorld();
            ushort[] caps = new ushort[]
            {
                ContextTagCache.MaxArm64Asid8Tag,
                ContextTagCache.MaxX64KptiPcidTag,
                ContextTagCache.MaxArm64Asid16Tag
            };
            for (int c = 0; c < caps.Length; c++)
            {
                ushort cap = caps[c];
                ContextTagCache.Reset(4u, cap);
                Assert(ContextTagCache.SlotsPerCore == cap, $"Expected SlotsPerCore={cap}, got {ContextTagCache.SlotsPerCore}");
                Assert(!ContextTagCache.PrepareDispatch(0u, 1u, 1u, 0x100000UL, 1UL, out ushort t1), $"cap={cap} first miss");
                Assert(ContextTagCache.PrepareDispatch(0u, 1u, 1u, 0x100000UL, 1UL, out ushort t1Hit) && t1Hit == t1, $"cap={cap} repeat hit");
                Assert(!ContextTagCache.PrepareDispatch(2u, cap, 1u, 0x200000UL, 1UL, out ushort tMax), $"cap={cap} max tag miss");
                Assert(tMax >= 1 && tMax <= cap, $"cap={cap} tag {tMax} out of range");
                Assert(ContextTagCache.PrepareDispatch(2u, cap, 1u, 0x200000UL, 1UL, out _), $"cap={cap} max tag hit");

                uint setCount = (uint)((cap + ContextTagCache.WaysPerSet - 1) / ContextTagCache.WaysPerSet);
                uint ninthTask = 1u + (setCount * (uint)ContextTagCache.WaysPerSet);
                for (uint w = 2u; w <= 8u; w++)
                {
                    Assert(!ContextTagCache.PrepareDispatch(0u, w, 1u, 0x100000UL + (w * 0x1000UL), 1UL, out _), $"cap={cap} fill way {w}");
                }
                Assert(ContextTagCache.PrepareDispatch(0u, 2u, 1u, 0x102000UL, 1UL, out _), $"cap={cap} refresh way 2");
                Assert(!ContextTagCache.PrepareDispatch(0u, ninthTask, 1u, 0x400000UL, 1UL, out ushort evictedTag), $"cap={cap} 9th task evict");
                Assert(evictedTag == 1, $"cap={cap} expected LRU victim tag 1, got {evictedTag}");
                Assert(ContextTagCache.PrepareDispatch(0u, 2u, 1u, 0x102000UL, 1UL, out _), $"cap={cap} refreshed task 2 must stay hot");
            }
            ContextTagCache.Reset(64u, ContextTagCache.MaxX64KptiPcidTag);
        }

        /// <summary>Computes the byte checksum adjustment making <paramref name="length"/> bytes at <paramref name="table"/> sum to zero modulo 256.</summary>
        /// <param name="table">Pointer to ACPI table bytes with checksum byte initialized to 0.</param>
        /// <param name="length">Table byte length.</param>
        /// <returns>Checksum byte value.</returns>
        private static byte ComputeChecksum(byte* table, uint length)
        {
            byte sum = 0;
            for (uint i = 0; i < length; i++)
            {
                sum = (byte)(sum + table[i]);
            }
            return (byte)(0 - sum);
        }
    }
}
