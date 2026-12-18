using System;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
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
