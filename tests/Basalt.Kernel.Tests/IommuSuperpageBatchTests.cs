using System;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Tests
{
    /// <summary>Deterministic host verification covering PCIe ATS lockout, strict 2 MB IOMMU superpages with atomic split across VT-d, AMD-Vi, and SMMUv3, and 256-frame destroyed-VMO flush batching.</summary>
    internal static unsafe class IommuSuperpageBatchTests
    {
        /// <summary>Runs all ATS lockout, 2 MB superpage, atomic split, and destroyed-VMO holding-pen batching tests.</summary>
        /// <param name="resetKernelWorld">Callback resetting the 128 MB host arena, allocator, PML4, and task tables.</param>
        internal static void Run(Action resetKernelWorld)
        {
            TestPcieAtsCapabilityLockout(resetKernelWorld);
            TestVirtioPciCapabilityDiscovery(resetKernelWorld);
            TestSuperpage2MAndAtomicSplitForBackend(resetKernelWorld, IommuBackendKind.IntelVtd);
            TestSuperpage2MAndAtomicSplitForBackend(resetKernelWorld, IommuBackendKind.AmdVi);
            TestSuperpage2MAndAtomicSplitForBackend(resetKernelWorld, IommuBackendKind.ArmSmmuV3);
            TestSuperpage2MDisabledFlagFallback(resetKernelWorld);
            TestDestroyedVmoHoldingPenAndSynchronousCapRevoke(resetKernelWorld);
            TestHoldingPenDrainTimeoutQuarantinesFrames(resetKernelWorld);
            TestSlpt2MSplitOomPreservesSiblingPage(resetKernelWorld);
            TestPermanentFrameChainPast8192AndAudit(resetKernelWorld);
            TestRmrrBuildFailureRollsBackFrames(resetKernelWorld);
            TestIommuBindingDynamicGrowthAndOverlap(resetKernelWorld);
        }

        /// <summary>Asserts a Boolean invariant and throws with <paramref name="message"/> on failure.</summary>
        /// <param name="cond">Boolean condition.</param>
        /// <param name="message">Failure diagnostic message.</param>
        private static void Assert(bool cond, string message)
        {
            if (!cond)
            {
                throw new InvalidOperationException($"[IommuSuperpageBatch] {message}");
            }
        }

        /// <summary>Registers a synthetic PCIe endpoint and grants it to <paramref name="owner"/> for IOMMU tests.</summary>
        /// <param name="owner">Task receiving the DeviceCap handle.</param>
        /// <param name="devHandle">Receives the packed 64-bit DeviceCap handle.</param>
        /// <returns>One-based registered device identifier.</returns>
        private static uint RegisterAndGrantSyntheticDevice(TaskControlBlock* owner, out ulong devHandle)
        {
            DeviceDescriptor desc = default;
            desc.Active = 1u;
            desc.Segment = 0;
            desc.Bdf = PciConfig.PackBdf(0, 4, 0);
            desc.VendorDeviceId = 0x1234_8086u;
            desc.ClassRev = 0x0108_0200u;
            uint devId = IommuDomainStore.RegisterDiscoveredDevice(in desc);
            Assert(devId != 0u, "Synthetic device registration failed");
            Assert(IommuDomainStore.GrantDeviceToTask(owner, devId, out devHandle) == KernelStatus.Ok, "GrantDeviceToTask failed");
            return devId;
        }

        /// <summary>Verifies <see cref="PciConfig.DisableAtsIfPresent"/> walks PCIe extended capabilities and forces ATS Enable off.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestPcieAtsCapabilityLockout(Action resetKernelWorld)
        {
            resetKernelWorld();
            ulong ecamPhys = PhysicalAllocator.AllocZeroFrame4K();
            Assert(ecamPhys != 0UL, "ECAM test frame allocation failed");

            KernelPlatform.WriteMmioU32(ecamPhys + 0x100u, (0x140u << 20) | (1u << 16) | 0x0001u);
            KernelPlatform.WriteMmioU32(ecamPhys + 0x140u, (0x000u << 20) | (1u << 16) | PciConfig.ExtCapIdAts);
            KernelPlatform.WriteMmioU16(ecamPhys + 0x146u, (ushort)(PciConfig.AtsCtrlEnableBit | 0x0004u));

            Assert(PciConfig.DisableAtsIfPresent(ecamPhys), "ATS capability at 0x140 must be detected and disabled");
            ushort afterCtrl = KernelPlatform.ReadMmioU16(ecamPhys + 0x146u);
            Assert((afterCtrl & PciConfig.AtsCtrlEnableBit) == 0u, "ATS Enable bit 15 must be cleared");
            Assert((afterCtrl & 0x0004u) == 0x0004u, "Non-enable ATS control bits must remain preserved");

            KernelPlatform.WriteMmioU32(ecamPhys + 0x100u, 0xFFFF_FFFFu);
            Assert(!PciConfig.DisableAtsIfPresent(ecamPhys), "All-ones extended capability header must exit cleanly");

            PhysicalAllocator.FreeFrame4K(ecamPhys);
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.FrameAccountingDelta == 0UL, "ATS lockout test leaked frames");
        }

        /// <summary>Verifies <see cref="PciConfig.ProbeBarsAndCapabilities"/> discovers VirtIO common, notify, and device config capabilities on vendor 0x1AF4.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestVirtioPciCapabilityDiscovery(Action resetKernelWorld)
        {
            resetKernelWorld();
            ulong ecamPhys = PhysicalAllocator.AllocZeroFrame4K();
            Assert(ecamPhys != 0UL, "ECAM test frame allocation failed");

            KernelPlatform.WriteMmioU16(ecamPhys + PciConfig.RegVendorId, PciConfig.PciVendorVirtio);
            KernelPlatform.WriteMmioU16(ecamPhys + PciConfig.RegVendorId + 2u, 0x1050);
            KernelPlatform.WriteMmioU16(ecamPhys + PciConfig.RegStatus, PciConfig.StatusCapList);
            KernelPlatform.WriteMmioU8(ecamPhys + PciConfig.RegCapPtr, 0x40);

            KernelPlatform.WriteMmioU8(ecamPhys + 0x40u, PciConfig.CapIdVendorSpecific);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x41u, 0x50);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x42u, 16);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x43u, PciConfig.VirtioPciCapCommonCfg);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x44u, 2);
            KernelPlatform.WriteMmioU32(ecamPhys + 0x48u, 0x1000u);

            KernelPlatform.WriteMmioU8(ecamPhys + 0x50u, PciConfig.CapIdVendorSpecific);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x51u, 0x64);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x52u, 20);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x53u, PciConfig.VirtioPciCapNotifyCfg);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x54u, 2);
            KernelPlatform.WriteMmioU32(ecamPhys + 0x58u, 0x4000u);
            KernelPlatform.WriteMmioU32(ecamPhys + 0x60u, 8u);

            KernelPlatform.WriteMmioU8(ecamPhys + 0x64u, PciConfig.CapIdVendorSpecific);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x65u, 0x00);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x66u, 16);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x67u, PciConfig.VirtioPciCapDeviceCfg);
            KernelPlatform.WriteMmioU8(ecamPhys + 0x68u, 2);
            KernelPlatform.WriteMmioU32(ecamPhys + 0x6Cu, 0x2000u);

            DeviceDescriptor desc = default;
            desc.Active = 1u;
            desc.Segment = 0;
            desc.Bdf = PciConfig.PackBdf(0, 5, 0);
            desc.VendorDeviceId = (0x1050u << 16) | PciConfig.PciVendorVirtio;
            desc.ClassRev = 0x0300_0000u;
            desc.BarByteSize[2] = 0x8000UL;

            PciConfig.ProbeBarsAndCapabilities(ecamPhys, ref desc);
            Assert(desc.VirtioCapFlags == 0x07, $"Expected all 3 VirtIO cap bits, got 0x{desc.VirtioCapFlags:X}");
            Assert(desc.VirtioCommonBar == 2 && desc.VirtioCommonOffset == 0x1000u, "VirtIO COMMON_CFG mismatch");
            Assert(desc.VirtioNotifyBar == 2 && desc.VirtioNotifyOffset == 0x4000u && desc.VirtioNotifyMultiplier == 8u, "VirtIO NOTIFY_CFG mismatch");
            Assert(desc.VirtioDeviceCfgBar == 2 && desc.VirtioDeviceCfgOffset == 0x2000u, "VirtIO DEVICE_CFG mismatch");

            PhysicalAllocator.FreeFrame4K(ecamPhys);
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.FrameAccountingDelta == 0UL, "VirtIO capability discovery test leaked frames");
        }

        /// <summary>Verifies strict 2 MB superpage qualification, sub-2 MB 4 KB fallback, unaligned IOVA rejection, and atomic partial split on <paramref name="backend"/>.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        /// <param name="backend">Target IOMMU backend architecture.</param>
        private static void TestSuperpage2MAndAtomicSplitForBackend(Action resetKernelWorld, IommuBackendKind backend)
        {
            resetKernelWorld();
            IommuDomainStore.ActivateHardware(backend, slptLevels: 4, agawCode: 2, coherent: true, supportsSuperpage2M: true);

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "Host task creation failed");
            uint devId = RegisterAndGrantSyntheticDevice(task, out ulong devHandle);

            Assert(VmoStore.Create(task, PageTables.Page2M, 0UL, out ulong vmo2M) == KernelStatus.Ok, "2 MB VMO create failed");
            Assert(VmoStore.Create(task, 256UL * PageTables.Page4K, 0UL, out ulong vmo1M) == KernelStatus.Ok, "1 MB VMO create failed");
            Assert(VmoStore.Create(task, PageTables.Page2M, 0UL, out ulong vmoUnaligned) == KernelStatus.Ok, "Second 2 MB VMO create failed");

            ulong iova2M = 0x0000_0020_0000_0000UL;
            ulong iova1M = 0x0000_0020_0020_0000UL;
            ulong iovaUnaligned = 0x0000_0020_0040_1000UL;
            Assert(IommuDomainStore.BindVmo(task, devHandle, vmo2M, iova2M, DmaRights.ReadWrite) == KernelStatus.Ok, $"{backend}: 2 MB aligned bind failed");
            Assert(IommuDomainStore.BindVmo(task, devHandle, vmo1M, iova1M, DmaRights.Read) == KernelStatus.Ok, $"{backend}: 1 MB sub-superpage bind failed");
            Assert(IommuDomainStore.BindVmo(task, devHandle, vmoUnaligned, iovaUnaligned, DmaRights.ReadWrite) == KernelStatus.Ok, $"{backend}: unaligned 2 MB bind failed");

            DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(devId);
            Assert(dev != null && dev->SlptRootPhys != 0UL, "SLPT root missing");

            Assert(IommuDomainStore.TryLookupSlptMapping(dev->SlptRootPhys, iova2M, out ulong phys0, out bool is2M0) && is2M0,
                $"{backend}: contiguous 2 MB VMO at 2 MB-aligned IOVA must install a 2 MB superpage leaf");
            Assert(IommuDomainStore.TryLookupSlptMapping(dev->SlptRootPhys, iova2M + (511UL * PageTables.Page4K), out ulong phys511, out bool is2M511) &&
                is2M511 && phys511 == phys0 + (511UL * PageTables.Page4K),
                $"{backend}: 2 MB superpage leaf must translate all 512 4 KB offsets accurately");

            Assert(IommuDomainStore.TryLookupSlptMapping(dev->SlptRootPhys, iova1M, out _, out bool is2MSub) && !is2MSub,
                $"{backend}: sub-2 MB 1 MB VMO must NEVER install a 2 MB superpage leaf");
            Assert(!IommuDomainStore.TryLookupSlptMapping(dev->SlptRootPhys, iova1M + (256UL * PageTables.Page4K), out _, out _),
                $"{backend}: page immediately beyond 1 MB VMO must remain unmapped (zero neighbor RAM bleed)");

            Assert(IommuDomainStore.TryLookupSlptMapping(dev->SlptRootPhys, iovaUnaligned, out _, out bool is2MUnal) && !is2MUnal,
                $"{backend}: 2 MB VMO at unaligned IOVA must fall back to 4 KB leaves");

            AuditReport liveAudit = KernelAudit.VerifyAll();
            Assert(liveAudit.Passed && liveAudit.FrameAccountingDelta == 0UL,
                $"{backend}: live audit with 2 MB leaf failed delta={liveAudit.FrameAccountingDelta} hdl={liveAudit.HandleIntegrityViolations}");

            uint beforeSlptFrames = dev->SlptFrameCount;
            Assert(IommuDomainStore.UnmapSlptRange(dev->SlptRootPhys, iova2M + PageTables.Page4K, 1u, &dev->SlptFrameCount, dev->SlptQuotaGroupId, out bool split2M) && split2M,
                $"{backend}: partial 4 KB unmap inside 2 MB leaf must atomically split the superpage");
            Assert(dev->SlptFrameCount == beforeSlptFrames + 1u, $"{backend}: atomic split must account exactly one new 4 KB PT frame");
            Assert(IommuDomainStore.TryLookupSlptMapping(dev->SlptRootPhys, iova2M, out ulong postSplit0, out bool postIs2M0) &&
                !postIs2M0 && postSplit0 == phys0,
                $"{backend}: page 0 after split must be a 4 KB leaf preserving original physical frame");
            Assert(!IommuDomainStore.TryLookupSlptMapping(dev->SlptRootPhys, iova2M + PageTables.Page4K, out _, out _),
                $"{backend}: unmapped page 1 inside split superpage must be absent");
            Assert(IommuDomainStore.TryLookupSlptMapping(dev->SlptRootPhys, iova2M + (2UL * PageTables.Page4K), out ulong postSplit2, out bool postIs2M2) &&
                !postIs2M2 && postSplit2 == phys0 + (2UL * PageTables.Page4K),
                $"{backend}: page 2 after split must remain mapped as a 4 KB leaf");

            Assert(IommuDomainStore.BindVmo(task, devHandle, vmo2M, iova2M, DmaRights.None) == KernelStatus.Ok, $"{backend}: unbind split 2 MB VMO failed");
            Assert(IommuDomainStore.BindVmo(task, devHandle, vmo1M, iova1M, DmaRights.None) == KernelStatus.Ok, $"{backend}: unbind 1 MB VMO failed");
            Assert(IommuDomainStore.BindVmo(task, devHandle, vmoUnaligned, iovaUnaligned, DmaRights.None) == KernelStatus.Ok, $"{backend}: unbind unaligned VMO failed");

            TaskManager.DestroyHostTask(task);
            AuditReport afterAudit = KernelAudit.VerifyAll();
            Assert(afterAudit.Passed && afterAudit.FrameAccountingDelta == 0UL,
                $"{backend}: post-teardown audit failed delta={afterAudit.FrameAccountingDelta}");
        }

        /// <summary>Verifies that disabling <see cref="IommuDomainStore.SupportsSuperpage2M"/> forces 4 KB SLPT leaves even for aligned 2 MB VMOs.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestSuperpage2MDisabledFlagFallback(Action resetKernelWorld)
        {
            resetKernelWorld();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true, supportsSuperpage2M: false);

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            uint devId = RegisterAndGrantSyntheticDevice(task, out ulong devHandle);
            Assert(VmoStore.Create(task, PageTables.Page2M, 0UL, out ulong vmo2M) == KernelStatus.Ok, "2 MB VMO create failed");
            ulong iova = 0x0000_0020_0000_0000UL;
            Assert(IommuDomainStore.BindVmo(task, devHandle, vmo2M, iova, DmaRights.ReadWrite) == KernelStatus.Ok, "Bind failed");
            DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(devId);
            Assert(IommuDomainStore.TryLookupSlptMapping(dev->SlptRootPhys, iova, out _, out bool is2M) && !is2M,
                "VT-d without CAP.SLLPS 2 MB support must use 4 KB leaves");
            TaskManager.DestroyHostTask(task);
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.FrameAccountingDelta == 0UL, "Fallback 4 KB audit failed");
        }

        /// <summary>Verifies synchronous CapRevoke flushing, bounded 256-frame destroyed-VMO holding-pen buffering, KernelAudit conservation while buffered, and automatic drain at 256 frames.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestDestroyedVmoHoldingPenAndSynchronousCapRevoke(Action resetKernelWorld)
        {
            resetKernelWorld();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true, supportsSuperpage2M: true);

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            _ = RegisterAndGrantSyntheticDevice(task, out ulong devHandle);

            Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out ulong anchorVmo) == KernelStatus.Ok, "Anchor VMO create failed");
            Assert(IommuDomainStore.BindVmo(task, devHandle, anchorVmo, 0x0000_0010_0000_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "Anchor bind failed");

            Assert(VmoStore.Create(task, 16UL * PageTables.Page4K, 0UL, out ulong revVmo) == KernelStatus.Ok, "Revoke VMO create failed");
            Assert(VmoStore.Grant(task, revVmo, RightsMask.Read | RightsMask.Write | RightsMask.Map, out ulong revGrant) == KernelStatus.Ok, "Revoke VMO grant failed");
            Assert(IommuDomainStore.BindVmo(task, devHandle, revGrant, 0x0000_0010_0010_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "Derived bind failed");

            ulong syncBeforeRevoke = KernelPlatform.IommuIotlbFlushCount;
            Assert(SyscallContractCore.DispatchCapRevoke(task, revVmo, 0UL, 0UL) == KernelStatus.Ok, "CapRevoke derived grant failed");
            Assert(KernelPlatform.IommuIotlbFlushCount > syncBeforeRevoke, "CapRevoke must flush hardware IOTLB synchronously");
            Assert(IommuDomainStore.PendingFlushFrameCount == 0u, "CapRevoke must never defer frames into holding pen");

            ulong freeBeforeDestroy = PhysicalAllocator.FreeFrameCount;
            ulong syncBeforeBatch = KernelPlatform.IommuIotlbFlushCount;
            Assert(VmoStore.Create(task, 16UL * PageTables.Page4K, 0UL, out ulong batchVmo0) == KernelStatus.Ok, "Batch VMO 0 create failed");
            Assert(IommuDomainStore.BindVmo(task, devHandle, batchVmo0, 0x0000_0010_0020_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "Batch VMO 0 bind failed");
            ulong syncBeforeClose0 = KernelPlatform.IommuIotlbFlushCount;
            Assert(SyscallContractCore.DispatchCapRevoke(task, batchVmo0, 1UL, 0UL) == KernelStatus.Ok, "Destroy batch VMO 0 failed");
            Assert(IommuDomainStore.PendingFlushFrameCount == 16u, $"Destroyed 16-page VMO must buffer 16 frames in holding pen, got {IommuDomainStore.PendingFlushFrameCount}");
            Assert(KernelPlatform.IommuIotlbFlushCount == syncBeforeClose0, "First destroyed VMO within 256-frame cap must defer hardware IOTLB flush");
            Assert(PhysicalAllocator.FreeFrameCount <= freeBeforeDestroy - 16UL, "Held destroyed-VMO frames must not be returned to free allocator before IOTLB flush");

            AuditReport bufferedAudit = KernelAudit.VerifyAll();
            Assert(bufferedAudit.Passed && bufferedAudit.FrameAccountingDelta == 0UL,
                $"KernelAudit must conserve all frames with delta=0 while 16 frames sit in holding pen (delta={bufferedAudit.FrameAccountingDelta})");

            for (uint i = 1u; i <= 16u; i++)
            {
                Assert(VmoStore.Create(task, 16UL * PageTables.Page4K, 0UL, out ulong bv) == KernelStatus.Ok, $"Batch VMO {i} create failed");
                ulong iova = 0x0000_0010_0020_0000UL + ((ulong)i * 0x20000UL);
                Assert(IommuDomainStore.BindVmo(task, devHandle, bv, iova, DmaRights.ReadWrite) == KernelStatus.Ok, $"Batch VMO {i} bind failed");
                Assert(SyscallContractCore.DispatchCapRevoke(task, bv, 1UL, 0UL) == KernelStatus.Ok, $"Batch VMO {i} destroy failed");
                Assert(IommuDomainStore.PendingFlushFrameCount <= IommuDomainStore.MaxPendingFlushFrames, "Holding pen exceeded 256-frame hard cap");
            }
            Assert(IommuDomainStore.TotalDeferredFlushBatches >= 1UL, "Exceeding 256 buffered frames must force a synchronous holding-pen drain");
            Assert(KernelPlatform.IommuIotlbFlushCount > syncBeforeBatch, "Forced holding-pen drain must invoke hardware IOTLB flush");

            Assert(IommuDomainStore.DrainPendingDestroyedVmoFlushes(), "Manual drain failed");
            Assert(IommuDomainStore.PendingFlushFrameCount == 0u, "Drain must empty holding pen");

            TaskManager.DestroyHostTask(task);
            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && finalAudit.FrameAccountingDelta == 0UL, "Post-batching audit failed");
        }

        /// <summary>Verifies that a hardware IOTLB flush timeout during holding-pen drain permanently quarantines buffered frames without returning them to <see cref="PhysicalAllocator"/>.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestHoldingPenDrainTimeoutQuarantinesFrames(Action resetKernelWorld)
        {
            resetKernelWorld();
            IommuDomainStore.ActivateHardware(IommuBackendKind.AmdVi, slptLevels: 4, agawCode: 2, coherent: true, supportsSuperpage2M: true);

            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            uint devId = RegisterAndGrantSyntheticDevice(task, out ulong devHandle);
            Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out ulong anchor) == KernelStatus.Ok, "Anchor create failed");
            Assert(IommuDomainStore.BindVmo(task, devHandle, anchor, 0x0000_0010_0000_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "Anchor bind failed");

            Assert(VmoStore.Create(task, 8UL * PageTables.Page4K, 0UL, out ulong victim) == KernelStatus.Ok, "Victim create failed");
            Assert(IommuDomainStore.BindVmo(task, devHandle, victim, 0x0000_0010_0010_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "Victim bind failed");
            Assert(SyscallContractCore.DispatchCapRevoke(task, victim, 1UL, 0UL) == KernelStatus.Ok, "Victim destroy failed");
            Assert(IommuDomainStore.PendingFlushFrameCount == 8u, "Expected 8 buffered frames");

            ulong freeBeforeFailDrain = PhysicalAllocator.FreeFrameCount;
            ulong quarBefore = IommuDomainStore.QuarantinedHwFrameCount;
            KernelPlatform.FailNextIommuIotlbFlush = true;
            Assert(!IommuDomainStore.DrainPendingDestroyedVmoFlushes(), "Timed-out holding-pen drain must return false");
            Assert(IommuDomainStore.PendingFlushFrameCount == 0u, "Timed-out drain must clear holding pen");
            Assert(IommuDomainStore.QuarantinedHwFrameCount == quarBefore + 8UL, "All 8 unconfirmed holding-pen frames must be quarantined");
            Assert(PhysicalAllocator.FreeFrameCount == freeBeforeFailDrain, "Unconfirmed holding-pen frames must NEVER be returned to free allocator");
            DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(devId);
            Assert(dev != null && dev->PermanentlyQuarantined != 0u, "Device timing out on holding-pen drain must be permanently quarantined");

            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.FrameAccountingDelta == 0UL, "Post-quarantine audit must conserve all frames with delta=0");

            TaskManager.DestroyHostTask(task);
            AuditReport afterDestroy = KernelAudit.VerifyAll();
            Assert(afterDestroy.Passed && afterDestroy.FrameAccountingDelta == 0UL, "Post-destroy quarantine audit failed");
        }

        /// <summary>Verifies F01 UnmapSlptRange preserves the 2 MB PDE and sibling DMA mappings when SplitSlpt2MTo4K fails under quota exhaustion.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestSlpt2MSplitOomPreservesSiblingPage(Action resetKernelWorld)
        {
            resetKernelWorld();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true, supportsSuperpage2M: true);
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            uint devId = RegisterAndGrantSyntheticDevice(task, out ulong devHandle);
            Assert(VmoStore.Create(task, PageTables.Page2M, 0UL, out ulong vmo2M) == KernelStatus.Ok, "2 MB VMO create failed");
            ulong iova2M = 0x0000_0020_0000_0000UL;
            Assert(IommuDomainStore.BindVmo(task, devHandle, vmo2M, iova2M, DmaRights.ReadWrite) == KernelStatus.Ok, "2 MB bind failed");

            DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(devId);
            Assert(IommuDomainStore.TryLookupSlptMapping(dev->SlptRootPhys, iova2M, out ulong origPhys, out bool is2M) && is2M, "Expected 2 MB superpage leaf");

            uint tightQg = 0u;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(TaskQuotaStore.TryBindChildGroupLocked(0u, requestNewGroup: true, maxFrames: 1UL, maxHandles: 0u, maxThreads: 0u, out tightQg), "Create tight quota group failed");
                Assert(TaskQuotaStore.TryChargeFramesLocked(tightQg, 1UL), "Exhaust tight quota group failed");
                IrqSpinLock.Release(tlk, tTok);
            }

            bool cleared = IommuDomainStore.UnmapSlptRange(dev->SlptRootPhys, iova2M, 1u, &dev->SlptFrameCount, tightQg, out bool touched2M);
            Assert(!cleared && !touched2M, "UnmapSlptRange must fail cleanly without clearing 2 MB PDE when split runs out of quota");
            Assert(IommuDomainStore.TryLookupSlptMapping(dev->SlptRootPhys, iova2M + PageTables.Page4K, out ulong siblingPhys, out bool siblingIs2M) &&
                siblingIs2M && siblingPhys == origPhys + PageTables.Page4K,
                "Sibling DMA page must remain mapped when 2 MB split fails");

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                TaskQuotaStore.RefundFramesLocked(tightQg, 1UL);
                TaskQuotaStore.ReleaseReferenceLocked(tightQg);
                IrqSpinLock.Release(tlk, tTok);
            }
            TaskManager.DestroyHostTask(task);
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.FrameAccountingDelta == 0UL, $"Post-F01 audit failed delta={audit.FrameAccountingDelta}");
        }

        /// <summary>Verifies F13 RegisterPermanentHardwareFrame chains 8,193 permanent frames cleanly with zero audit delta.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestPermanentFrameChainPast8192AndAudit(Action resetKernelWorld)
        {
            resetKernelWorld();
            const int TargetFrames = 8193;
            for (int i = 0; i < TargetFrames; i++)
            {
                ulong f = PhysicalAllocator.AllocZeroFrame4K();
                Assert(f != 0UL, $"Frame allocation {i} failed");
                Assert(IommuDomainStore.RegisterPermanentHardwareFrame(f), $"RegisterPermanentHardwareFrame failed at {i}");
            }
            Assert(IommuDomainStore.PermanentHwFrameCount == (uint)TargetFrames,
                $"Expected {TargetFrames} registered permanent frames, got {IommuDomainStore.PermanentHwFrameCount}");
            Assert(IommuDomainStore.GetPermanentHwFramePhys(8192u) != 0UL, "Frame index 8192 must be retrievable from chained page list");

            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.FrameAccountingDelta == 0UL,
                $"KernelAudit failed with 8193 permanent frames: delta={audit.FrameAccountingDelta} h={audit.HandleIntegrityViolations}");
            IommuDomainStore.ResetAllForTests();
            AuditReport after = KernelAudit.VerifyAll();
            Assert(after.Passed && after.FrameAccountingDelta == 0UL, "ResetAllForTests leaked chained permanent frames");
        }

        /// <summary>Verifies F19 TryBuildPermanentRmrrSlpt rolls back all newly allocated frames when a region fails validation or mapping.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestRmrrBuildFailureRollsBackFrames(Action resetKernelWorld)
        {
            resetKernelWorld();
            AcpiIommu.Reset();
            Assert(AcpiIommu.TryRegisterSyntheticRmrr(0, 0x0010, 0x0040_0000UL, 0x0040_0FFFUL), "Synthetic RMRR registration failed");
            DmarRmrrRegion* reg = AcpiIommu.GetRmrrRegion(0u);
            reg->BasePhys = 0x0050_0000UL;
            reg->LimitPhys = 0x0040_0000UL;

            DeviceDescriptor dev = default;
            dev.Active = 1u;
            dev.Segment = 0;
            dev.Bdf = 0x0010;
            dev.HasRmrr = 1;

            uint permBefore = IommuDomainStore.PermanentHwFrameCount;
            ulong allocBefore = IommuDomainStore.AllocatedFrameCount;
            ulong freeBefore = PhysicalAllocator.FreeFrameCount;

            Assert(!IommuDomainStore.TryBuildPermanentRmrrSlpt(&dev, IommuBackendKind.IntelVtd, 4, coherent: true, out ulong badRoot) && badRoot == 0UL,
                "Invalid inverted RMRR range must fail TryBuildPermanentRmrrSlpt");
            Assert(IommuDomainStore.PermanentHwFrameCount == permBefore &&
                IommuDomainStore.AllocatedFrameCount == allocBefore &&
                PhysicalAllocator.FreeFrameCount == freeBefore &&
                dev.RmrrSlptRootPhys == 0UL,
                "Failed TryBuildPermanentRmrrSlpt must leak zero frames");

            reg->BasePhys = 0x0040_0000UL;
            reg->LimitPhys = 0x0040_1FFFUL;
            Assert(IommuDomainStore.TryBuildPermanentRmrrSlpt(&dev, IommuBackendKind.IntelVtd, 4, coherent: true, out ulong okRoot) && okRoot != 0UL,
                "Valid 2-page RMRR range must build permanent SLPT");
            IommuDomainStore.ResetAllForTests();
            AcpiIommu.Reset();
        }

        /// <summary>Verifies F56 IommuDomainStore demand-paged binding blocks scale past 256 bindings and reject overlaps in O(log n).</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestIommuBindingDynamicGrowthAndOverlap(Action resetKernelWorld)
        {
            resetKernelWorld();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true, supportsSuperpage2M: true);
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            _ = RegisterAndGrantSyntheticDevice(task, out ulong devHandle);

            const int BindCount = 320;
            Assert(VmoStore.Create(task, PageTables.Page4K, 0UL, out ulong sharedVmo) == KernelStatus.Ok, "Shared VMO create failed");
            for (int i = 0; i < BindCount; i++)
            {
                ulong iova = 0x0000_0030_0000_0000UL + ((ulong)i * 0x2000UL);
                Assert(IommuDomainStore.BindVmo(task, devHandle, sharedVmo, iova, DmaRights.ReadWrite) == KernelStatus.Ok, $"Bind {i} failed");
            }
            Assert(IommuDomainStore.BindVmo(task, devHandle, sharedVmo, 0x0000_0030_0000_0000UL + (150UL * 0x2000UL), DmaRights.ReadWrite) == KernelStatus.Busy,
                "Overlapping IOVA must be rejected with Busy");

            AuditReport mid = KernelAudit.VerifyAll();
            Assert(mid.Passed && mid.FrameAccountingDelta == 0UL, $"Audit with 320 bindings failed delta={mid.FrameAccountingDelta} h={mid.HandleIntegrityViolations}");

            for (int i = 0; i < BindCount; i++)
            {
                ulong iova = 0x0000_0030_0000_0000UL + ((ulong)i * 0x2000UL);
                Assert(IommuDomainStore.BindVmo(task, devHandle, sharedVmo, iova, DmaRights.None) == KernelStatus.Ok, $"Unbind {i} failed");
            }
            TaskManager.DestroyHostTask(task);
            AuditReport after = KernelAudit.VerifyAll();
            Assert(after.Passed && after.FrameAccountingDelta == 0UL, $"Post-320-binding audit failed delta={after.FrameAccountingDelta}");
        }
    }
}
