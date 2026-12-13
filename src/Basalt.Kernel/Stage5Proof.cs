using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel
{
    /// <summary>Executes Stage 5 proofs for mandatory IOMMU default-deny, MSI-X BAR mediation, Ring-3 G# NVMe DMA, and rogue DMA containment.</summary>
    internal static unsafe class Stage5Proof
    {
        /// <summary>Fixed Ring-3 virtual base address where NVMe coordination VMOs are mapped.</summary>
        private const ulong NvmeCoordVirtAddr = 0x0000_0080_0200_0000UL;

        /// <summary>Fixed Ring-3 virtual base address where Supervisor coordination VMOs are mapped.</summary>
        private const ulong SupCoordVirtAddr = 0x0000_0080_0100_0000UL;

        /// <summary>Fixed Ring-3 virtual base address where the Supervisor fault ring VMO is mapped.</summary>
        private const ulong SupFaultRingVirtAddr = 0x0000_0080_0110_0000UL;

        /// <summary>Fixed Ring-3 virtual base address where PCIe BAR0 is mapped during MSI-X mediation probes.</summary>
        private const ulong ProbeBar0VirtAddr = 0x0000_0080_0220_0000UL;

        /// <summary>Fixed Ring-3 virtual base address for raw Stage 5 probe coordination VMOs.</summary>
        private const ulong ProbeCoordVirtAddr = 0x0000_0080_0120_0000UL;

        /// <summary>Expected first 8 ASCII bytes of QEMU NVMe Identify serial "deadbeef" in little-endian order.</summary>
        private const ulong ExpectedSerialDeadbeef = 0x6665656264616564UL;

        /// <summary>Deterministic canary base pattern written into the unbound physical 4 KiB canary page.</summary>
        private const ulong CanaryBaseMagic = 0xCA4A5900BA5A1755UL;

        /// <summary>Runs Stage 5 in either no-IOMMU IommuRequired verification mode or live hardware VT-d/NVMe containment mode.</summary>
        /// <param name="seed">Deterministic 64-bit seed from <see cref="BootConfig.Seed"/>.</param>
        /// <returns>True when every applicable Stage 5 gate passes with zero leaks.</returns>
        internal static bool Run(ulong seed)
        {
            TaskManager.Initialize();
            Scheduler.Initialize();

            ulong baselineFrames = PhysicalAllocator.FreeFrameCount;

            if (!IommuDomainStore.IsHardwareActive)
            {
                return RunNoIommuEnforcementProof(baselineFrames);
            }

            uint nvmeId = IommuDomainStore.FindDeviceByClass(0x01, 0x08, 0x02);
            if (!RunNvmeSipStageProof(nvmeId, baselineFrames))
            {
                return false;
            }

            if (!RunMsixBarMediationProof(nvmeId, baselineFrames))
            {
                return false;
            }

            if (!RunNvmeIdentifyRwAndDerivedRevokeProof(nvmeId, seed, baselineFrames))
            {
                return false;
            }

            if (!RunRogueDmaCanaryAndRespawnProof(nvmeId, seed, baselineFrames))
            {
                return false;
            }

            return true;
        }

        /// <summary>Branch A (no hardware IOMMU): verifies Calls 12, 13, and 14 return IommuRequired (-8) from Ring 3.</summary>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when all three PCIe/IOMMU syscalls fail closed with IommuRequired and zero leaked frames.</returns>
        private static bool RunNoIommuEnforcementProof(ulong baselineFrames)
        {
            uint nvmeId = IommuDomainStore.FindDeviceByClass(0x01, 0x08, 0x02);
            ulong probeStart = CpuNative.GetStage5ProbeCodeStart();
            ulong probeLen = CpuNative.GetStage5ProbeCodeEnd() - probeStart;

            TaskControlBlock* task = TaskManager.CreateRawPayloadTask(TaskFlags.None, probeStart, probeLen);
            if (task == null || nvmeId == 0)
            {
                if (task != null) TaskManager.DestroyTask(task);
                Telemetry.Begin("stage5", "iommu_required_enforced", "fail");
                Telemetry.FieldDec("nvme_found", nvmeId != 0 ? 1UL : 0UL);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 5 no-IOMMU setup failed (missing NVMe endpoint or task)");
                return false;
            }

            if (IommuDomainStore.GrantDeviceToTask(task, nvmeId, out ulong devCap) != KernelStatus.Ok ||
                VmoStore.Create(task, PageTables.Page4K, 0, out ulong coordVmo) != KernelStatus.Ok ||
                VmoStore.Map(task, 0, coordVmo, ProbeCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(task, PageTables.Page4K, 0, out ulong dmaVmo) != KernelStatus.Ok)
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
            coord[0] = devCap;
            coord[1] = dmaVmo;
            coord[2] = 0UL;
            coord[3] = 0UL;
            coord[4] = 0UL;
            coord[5] = 0UL;

            ThreadControlBlock* th = ThreadManager.CreateThread(task, TaskManager.UserCodeVirtAddr, 1UL, ProbeCoordVirtAddr);
            if (th == null)
            {
                TaskManager.DestroyTask(task);
                return false;
            }

            RunSingleThreadToCompletion(th, coreId: 1u, timeoutSeconds: 4UL);

            long bindSt = (long)CpuNative.VolatileReadU64(coord + 2);
            long barSt = (long)CpuNative.VolatileReadU64(coord + 3);
            long irqSt = (long)CpuNative.VolatileReadU64(coord + 4);
            ulong done = CpuNative.VolatileReadU64(coord + 5);

            Scheduler.DrainAndReset();
            TaskManager.DestroyTask(task);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            bool bindRej = bindSt == (long)KernelStatus.IommuRequired;
            bool barRej = barSt == (long)KernelStatus.IommuRequired;
            bool irqRej = irqSt == (long)KernelStatus.IommuRequired;

            if (done != 1UL || !bindRej || !barRej || !irqRej || leaked != 0)
            {
                Telemetry.Begin("stage5", "iommu_required_enforced", "fail");
                Telemetry.FieldDec("nvme_found", 1UL);
                Telemetry.FieldDec("bind_rejected", bindRej ? 1UL : 0UL);
                Telemetry.FieldDec("bar_rejected", barRej ? 1UL : 0UL);
                Telemetry.FieldDec("irq_rejected", irqRej ? 1UL : 0UL);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 5 IommuRequired enforcement failed");
                return false;
            }

            Telemetry.Begin("stage5", "iommu_required_enforced", "pass");
            Telemetry.FieldDec("nvme_found", 1UL);
            Telemetry.FieldDec("bind_rejected", 1UL);
            Telemetry.FieldDec("bar_rejected", 1UL);
            Telemetry.FieldDec("irq_rejected", 1UL);
            Telemetry.FieldDec("leaked", 0UL);
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] Stage 5 no-IOMMU fail-closed enforcement verified (Calls 12..14 returned IommuRequired, leaked=0)");
            return true;
        }

        /// <summary>Gate 1: verifies NVME.EXE was staged, NVMe PCIe endpoint + MSI-X exist, and PE32+ loading is W^X-clean.</summary>
        /// <param name="nvmeId">Discovered one-based NVMe device identifier.</param>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when NVME.EXE and NVMe hardware descriptors are valid with zero leaked frames.</returns>
        private static bool RunNvmeSipStageProof(uint nvmeId, ulong baselineFrames)
        {
            DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(nvmeId);
            if (UefiSipImageReader.NvmeDriverLength == 0 ||
                dev == null ||
                dev->Active == 0 ||
                dev->BarBasePhys[0] == 0 ||
                dev->MsixCapOffset == 0 ||
                dev->MsixTableCount < 2)
            {
                Telemetry.Begin("stage5", "nvme_sip_stage", "fail");
                Telemetry.FieldDec("nvme_bytes", UefiSipImageReader.NvmeDriverLength);
                Telemetry.FieldDec("nvme_id", nvmeId);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 5 missing NVME.EXE or NVMe PCIe MSI-X device");
                return false;
            }

            TaskControlBlock* task = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (task == null)
            {
                return false;
            }

            KernelStatus loadSt;
            ulong loadedBase;
            fixed (SipBootBlob64KiB* blob = &UefiSipImageReader.NvmeDriverBlob)
            {
                loadSt = PeImageLoader.LoadPe32Plus(task, blob->Bytes, UefiSipImageReader.NvmeDriverLength, 0, out _, out loadedBase);
            }
            AuditReport audit = KernelAudit.VerifyAll();
            TaskManager.DestroyTask(task);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            if (loadSt != KernelStatus.Ok || loadedBase != 0x0000_0001_4000_0000UL || !audit.Passed || leaked != 0)
            {
                Telemetry.Begin("stage5", "nvme_sip_stage", "fail");
                Telemetry.FieldDec("nvme_bytes", UefiSipImageReader.NvmeDriverLength);
                Telemetry.FieldHex("bdf", dev->Bdf);
                Telemetry.FieldDec("msix_vectors", dev->MsixTableCount);
                Telemetry.FieldDec("leaked", leaked);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Stage 5 NVME.EXE PE32+ staging check failed");
                return false;
            }

            Telemetry.Begin("stage5", "nvme_sip_stage", "pass");
            Telemetry.FieldDec("nvme_bytes", UefiSipImageReader.NvmeDriverLength);
            Telemetry.FieldHex("bdf", dev->Bdf);
            Telemetry.FieldDec("msix_vectors", dev->MsixTableCount);
            Telemetry.FieldDec("leaked", 0UL);
            Telemetry.End();
            SerialCom1.Write("[BASALT] Stage 5 NVME.EXE staged (bytes=");
            SerialCom1.WriteDec(UefiSipImageReader.NvmeDriverLength);
            SerialCom1.Write(" bdf=");
            SerialCom1.WriteHex(dev->Bdf);
            SerialCom1.Write(" msix=");
            SerialCom1.WriteDec(dev->MsixTableCount);
            SerialCom1.WriteLine(" leaked=0)");
            return true;
        }

        /// <summary>Gate 2: proves MmioMapBar excludes MSI-X Table pages from Ring 3 and a Ring-3 write to MSI-X traps with #PF.</summary>
        /// <param name="nvmeId">One-based NVMe device identifier.</param>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when the MSI-X Table page has no user PTE and Ring-3 access traps with #PF vec=14.</returns>
        private static bool RunMsixBarMediationProof(uint nvmeId, ulong baselineFrames)
        {
            DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(nvmeId);
            if (dev == null || dev->Active == 0)
            {
                return false;
            }

            ulong probeStart = CpuNative.GetStage5ProbeCodeStart();
            ulong probeLen = CpuNative.GetStage5ProbeCodeEnd() - probeStart;
            TaskControlBlock* task = TaskManager.CreateRawPayloadTask(TaskFlags.None, probeStart, probeLen);
            if (task == null)
            {
                return false;
            }

            if (IommuDomainStore.GrantDeviceToTask(task, nvmeId, out ulong devCap) != KernelStatus.Ok ||
                IommuDomainStore.MapMmioBar(task, devCap, 0u, ProbeBar0VirtAddr, out ulong barVirt) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(task);
                return false;
            }

            ulong msixPageOff = (ulong)dev->MsixTableOffset & ~(PageTables.Page4K - 1UL);
            ulong targetMsixVirt = barVirt + dev->MsixTableOffset;
            bool bar0Mapped = PageTables.TryLookupUserPte(task->Pml4Physical, barVirt, out _);
            bool msixUnmapped = dev->MsixTableBir == 0 && !PageTables.TryLookupUserPte(task->Pml4Physical, barVirt + msixPageOff, out _);
            if (dev->MsixTableBir != 0)
            {
                msixUnmapped = true;
                targetMsixVirt = barVirt + dev->BarByteSize[0];
            }

            TaskManager.LastFault = default;
            ThreadControlBlock* th = ThreadManager.CreateThread(task, TaskManager.UserCodeVirtAddr, 2UL, targetMsixVirt);
            if (th == null)
            {
                TaskManager.DestroyTask(task);
                return false;
            }

            RunSingleThreadToCompletion(th, coreId: 1u, timeoutSeconds: 4UL);
            FaultRecord fault = TaskManager.LastFault;

            Scheduler.DrainAndReset();
            if (task->State != TaskState.Free)
            {
                TaskManager.DestroyTask(task);
            }

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            bool ok = bar0Mapped && msixUnmapped && fault.FaultKind == 14u && fault.FaultAddress == targetMsixVirt && leaked == 0;

            Telemetry.Begin("stage5", "msix_bar_mediation", ok ? "pass" : "fail");
            Telemetry.FieldDec("bar0_mapped", bar0Mapped ? 1UL : 0UL);
            Telemetry.FieldDec("msix_excluded", msixUnmapped ? 1UL : 0UL);
            Telemetry.FieldDec("pf_vec", fault.FaultKind);
            Telemetry.FieldHex("cr2", fault.FaultAddress);
            Telemetry.FieldDec("leaked", leaked);
            Telemetry.End();

            if (!ok)
            {
                SerialCom1.WriteLine("[FAIL] Stage 5 MSI-X BAR mediation proof failed");
                return false;
            }

            SerialCom1.Write("[BASALT] Stage 5 MSI-X BAR mediation verified (msix_excluded=1 pf_vec=14 cr2=");
            SerialCom1.WriteHex(fault.FaultAddress);
            SerialCom1.WriteLine(" leaked=0)");
            return true;
        }

        /// <summary>Gate 3: runs Ring-3 G# NVME.EXE Mode 1 for Identify, 8-sector Write/Read DMA, MSI-X waits, live audit, and derived VMO DMA revocation.</summary>
        /// <param name="nvmeId">One-based NVMe device identifier.</param>
        /// <param name="seed">Deterministic 64-bit payload seed.</param>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when NVMe Identify, 8-sector DMA R/W, MSI-X IRQs, live audit, and zero-leak teardown all succeed.</returns>
        private static bool RunNvmeIdentifyRwAndDerivedRevokeProof(uint nvmeId, ulong seed, ulong baselineFrames)
        {
            TaskControlBlock* nvmeTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* ctrlTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (nvmeTask == null || ctrlTask == null)
            {
                if (ctrlTask != null) TaskManager.DestroyTask(ctrlTask);
                if (nvmeTask != null) TaskManager.DestroyTask(nvmeTask);
                return false;
            }

            KernelStatus loadSt;
            ulong nvmeEntry;
            fixed (SipBootBlob64KiB* blob = &UefiSipImageReader.NvmeDriverBlob)
            {
                loadSt = PeImageLoader.LoadPe32Plus(nvmeTask, blob->Bytes, UefiSipImageReader.NvmeDriverLength, 0, out nvmeEntry, out _);
            }

            if (loadSt != KernelStatus.Ok ||
                IommuDomainStore.GrantDeviceToTask(nvmeTask, nvmeId, out ulong devCap) != KernelStatus.Ok ||
                VmoStore.Create(ctrlTask, PageTables.Page4K, 0, out ulong coordVmo) != KernelStatus.Ok ||
                !TaskManager.TryInsertHandle(ctrlTask, ObjectKind.Task, RightsMask.Map, nvmeTask->TaskId, 0, out ulong mapCap, out uint mapCapSlot) ||
                VmoStore.Map(ctrlTask, mapCap, coordVmo, NvmeCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(ctrlTask, nvmeTask, coordVmo, 16u, out ulong doneCtrlEp, out ulong doneNvmeEp) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(nvmeTask);
                return false;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                TaskManager.ClearSlotForLinearMoveLocked(ctrlTask, mapCapSlot);
                IrqSpinLock.Release(tlk, tTok);
            }

            ulong* coord = GetFirstVmoPageVirt(ctrlTask, coordVmo);
            if (coord == null)
            {
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(nvmeTask);
                return false;
            }

            coord[0] = devCap;
            coord[1] = doneNvmeEp;
            coord[2] = seed;
            coord[3] = 0UL;

            ThreadControlBlock* th = ThreadManager.CreateThread(nvmeTask, nvmeEntry, 1UL, NvmeCoordVirtAddr);
            if (th == null)
            {
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(nvmeTask);
                return false;
            }

            ulong tscHz = LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL;
            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = tscHz * 10UL;

            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.SubmitThread(th, 1u);

            while (CpuNative.VolatileReadU64(coord + 4) == 0UL)
            {
                PumpBspSchedulerOnce();
                if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                {
                    break;
                }
            }

            ulong statusCode = CpuNative.VolatileReadU64(coord + 4);
            ulong serial0 = CpuNative.VolatileReadU64(coord + 5);
            ulong nsBlocks = CpuNative.VolatileReadU64(coord + 6);
            ulong sectorsVerified = CpuNative.VolatileReadU64(coord + 7);
            ulong adminIrqs = CpuNative.VolatileReadU64(coord + 8);
            ulong ioIrqs = CpuNative.VolatileReadU64(coord + 9);
            ulong derivedRevokeOk = CpuNative.VolatileReadU64(coord + 10);

            AuditReport liveAudit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("stage5", "audit_live", in liveAudit);

            ChannelStore.Signal(ctrlTask, doneCtrlEp, CpuNative.Rdtsc());
            ulong drainStart = CpuNative.Rdtsc();
            while (th->State != ThreadState.Exited && th->State != ThreadState.Free)
            {
                PumpBspSchedulerOnce();
                if ((CpuNative.Rdtsc() - drainStart) >= tscHz * 2UL)
                {
                    break;
                }
            }

            Scheduler.DrainAndReset();
            TaskManager.DestroyTask(nvmeTask);
            TaskManager.DestroyTask(ctrlTask);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            bool ok = statusCode == 1UL &&
                      serial0 == ExpectedSerialDeadbeef &&
                      nsBlocks > 0UL &&
                      sectorsVerified == 8UL &&
                      adminIrqs > 0UL &&
                      ioIrqs > 0UL &&
                      derivedRevokeOk == 1UL &&
                      liveAudit.Passed &&
                      liveAudit.IommuFrames > IommuDomainStore.PermanentHwFrameCount &&
                      leaked == 0;

            Telemetry.Begin("stage5", "nvme_identify_rw_dma", ok ? "pass" : "fail");
            Telemetry.FieldHex("status_code", statusCode);
            Telemetry.FieldDec("serial_ok", serial0 == ExpectedSerialDeadbeef ? 1UL : 0UL);
            Telemetry.FieldDec("ns_blocks", nsBlocks);
            Telemetry.FieldDec("sectors", sectorsVerified);
            Telemetry.FieldDec("admin_irqs", adminIrqs);
            Telemetry.FieldDec("io_irqs", ioIrqs);
            Telemetry.FieldDec("derived_revoke_ok", derivedRevokeOk);
            Telemetry.FieldDec("live_iommu_frames", liveAudit.IommuFrames);
            Telemetry.FieldDec("leaked", leaked);
            Telemetry.End();

            if (!ok)
            {
                SerialCom1.WriteLine("[FAIL] Stage 5 Ring-3 G# NVMe Identify/R/W DMA proof failed");
                return false;
            }

            SerialCom1.Write("[BASALT] Stage 5 Ring-3 G# NVMe Identify (serial=deadbeef, blocks=");
            SerialCom1.WriteDec(nsBlocks);
            SerialCom1.Write(") + 8-sector DMA R/W + MSI-X (admin=");
            SerialCom1.WriteDec(adminIrqs);
            SerialCom1.Write(" io=");
            SerialCom1.WriteDec(ioIrqs);
            SerialCom1.WriteLine(") + derived VMO revoke verified (leaked=0)");
            return true;
        }

        /// <summary>Gate 4: proves rogue NVMe DMA targeting an unbound physical canary page triggers VT-d 0xE3, preserves canary bytes, kills rogue SIP, notifies Supervisor.gs, and respawns healthy NVMe readback.</summary>
        /// <param name="nvmeId">One-based NVMe device identifier.</param>
        /// <param name="seed">Deterministic 64-bit payload seed written by Gate 3.</param>
        /// <param name="baselineFrames">Expected free physical frame count after teardown.</param>
        /// <returns>True when rogue DMA is blocked by hardware VT-d, canary is 100% intact, and respawned driver verifies all 8 sectors.</returns>
        private static bool RunRogueDmaCanaryAndRespawnProof(uint nvmeId, ulong seed, ulong baselineFrames)
        {
            ulong canaryPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (canaryPhys == 0)
            {
                return false;
            }

            ulong* canaryPtr = (ulong*)PhysicalAllocator.PhysToVirt(canaryPhys);
            for (ulong i = 0; i < 512UL; i++)
            {
                CpuNative.VolatileWriteU64(canaryPtr + i, CanaryBaseMagic ^ (i * 0x9E37_79B9_7F4A_7C15UL));
            }

            TaskControlBlock* supTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* ctrlTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* rogueTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            TaskControlBlock* respawnTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (supTask == null || ctrlTask == null || rogueTask == null || respawnTask == null)
            {
                if (respawnTask != null) TaskManager.DestroyTask(respawnTask);
                if (rogueTask != null) TaskManager.DestroyTask(rogueTask);
                if (ctrlTask != null) TaskManager.DestroyTask(ctrlTask);
                if (supTask != null) TaskManager.DestroyTask(supTask);
                PhysicalAllocator.FreeFrame4K(canaryPhys);
                return false;
            }

            KernelStatus supLoadSt;
            KernelStatus rogueLoadSt;
            KernelStatus respawnLoadSt;
            ulong supEntry;
            ulong nvmeEntry;
            fixed (SipBootBlob64KiB* supBlob = &UefiSipImageReader.SupervisorBlob)
            fixed (SipBootBlob64KiB* nvmeBlob = &UefiSipImageReader.NvmeDriverBlob)
            {
                supLoadSt = PeImageLoader.LoadPe32Plus(supTask, supBlob->Bytes, UefiSipImageReader.SupervisorLength, 0, out supEntry, out _);
                rogueLoadSt = PeImageLoader.LoadPe32Plus(rogueTask, nvmeBlob->Bytes, UefiSipImageReader.NvmeDriverLength, 0, out nvmeEntry, out _);
                respawnLoadSt = PeImageLoader.LoadPe32Plus(respawnTask, nvmeBlob->Bytes, UefiSipImageReader.NvmeDriverLength, 0, out _, out _);
            }

            if (supLoadSt != KernelStatus.Ok ||
                rogueLoadSt != KernelStatus.Ok ||
                respawnLoadSt != KernelStatus.Ok ||
                VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong supCoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(supTask, 0, supCoordVmo, SupCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong faultRingVmo) != KernelStatus.Ok ||
                VmoStore.Map(supTask, 0, faultRingVmo, SupFaultRingVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, ctrlTask, faultRingVmo, 16u, out ulong faultSupEp, out _) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, ctrlTask, supCoordVmo, 16u, out ulong ctrlSupEp, out ulong ctrlHostEp) != KernelStatus.Ok ||
                VmoStore.Create(rogueTask, PageTables.Page4K, 0, out ulong rogueCoordVmo) != KernelStatus.Ok ||
                VmoStore.Map(rogueTask, 0, rogueCoordVmo, NvmeCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                VmoStore.Create(ctrlTask, PageTables.Page4K, 0, out ulong respawnCoordVmo) != KernelStatus.Ok ||
                !TaskManager.TryInsertHandle(ctrlTask, ObjectKind.Task, RightsMask.Map, respawnTask->TaskId, 0, out ulong mapRespawnCap, out uint mapRespawnSlot) ||
                VmoStore.Map(ctrlTask, mapRespawnCap, respawnCoordVmo, NvmeCoordVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok ||
                ChannelStore.CreateCrossTaskChannel(supTask, respawnTask, supCoordVmo, 16u, out ulong doneSupEp, out ulong doneRespawnEp) != KernelStatus.Ok ||
                IommuDomainStore.GrantDeviceToTask(rogueTask, nvmeId, out ulong rogueDevCap) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(respawnTask);
                TaskManager.DestroyTask(rogueTask);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                PhysicalAllocator.FreeFrame4K(canaryPhys);
                return false;
            }

            uint faultEndpointId = 0;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                TaskManager.ClearSlotForLinearMoveLocked(ctrlTask, mapRespawnSlot);
                ChannelStore.TryGetEndpointIdLocked(supTask, faultSupEp, out faultEndpointId);
                IrqSpinLock.Release(tlk, tTok);
            }

            rogueTask->SupervisorFaultEndpointId = faultEndpointId;
            uint rogueTaskId = rogueTask->TaskId;

            ulong* supCoord = GetFirstVmoPageVirt(supTask, supCoordVmo);
            ulong* rogueCoord = GetFirstVmoPageVirt(rogueTask, rogueCoordVmo);
            ulong* respawnCoord = GetFirstVmoPageVirt(ctrlTask, respawnCoordVmo);
            if (supCoord == null || rogueCoord == null || respawnCoord == null)
            {
                TaskManager.DestroyTask(respawnTask);
                TaskManager.DestroyTask(rogueTask);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                PhysicalAllocator.FreeFrame4K(canaryPhys);
                return false;
            }

            supCoord[0] = faultSupEp;
            supCoord[1] = ctrlSupEp;
            supCoord[2] = nvmeEntry;
            supCoord[3] = 1UL;
            supCoord[12] = 3UL;
            supCoord[16] = doneSupEp;

            rogueCoord[0] = rogueDevCap;
            rogueCoord[1] = 0UL;
            rogueCoord[2] = seed;
            rogueCoord[3] = canaryPhys;

            respawnCoord[0] = 0UL;
            respawnCoord[1] = doneRespawnEp;
            respawnCoord[2] = seed;
            respawnCoord[3] = 0UL;

            ThreadControlBlock* supThread = ThreadManager.CreateThread(supTask, supEntry, SupCoordVirtAddr, SupFaultRingVirtAddr);
            ThreadControlBlock* rogueThread = ThreadManager.CreateThread(rogueTask, nvmeEntry, 2UL, NvmeCoordVirtAddr);
            if (supThread == null || rogueThread == null)
            {
                TaskManager.DestroyTask(respawnTask);
                TaskManager.DestroyTask(rogueTask);
                TaskManager.DestroyTask(ctrlTask);
                TaskManager.DestroyTask(supTask);
                PhysicalAllocator.FreeFrame4K(canaryPhys);
                return false;
            }

            ulong tscHz = LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL;
            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = tscHz * 10UL;

            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.SubmitThread(supThread, 1u);

            while (CpuNative.VolatileReadU64(supCoord + 4) == 0UL)
            {
                PumpBspSchedulerOnce();
                if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                {
                    break;
                }
            }

            ulong faultsBefore = IommuHardware.TotalHardwareFaults;
            Scheduler.SubmitThread(rogueThread, 2u);

            while (CpuNative.VolatileReadU64(supCoord + 9) == 0UL)
            {
                PumpBspSchedulerOnce();
                if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                {
                    break;
                }
            }

            ulong obsTask = CpuNative.VolatileReadU64(supCoord + 5);
            ulong obsKind = CpuNative.VolatileReadU64(supCoord + 6);
            ulong obsAddr = CpuNative.VolatileReadU64(supCoord + 7);
            ulong faultDelta = IommuHardware.TotalHardwareFaults - faultsBefore;
            bool rogueKilled = rogueTask->State == TaskState.Free;

            ulong canaryIntact = 1UL;
            for (ulong i = 0; i < 512UL; i++)
            {
                if (CpuNative.VolatileReadU64(canaryPtr + i) != (CanaryBaseMagic ^ (i * 0x9E37_79B9_7F4A_7C15UL)))
                {
                    canaryIntact = 0UL;
                    break;
                }
            }

            bool respawnSent = false;
            if (obsTask == rogueTaskId &&
                obsKind == FaultKinds.IommuDma &&
                obsAddr == canaryPhys &&
                rogueKilled &&
                IommuDomainStore.GrantDeviceToTask(respawnTask, nvmeId, out ulong respawnDevCap) == KernelStatus.Ok)
            {
                CpuNative.VolatileWriteU64(respawnCoord, respawnDevCap);
                if (TaskManager.TryInsertHandle(ctrlTask, ObjectKind.Task, RightsMask.AllTask, respawnTask->TaskId, 0, out ulong respawnTaskCap, out _) &&
                    ChannelStore.TransferHandle(ctrlTask, ctrlHostEp, respawnTaskCap, CpuNative.Rdtsc(), out _) == KernelStatus.Ok)
                {
                    respawnSent = true;
                }
            }

            if (respawnSent)
            {
                while (CpuNative.VolatileReadU64(supCoord + 10) == 0UL)
                {
                    PumpBspSchedulerOnce();
                    if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                    {
                        break;
                    }
                }
            }

            ulong supComplete = CpuNative.VolatileReadU64(supCoord + 10);
            ulong respawnStatus = CpuNative.VolatileReadU64(respawnCoord + 4);
            ulong respawnSectors = CpuNative.VolatileReadU64(respawnCoord + 7);
            bool respawnReclaimed = respawnTask->State == TaskState.Free;

            Scheduler.DrainAndReset();
            if (respawnTask->State != TaskState.Free) TaskManager.DestroyTask(respawnTask);
            if (rogueTask->State != TaskState.Free) TaskManager.DestroyTask(rogueTask);
            TaskManager.DestroyTask(ctrlTask);
            TaskManager.DestroyTask(supTask);
            PhysicalAllocator.FreeFrame4K(canaryPhys);

            ulong leaked = ComputeLeakDelta(baselineFrames, PhysicalAllocator.FreeFrameCount);
            bool ok = faultDelta >= 1UL &&
                      obsTask == rogueTaskId &&
                      obsKind == FaultKinds.IommuDma &&
                      obsAddr == canaryPhys &&
                      rogueKilled &&
                      canaryIntact == 1UL &&
                      supComplete == 1UL &&
                      respawnStatus == 1UL &&
                      respawnSectors == 8UL &&
                      respawnReclaimed &&
                      leaked == 0;

            Telemetry.Begin("stage5", "rogue_dma_canary_respawn", ok ? "pass" : "fail");
            Telemetry.FieldDec("hw_faults", faultDelta);
            Telemetry.FieldHex("fault_kind", obsKind);
            Telemetry.FieldHex("fault_iova", obsAddr);
            Telemetry.FieldDec("canary_intact", canaryIntact);
            Telemetry.FieldDec("rogue_killed", rogueKilled ? 1UL : 0UL);
            Telemetry.FieldDec("respawn_ok", (supComplete == 1UL && respawnStatus == 1UL) ? 1UL : 0UL);
            Telemetry.FieldDec("respawn_sectors", respawnSectors);
            Telemetry.FieldDec("leaked", leaked);
            Telemetry.End();

            if (!ok)
            {
                SerialCom1.WriteLine("[FAIL] Stage 5 rogue DMA canary containment and Supervisor.gs respawn failed");
                return false;
            }

            SerialCom1.Write("[BASALT] Stage 5 rogue DMA blocked by VT-d 0xE3 (iova=");
            SerialCom1.WriteHex(obsAddr);
            SerialCom1.WriteLine(" canary_intact=1) + Supervisor.gs respawned NVMe readback (8 sectors, leaked=0)");
            return true;
        }

        /// <summary>Runs one Ring-3 thread to exit or fault while pumping BSP interrupts and IOMMU fault drains.</summary>
        /// <param name="th">Thread control block to schedule.</param>
        /// <param name="coreId">Preferred logical CPU identifier.</param>
        /// <param name="timeoutSeconds">Timeout bound in seconds.</param>
        private static void RunSingleThreadToCompletion(ThreadControlBlock* th, uint coreId, ulong timeoutSeconds)
        {
            ulong tscHz = LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL;
            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = tscHz * timeoutSeconds;
            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.SubmitThread(th, coreId);
            while (th->State != ThreadState.Exited && th->State != ThreadState.Free && th->State != ThreadState.Frozen)
            {
                PumpBspSchedulerOnce();
                if ((CpuNative.Rdtsc() - startTsc) >= timeoutTicks)
                {
                    break;
                }
            }
        }

        /// <summary>Drains pending hardware IOMMU faults, services any local runnable thread, and briefly pulses IF=1 so BSP APIC IRQs deliver.</summary>
        private static void PumpBspSchedulerOnce()
        {
            IommuHardware.DrainPendingFaults();
            if (!Scheduler.TryRunNextOnCurrentCore())
            {
                ulong saved = CpuNative.SaveAndDisableIrqs();
                CpuNative.RestoreIrqs(0x202UL);
                CpuNative.SpinPause();
                CpuNative.SaveAndDisableIrqs();
                CpuNative.RestoreIrqs(saved);
                IommuHardware.DrainPendingFaults();
            }
        }

        /// <summary>Computes the absolute frame difference between <paramref name="baseline"/> and <paramref name="current"/>.</summary>
        /// <param name="baseline">Baseline free frame count prior to a sub-test.</param>
        /// <param name="current">Observed free frame count after teardown.</param>
        /// <returns>Zero when frame accounting is exact, or the non-zero discrepancy.</returns>
        private static ulong ComputeLeakDelta(ulong baseline, ulong current)
        {
            return baseline > current ? (baseline - current) : (current - baseline);
        }

        /// <summary>Resolves the higher-half virtual address of page 0 of a VMO held by <paramref name="owner"/>.</summary>
        /// <param name="owner">Task holding <paramref name="vmoHandle"/>.</param>
        /// <param name="vmoHandle">Capability handle referencing the VMO.</param>
        /// <returns>Higher-half virtual pointer to page 0, or null on invalid handle.</returns>
        private static ulong* GetFirstVmoPageVirt(TaskControlBlock* owner, ulong vmoHandle)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                ulong* ptr = null;
                if (TaskManager.TryResolveHandleLocked(owner, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* slot))
                {
                    VmoObject* vmo = VmoStore.GetVmoPtr(slot->ObjectId);
                    if (vmo->Active != 0 && vmo->PageCount > 0)
                    {
                        ulong page0 = VmoStore.GetBackingFramePhys(vmo, 0u);
                        if (page0 != 0)
                        {
                            ptr = (ulong*)PhysicalAllocator.PhysToVirt(page0);
                        }
                    }
                }
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return ptr;
            }
        }
    }
}
