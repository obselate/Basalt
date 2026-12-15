using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Constructs the documented Basalt Boot Info v1 handoff VMO and launches the root Ring-3 G# Supervisor SIP with zero post-handoff kernel assistance.</summary>
    internal static unsafe class RootBootHandoff
    {
        /// <summary>Fixed Ring-3 virtual base address where the 16 KiB read-only BasaltBootInfo VMO is mapped into the root supervisor.</summary>
        internal const ulong BootInfoVirtAddr = 0x0000_0080_0000_0000UL;

        /// <summary>Fixed Ring-3 virtual base address where the 4 KiB system control and telemetry VMO is mapped into the root supervisor.</summary>
        internal const ulong ResultVirtAddr = 0x0000_0080_0001_0000UL;

        /// <summary>Byte length of the read-only BasaltBootInfo VMO (four 4 KiB pages).</summary>
        internal const ulong BootInfoVmoBytes = 4UL * PageTables.Page4K;

        /// <summary>Root supervisor role executing boot self-check (child creation, bootstrap channel, VMO transfer, reply, and cleanup).</summary>
        internal const uint RoleBootSelfCheck = 10u;

        /// <summary>Root supervisor role executing autonomous Ring-3 NVMe launch plus two consecutive post-crash driver replacements.</summary>
        internal const uint RoleAutonomousNvmeLifecycle = 11u;

        /// <summary>Root supervisor role launching the immutable frozen-ABI compatibility client ABIV1.EXE purely from Ring 3.</summary>
        internal const uint RoleAbiBinaryCompatV1 = 12u;

        /// <summary>8-byte ASCII image tag for SUPERVISOR.EXE.</summary>
        internal const ulong ImageTagSupervisor = 0x5349_5652_4550_5553UL;

        /// <summary>8-byte ASCII image tag for RINGBENCH.EXE.</summary>
        internal const ulong ImageTagRingBench = 0x4843_4E42_474E_4952UL;

        /// <summary>8-byte ASCII image tag for PICOHOST.EXE.</summary>
        internal const ulong ImageTagPicoHost = 0x5453_4F48_4F43_4950UL;

        /// <summary>8-byte ASCII image tag for NVME.EXE.</summary>
        internal const ulong ImageTagNvme = 0x0000_0000_454D_564EUL;

        /// <summary>Base acknowledgement sentinel written by root SUPERVISOR.EXE after waking from its service WaitSetWait.</summary>
        private const ulong ServiceWakeAckBase = 0x5356_4341_434B_0000UL;

        /// <summary>Resident root supervisor task tracked during production boot_smoke=0 execution.</summary>
        private static TaskControlBlock* _persistentSupTask;

        /// <summary>Resident root supervisor primary thread tracked during production boot_smoke=0 execution.</summary>
        private static ThreadControlBlock* _persistentSupThread;

        /// <summary>Higher-half pointer to the root supervisor result VMO page used for persistent system control requests.</summary>
        private static ulong* _persistentResultPtr;

        /// <summary>Host-side service channel endpoint paired with the root supervisor service endpoint during persistent boot.</summary>
        private static ulong _persistentHostServiceEp;

        /// <summary>8-byte ASCII image tag for GUESTELF.ELF.</summary>
        internal const ulong ImageTagGuestElf = 0x464C_4554_5345_5547UL;

        /// <summary>8-byte ASCII image tag for GUESTPE.EXE.</summary>
        internal const ulong ImageTagGuestPe = 0x0045_5054_5345_5547UL;

        /// <summary>8-byte ASCII image tag for ABIFUZZ.EXE.</summary>
        internal const ulong ImageTagAbiFuzz = 0x005A_5A55_4649_4241UL;

        /// <summary>8-byte ASCII image tag for CHAOS.EXE.</summary>
        internal const ulong ImageTagChaos = 0x0000_0053_4F41_4843UL;

        /// <summary>8-byte ASCII image tag for ABIV1.EXE.</summary>
        internal const ulong ImageTagAbiV1 = 0x0000_0031_5649_4241UL;

        /// <summary>Minimum number of required \EFI\BASALT\ binaries staged into BasaltBootInfo v1.</summary>
        internal const uint MinimumBootImageCount = 5u;

        /// <summary>Maximum number of staged boot image descriptors that fit inside the 16 KiB BasaltBootInfo VMO.</summary>
        internal const uint MaxBootImageEntries = 240u;

        /// <summary>Launches SUPERVISOR.EXE as the root Ring-3 task with one BasaltBootInfo handoff and waits for clean completion.</summary>
        /// <param name="role">Root supervisor execution role selector.</param>
        /// <param name="targetRounds">Requested round count for bounded runs.</param>
        /// <param name="seed">Deterministic 64-bit boot seed.</param>
        /// <param name="bootSmoke">Non-zero when booted in automated boot_smoke mode.</param>
        /// <param name="timeoutSeconds">Maximum wall-clock seconds to wait before aborting.</param>
        /// <param name="outResults">Receives up to <paramref name="outResultCount"/> 64-bit result words written by the root supervisor into ResultVirtAddr.</param>
        /// <param name="outResultCount">Number of 64-bit result words allocated in <paramref name="outResults"/> (default 16, maximum 64).</param>
        /// <returns>True when the root supervisor completed with status word 1 and zero frame leaks.</returns>
        internal static bool RunAutonomousSupervisor(
            uint role,
            ulong targetRounds,
            ulong seed,
            byte bootSmoke,
            ulong timeoutSeconds,
            ulong* outResults,
            int outResultCount = 16)
        {
            int copyCount = outResultCount < 16 ? 16 : (outResultCount > 64 ? 64 : outResultCount);
            for (int i = 0; i < copyCount; i++)
            {
                outResults[i] = 0UL;
            }
            byte* supBytes = UefiSipImageReader.SupervisorPtr;
            if (supBytes == null || UefiSipImageReader.SupervisorLength == 0)
            {
                return false;
            }

            TaskControlBlock* supTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (supTask == null)
            {
                return false;
            }
            supTask->IsRootTask = 1u;

            KernelStatus loadSt = PeImageLoader.LoadPe32Plus(supTask, supBytes, UefiSipImageReader.SupervisorLength, 0, out ulong supEntry, out _);
            if (loadSt != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(supTask);
                return false;
            }

            if (VmoStore.Create(supTask, BootInfoVmoBytes, 0, out ulong bootInfoRootVmo) != KernelStatus.Ok ||
                VmoStore.Map(supTask, 0, bootInfoRootVmo, BootInfoVirtAddr, 0, BootInfoVmoBytes, MapProt.Read, out _) != KernelStatus.Ok ||
                VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong resultVmo) != KernelStatus.Ok ||
                VmoStore.Map(supTask, 0, resultVmo, ResultVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(supTask);
                return false;
            }

            const RightsMask BootRoRights = RightsMask.Read | RightsMask.Map | RightsMask.Grant | RightsMask.Transfer;
            BasaltBootInfoHeader hdr = default;
            hdr.Magic = BasaltBootInfoHeader.ExpectedMagic;
            hdr.AbiVersion = 1u;
            hdr.HeaderBytes = (uint)sizeof(BasaltBootInfoHeader);
            hdr.TscHz = LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL;
            hdr.OnlineCpuCount = CpuLocal.OnlineCpuCount > 0 ? CpuLocal.OnlineCpuCount : 1u;
            hdr.IommuActive = IommuDomainStore.IsHardwareActive ? (byte)1 : (byte)0;
            hdr.IommuBackendKind = (byte)IommuDomainStore.BackendKind;
            hdr.InterruptRemapActive = IommuDomainStore.IsHardwareActive ? (byte)1 : (byte)0;
            hdr.BootSmoke = bootSmoke;
            hdr.DeviceTableOffset = (uint)sizeof(BasaltBootInfoHeader);
            hdr.ImageTableOffset = (uint)sizeof(BasaltBootInfoHeader) + ((uint)IommuDomainStore.MaxDevices * (uint)sizeof(BasaltBootDeviceEntry));
            hdr.SupervisorRole = role;
            hdr.TargetRounds = targetRounds;
            hdr.Seed = seed;

            if (GopConsole.PhysicalBase != 0UL && GopConsole.FrameBufferSize != 0UL)
            {
                ulong gopBytes = (GopConsole.FrameBufferSize + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL);
                ulong maxVmoBytes = (ulong)VmoStore.MaxPagesPerVmo * PageTables.Page4K;
                if (gopBytes > maxVmoBytes)
                {
                    gopBytes = maxVmoBytes;
                }
                if (VmoStore.CreatePhysicalMmio(supTask, GopConsole.PhysicalBase, gopBytes, writeCombining: true, out ulong gopVmoHandle) == KernelStatus.Ok)
                {
                    hdr.GopFramebufferVmoHandle = gopVmoHandle;
                    hdr.GopPhysicalBase = GopConsole.PhysicalBase;
                    hdr.GopByteLength = gopBytes;
                    hdr.GopWidth = GopConsole.Width;
                    hdr.GopHeight = GopConsole.Height;
                    hdr.GopPixelsPerScanLine = GopConsole.Stride;
                    hdr.GopPixelFormat = GopConsole.PixelFormat;
                }
            }

            uint devCount = 0;
            for (uint id = 1u; id <= IommuDomainStore.MaxDevices; id++)
            {
                DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(id);
                if (dev == null || dev->Active == 0)
                {
                    continue;
                }
                if (IommuDomainStore.GrantDeviceToTask(supTask, id, out ulong rootDevCap) != KernelStatus.Ok)
                {
                    continue;
                }

                BasaltBootDeviceEntry entry = default;
                entry.RootDeviceCapHandle = rootDevCap;
                entry.Segment = dev->Segment;
                entry.Bdf = dev->Bdf;
                entry.VendorId = (ushort)(dev->VendorDeviceId & 0xFFFFu);
                entry.DeviceId = (ushort)(dev->VendorDeviceId >> 16);
                entry.ClassRev = dev->ClassRev;
                entry.MsixVectorCount = dev->MsixTableCount;
                entry.MsixTableBir = dev->MsixTableBir;
                entry.MsixPbaBir = dev->MsixPbaBir;
                entry.MsixTableOffset = dev->MsixTableOffset;
                entry.MsixTableBytes = (uint)dev->MsixTableCount * 16u;
                entry.MsixPbaOffset = dev->MsixPbaOffset;
                entry.MsixPbaBytes = dev->MsixTableCount > 0 ? ((((uint)dev->MsixTableCount + 63u) / 64u) * 8u) : 0u;
                for (int b = 0; b < 6; b++)
                {
                    entry.BarByteSize[b] = dev->BarByteSize[b];
                }
                if (dev->MsixCapOffset != 0 && dev->MsixTableCount > 0)
                {
                    uint tStart = dev->MsixTableOffset & ~0xFFFu;
                    uint tEnd = (dev->MsixTableOffset + entry.MsixTableBytes + 0xFFFu) & ~0xFFFu;
                    entry.MsixTableExcludedPageOffset = tStart;
                    entry.MsixTableExcludedPageCount = (tEnd - tStart) >> 12;

                    uint pStart = dev->MsixPbaOffset & ~0xFFFu;
                    uint pEnd = (dev->MsixPbaOffset + entry.MsixPbaBytes + 0xFFFu) & ~0xFFFu;
                    entry.MsixPbaExcludedPageOffset = pStart;
                    entry.MsixPbaExcludedPageCount = (pEnd - pStart) >> 12;
                }
                entry.BarPrefetchableMask = dev->BarPrefetchableMask;
                entry.Bar0PhysicalBase = dev->BarBasePhys[0];
                entry.SecondaryBarPhysicalBase = dev->BarBasePhys[2] != 0UL ? dev->BarBasePhys[2] : dev->BarBasePhys[1];

                ulong entryOff = (ulong)hdr.DeviceTableOffset + ((ulong)devCount * (ulong)sizeof(BasaltBootDeviceEntry));
                if (VmoStore.WriteBytes(supTask, bootInfoRootVmo, entryOff, (byte*)&entry, (ulong)sizeof(BasaltBootDeviceEntry)) != KernelStatus.Ok)
                {
                    TaskManager.DestroyTask(supTask);
                    return false;
                }
                devCount++;
            }
            hdr.DeviceCount = devCount;

            uint imgCount = 0;
            bool stagedAllImages = true;
            for (uint i = 0; i < UefiSipImageReader.StagedCount; i++)
            {
                if (!UefiSipImageReader.TryGetImage(i, out ulong tag, out byte* imgPtr, out nuint imgLen))
                {
                    stagedAllImages = false;
                    break;
                }
                stagedAllImages &= StageImageVmoEntry(supTask, bootInfoRootVmo, hdr.ImageTableOffset, ref imgCount, tag, imgPtr, imgLen);
            }
            if (!stagedAllImages || imgCount < MinimumBootImageCount)
            {
                TaskManager.DestroyTask(supTask);
                return false;
            }
            hdr.ImageCount = imgCount;
            uint bootInfoSlot = HandleCodec.GetSlotIndex(bootInfoRootVmo);
            uint bootInfoGen = HandleCodec.GetGeneration(bootInfoRootVmo);
            hdr.BootInfoVmoHandle = HandleCodec.Pack(bootInfoGen, BootRoRights, ObjectKind.Vmo, bootInfoSlot);

            if (VmoStore.WriteBytes(supTask, bootInfoRootVmo, 0UL, (byte*)&hdr, (ulong)sizeof(BasaltBootInfoHeader)) != KernelStatus.Ok ||
                !TaskManager.TryAttenuateHandleRights(supTask, bootInfoRootVmo, ObjectKind.Vmo, BootRoRights, out ulong attenuatedBootInfo) ||
                attenuatedBootInfo != hdr.BootInfoVmoHandle)
            {
                TaskManager.DestroyTask(supTask);
                return false;
            }

            if (bootSmoke == 0)
            {
                UefiSipImageReader.ReclaimStagingFrames();
            }

            ulong* resultPtr = GetFirstVmoPageVirt(supTask, resultVmo);
            if (resultPtr == null)
            {
                TaskManager.DestroyTask(supTask);
                return false;
            }

            ulong hostServiceEp = 0UL;
            ulong supServiceEp = 0UL;
            uint supServiceEpId = 0u;
            if (role == RoleBootSelfCheck)
            {
                if (VmoStore.Create(supTask, PageTables.Page4K, 0, out ulong svcRingVmo) != KernelStatus.Ok ||
                    ChannelStore.CreateChannel(supTask, svcRingVmo, 16u, out hostServiceEp, out supServiceEp) != KernelStatus.Ok)
                {
                    TaskManager.DestroyTask(supTask);
                    return false;
                }
                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                {
                    SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    ChannelStore.TryGetEndpointIdLocked(supTask, supServiceEp, out supServiceEpId);
                    IrqSpinLock.Release(tlk, tTok);
                }
                if (supServiceEpId == 0u)
                {
                    TaskManager.DestroyTask(supTask);
                    return false;
                }
                CpuNative.VolatileWriteU64(resultPtr + 10, supServiceEp);
                CpuNative.VolatileWriteU64(resultPtr + 11, 0UL);
            }

            ThreadControlBlock* supThread = ThreadManager.CreateThread(supTask, supEntry, BootInfoVirtAddr, ResultVirtAddr);
            if (supThread == null)
            {
                TaskManager.DestroyTask(supTask);
                return false;
            }

            ulong startTsc = CpuNative.Rdtsc();
            ulong timeoutTicks = hdr.TscHz * timeoutSeconds;
            Scheduler.VerifyPreemption1kHz = false;
            Scheduler.SubmitThread(supThread, 1u);

            while (CpuNative.VolatileReadU64(resultPtr) == 0UL && (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
            {
                PumpOnce();
            }

            for (int i = 0; i < copyCount; i++)
            {
                outResults[i] = CpuNative.VolatileReadU64(resultPtr + i);
            }

            bool serviceResidencyOk = role != RoleBootSelfCheck;
            if (role == RoleBootSelfCheck && outResults[0] == 1UL)
            {
                while ((supThread->State != ThreadState.Blocked ||
                        !ChannelStore.IsWaitSlotActiveOnEndpoint(supThread->ThreadId, supServiceEpId)) &&
                       supThread->State != ThreadState.Exited &&
                       supThread->State != ThreadState.Free &&
                       (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
                {
                    PumpOnce();
                }

                bool initialParked = supThread->State == ThreadState.Blocked &&
                                     ChannelStore.IsWaitSlotActiveOnEndpoint(supThread->ThreadId, supServiceEpId);
                bool pingReparked = false;
                if (initialParked)
                {
                    CpuNative.VolatileWriteU64(resultPtr + 11, 0UL);
                    ChannelStore.Signal(supTask, hostServiceEp, CpuNative.Rdtsc());
                    while ((CpuNative.VolatileReadU64(resultPtr + 7) != (ServiceWakeAckBase + 1UL) ||
                            supThread->State != ThreadState.Blocked ||
                            !ChannelStore.IsWaitSlotActiveOnEndpoint(supThread->ThreadId, supServiceEpId)) &&
                           supThread->State != ThreadState.Exited &&
                           supThread->State != ThreadState.Free &&
                           (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
                    {
                        PumpOnce();
                    }
                    pingReparked = CpuNative.VolatileReadU64(resultPtr + 7) == (ServiceWakeAckBase + 1UL) &&
                                   supThread->State == ThreadState.Blocked &&
                                   ChannelStore.IsWaitSlotActiveOnEndpoint(supThread->ThreadId, supServiceEpId);
                }

                AuditReport liveSupAudit = KernelAudit.VerifyAll();
                bool liveOk = initialParked && pingReparked && liveSupAudit.Passed;
                outResults[6] = liveOk ? 1UL : 0UL;

                if (!liveOk)
                {
                    Scheduler.DrainAndReset();
                    TaskManager.DestroyTask(supTask);
                    return false;
                }

                if (bootSmoke == 0)
                {
                    WriteAuditSnapshot(resultPtr, in liveSupAudit);
                    _persistentSupTask = supTask;
                    _persistentSupThread = supThread;
                    _persistentResultPtr = resultPtr;
                    _persistentHostServiceEp = hostServiceEp;
                    CpuNative.VolatileWriteU64(resultPtr + 11, 2UL);
                    ChannelStore.Signal(supTask, hostServiceEp, CpuNative.Rdtsc());
                    return true;
                }

                CpuNative.VolatileWriteU64(resultPtr + 11, 1UL);
                ChannelStore.Signal(supTask, hostServiceEp, CpuNative.Rdtsc());
                while (supThread->State != ThreadState.Exited &&
                       supThread->State != ThreadState.Free &&
                       (CpuNative.Rdtsc() - startTsc) < timeoutTicks)
                {
                    PumpOnce();
                }

                bool cleanSmokeExit = (supThread->State == ThreadState.Exited || supThread->State == ThreadState.Free) &&
                                      CpuNative.VolatileReadU64(resultPtr + 7) == (ServiceWakeAckBase + 2UL);
                serviceResidencyOk = liveOk && cleanSmokeExit;
            }

            Scheduler.DrainAndReset();
            TaskManager.DestroyTask(supTask);
            return outResults[0] == 1UL && serviceResidencyOk;
        }

        /// <summary>Reports whether the persistent root supervisor has posted a pending Ring-0 system command awaiting BSP processing.</summary>
        /// <returns>True when a non-zero system command opcode is queued for the BSP.</returns>
        internal static bool HasPendingSystemCommand()
        {
            return _persistentSupTask != null &&
                   _persistentResultPtr != null &&
                   CpuNative.VolatileReadU64(_persistentResultPtr + 48) != 0UL;
        }

        /// <summary>Wakes the BSP when the persistent root supervisor has queued a Ring-0 system audit, reboot, or halt command.</summary>
        /// <param name="caller">Task entering a blocking WaitSetWait call.</param>
        internal static void NotifyBspIfSystemCommandPending(TaskControlBlock* caller)
        {
            if (caller != null &&
                caller == _persistentSupTask &&
                _persistentResultPtr != null &&
                CpuNative.VolatileReadU64(_persistentResultPtr + 48) != 0UL)
            {
                CpuLocalData* bsp = CpuLocal.GetCpuSlot(0u);
                if (bsp != null && CpuLocal.Current()->CpuId != 0u)
                {
                    LocalApic.SendIpi(bsp->ApicId, LocalApic.VectorReschedule);
                }
            }
        }

        /// <summary>Executes the persistent tickless BSP scheduler loop for non-smoke production boot while verifying the root supervisor remains resident.</summary>
        internal static void RunPersistentServiceLoop()
        {
            while (true)
            {
                if (_persistentSupTask == null ||
                    _persistentSupThread == null ||
                    (_persistentSupTask->State != TaskState.Running && _persistentSupTask->State != TaskState.Ready) ||
                    _persistentSupThread->State == ThreadState.Exited ||
                    _persistentSupThread->State == ThreadState.Free)
                {
                    SerialCom1.WriteLine("[FAIL] Persistent root supervisor exited unexpectedly");
                    CpuNative.QemuExit(0x21);
                }

                ProcessPendingSystemCommand();

                CpuNative.SaveAndDisableIrqs();
                IommuHardware.DrainPendingFaults();
                ulong nextWaitDeadline = ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(CpuNative.Rdtsc());
                if (Scheduler.TryRunNextOnCurrentCore())
                {
                    continue;
                }
                if (nextWaitDeadline != TicklessPolicy.NoDeadline)
                {
                    LocalApic.ArmOneShotTscDeadline(nextWaitDeadline);
                }
                else
                {
                    LocalApic.DisarmTimer();
                }
                CpuNative.EnableIrqsAndHaltOnce();
            }
        }

        /// <summary>Processes an authenticated system audit, reboot, or halt request posted by the persistent root supervisor into its shared result VMO.</summary>
        private static void ProcessPendingSystemCommand()
        {
            if (_persistentResultPtr == null || _persistentSupTask == null)
            {
                return;
            }
            ulong cmd = CpuNative.VolatileReadU64(_persistentResultPtr + 48);
            if (cmd == 0UL)
            {
                return;
            }
            if (cmd == 1UL)
            {
                AuditReport rep = KernelAudit.VerifyAll();
                WriteAuditSnapshot(_persistentResultPtr, in rep);
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                ChannelStore.Signal(_persistentSupTask, _persistentHostServiceEp, CpuNative.Rdtsc());
                return;
            }
            if (cmd == 2UL)
            {
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                LocalApic.HaltOtherCpus();
                if (AcpiMadt.ResetRegSupported && AcpiMadt.ResetRegAddr != 0UL)
                {
                    if (AcpiMadt.ResetRegSpace == 1 && AcpiMadt.ResetRegAddr <= 0xFFFFUL)
                    {
                        CpuNative.OutByte((ushort)AcpiMadt.ResetRegAddr, AcpiMadt.ResetValue);
                    }
                    else if (AcpiMadt.ResetRegSpace == 0 && AcpiMadt.ResetRegAddr < PciConfig.MaxDirectMapMmioPhys)
                    {
                        PageTables.MapKernelMmio4K(AcpiMadt.ResetRegAddr);
                        Platform.KernelPlatform.FlushTlbGlobal();
                        Platform.KernelPlatform.WriteMmioU8(AcpiMadt.ResetRegAddr, AcpiMadt.ResetValue);
                    }
                }
                CpuNative.OutByte(0x0CF9, 0x06);
                CpuNative.HaltLoop();
            }
            if (cmd == 3UL)
            {
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                Platform.KernelPlatform.HaltOrQemuExit(0x10);
            }
            CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
        }

        /// <summary>Writes a structured Ring-0 double-entry audit snapshot into result VMO slots 49 through 56.</summary>
        /// <param name="resultPtr">Higher-half pointer to the root supervisor result VMO page.</param>
        /// <param name="rep">Completed kernel audit report.</param>
        private static void WriteAuditSnapshot(ulong* resultPtr, in AuditReport rep)
        {
            CpuNative.VolatileWriteU64(resultPtr + 49, rep.TotalFrames);
            CpuNative.VolatileWriteU64(resultPtr + 50, rep.FreeReported);
            CpuNative.VolatileWriteU64(resultPtr + 51, rep.KernelTableFrames + rep.CpuFrames);
            CpuNative.VolatileWriteU64(resultPtr + 52, rep.TaskFrames + rep.ThreadFrames);
            CpuNative.VolatileWriteU64(resultPtr + 53, rep.VmoFrames);
            CpuNative.VolatileWriteU64(resultPtr + 54, rep.IommuFrames);
            CpuNative.VolatileWriteU64(resultPtr + 55, rep.FrameAccountingDelta);
            CpuNative.VolatileWriteU64(resultPtr + 56, rep.Passed ? 1UL : 0UL);
        }

        /// <summary>Drains pending IOMMU faults, services one local runnable thread, or briefly yields with IF=1 for APIC interrupts.</summary>
        private static void PumpOnce()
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

        /// <summary>Creates a read-only image VMO copy inside <paramref name="supTask"/> and appends a <see cref="BasaltBootImageEntry"/>.</summary>
        /// <param name="supTask">Root supervisor task receiving the read-only image handle.</param>
        /// <param name="bootInfoRootVmo">Writable root boot info VMO handle in <paramref name="supTask"/>.</param>
        /// <param name="imageTableOffset">Byte offset of the image entry table inside <paramref name="bootInfoRootVmo"/>.</param>
        /// <param name="imgCount">Running image entry count incremented on success.</param>
        /// <param name="nameTag">8-byte ASCII image tag.</param>
        /// <param name="bytes">Source binary bytes staged from UEFI.</param>
        /// <param name="byteLen">Exact byte length of <paramref name="bytes"/>.</param>
        /// <returns>True when the image VMO and directory entry were populated.</returns>
        private static bool StageImageVmoEntry(
            TaskControlBlock* supTask,
            ulong bootInfoRootVmo,
            uint imageTableOffset,
            ref uint imgCount,
            ulong nameTag,
            byte* bytes,
            nuint byteLen)
        {
            if (imgCount >= MaxBootImageEntries || bytes == null || byteLen == 0)
            {
                return false;
            }
            if (VmoStore.Create(supTask, (ulong)byteLen, 0, out ulong rootImgVmo) != KernelStatus.Ok ||
                VmoStore.WriteBytes(supTask, rootImgVmo, 0UL, bytes, (ulong)byteLen) != KernelStatus.Ok ||
                !TaskManager.TryAttenuateHandleRights(
                    supTask,
                    rootImgVmo,
                    ObjectKind.Vmo,
                    RightsMask.Read | RightsMask.Map | RightsMask.Grant | RightsMask.Transfer,
                    out ulong roImgHandle))
            {
                return false;
            }

            BasaltBootImageEntry entry = new BasaltBootImageEntry
            {
                NameTag = nameTag,
                ImageVmoHandle = roImgHandle,
                ByteLength = (ulong)byteLen,
                Reserved = 0UL
            };
            ulong entryOff = (ulong)imageTableOffset + ((ulong)imgCount * (ulong)sizeof(BasaltBootImageEntry));
            if (VmoStore.WriteBytes(supTask, bootInfoRootVmo, entryOff, (byte*)&entry, (ulong)sizeof(BasaltBootImageEntry)) != KernelStatus.Ok)
            {
                return false;
            }
            imgCount++;
            return true;
        }

        /// <summary>Resolves the higher-half pointer to the first backing frame of <paramref name="vmoHandle"/> inside <paramref name="task"/>.</summary>
        /// <param name="task">Task owning the VMO handle.</param>
        /// <param name="vmoHandle">Packed 64-bit VMO handle.</param>
        /// <returns>Higher-half pointer to page 0, or null on failure.</returns>
        private static ulong* GetFirstVmoPageVirt(TaskControlBlock* task, ulong vmoHandle)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                ulong* ptr = null;
                if (TaskManager.TryResolveHandleLocked(task, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* slot))
                {
                    VmoObject* vmo = VmoStore.GetVmoPtr(slot->ObjectId);
                    if (vmo->Active != 0 && vmo->PageCount > 0)
                    {
                        ptr = (ulong*)PhysicalAllocator.PhysToVirt(VmoStore.GetBackingFramePhys(vmo, 0));
                    }
                }
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return ptr;
            }
        }
    }
}
