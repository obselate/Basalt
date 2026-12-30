using Basalt.Kernel.Arch;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Constructs the Basalt Boot Info v1 handoff VMO, launches the root Ring-3 PE32+ task, and runs the persistent BSP service loop.</summary>
    internal static unsafe class RootBootHandoff
    {
        /// <summary>Fixed Ring-3 virtual base address where the read-only BasaltBootInfo VMO is mapped into the root task.</summary>
        internal const ulong BootInfoVirtAddr = 0x0000_0080_0000_0000UL;

        /// <summary>Minimum byte length of the read-only BasaltBootInfo VMO (four 4 KB pages for V1 client compatibility).</summary>
        internal const ulong MinBootInfoVmoBytes = 4UL * PageTables.Page4K;

        /// <summary>8-byte ASCII image tag for SUPERVISOR.EXE.</summary>
        internal const ulong ImageTagSupervisor = 0x5349_5652_4550_5553UL;

        /// <summary>Maximum number of staged boot image descriptors supported in a dynamic BasaltBootInfo VMO.</summary>
        internal const uint MaxBootImageEntries = 4096u;

        /// <summary>Maximum ASCII byte count accepted per root serial console log request.</summary>
        private const ulong MaxSerialLogBytes = 1024UL;

        /// <summary>Resident root Ring-3 task control block.</summary>
        private static TaskControlBlock* _persistentSupTask;

        /// <summary>Resident root Ring-3 primary thread control block.</summary>
        private static ThreadControlBlock* _persistentSupThread;

        /// <summary>Higher-half pointer to the root task control VMO page used for system commands.</summary>
        private static ulong* _persistentResultPtr;

        /// <summary>Host-side service channel endpoint paired with the root task service endpoint.</summary>
        private static ulong _persistentHostServiceEp;

        /// <summary>Launches the Ring-3 PE32+ root task selected by <paramref name="config"/>, stages BasaltBootInfo v1, and reclaims UEFI staging frames.</summary>
        /// <param name="config">Parsed boot configuration specifying root image tag, profile, seed, and auto-halt flag.</param>
        /// <returns>True when the root task was loaded and scheduled onto the SMP runqueues.</returns>
        internal static bool LaunchRootTask(in BootConfig config)
        {
            ulong rootTag = config.RootImageTag != 0UL ? config.RootImageTag : ImageTagSupervisor;
            byte* rootBytes = UefiSipImageReader.GetPtrByTag(rootTag);
            nuint rootLen = UefiSipImageReader.GetLengthByTag(rootTag);
            if (rootBytes == null || rootLen == 0)
            {
                return false;
            }

            TaskControlBlock* rootTask = TaskManager.CreateEmptyTask(TaskFlags.None);
            if (rootTask == null)
            {
                return false;
            }
            rootTask->IsRootTask = 1u;

            KernelStatus loadSt = PeImageLoader.LoadPe32Plus(rootTask, rootBytes, rootLen, 0, out ulong rootEntry, out _);
            if (loadSt != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(rootTask);
                return false;
            }

            uint activeDevCount = 0u;
            for (uint id = 1u; id <= (uint)IommuDomainStore.MaxDevices; id++)
            {
                DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(id);
                if (dev != null && dev->Active != 0)
                {
                    activeDevCount++;
                }
            }
            uint stagedImgCount = UefiSipImageReader.StagedCount;
            uint deviceTableOffset = (uint)sizeof(BasaltBootInfoHeader);
            uint imageTableOffset = deviceTableOffset + (activeDevCount * (uint)sizeof(BasaltBootDeviceEntry));
            ulong rawBootInfoBytes = (ulong)imageTableOffset + ((ulong)stagedImgCount * (ulong)sizeof(BasaltBootImageEntry));
            ulong platformExtOffset = (rawBootInfoBytes + 63UL) & ~63UL;
            ulong totalBootInfoBytes = platformExtOffset + (ulong)sizeof(BasaltBootPlatformExt);
            ulong bootInfoVmoBytes = totalBootInfoBytes <= MinBootInfoVmoBytes
                ? MinBootInfoVmoBytes
                : ((totalBootInfoBytes + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL));
            ulong resultVirtAddr = BootInfoVirtAddr + bootInfoVmoBytes + 0x10000UL;

            if (VmoStore.Create(rootTask, bootInfoVmoBytes, 0, out ulong bootInfoRootVmo) != KernelStatus.Ok ||
                VmoStore.Map(rootTask, 0, bootInfoRootVmo, BootInfoVirtAddr, 0, bootInfoVmoBytes, MapProt.Read, out _) != KernelStatus.Ok ||
                VmoStore.Create(rootTask, PageTables.Page4K, 0, out ulong resultVmo) != KernelStatus.Ok ||
                VmoStore.Map(rootTask, 0, resultVmo, resultVirtAddr, 0, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(rootTask);
                return false;
            }

            const RightsMask BootRoRights = RightsMask.Read | RightsMask.Map | RightsMask.Grant | RightsMask.Transfer;
            BasaltBootInfoHeader hdr = default;
            hdr.Magic = BasaltBootInfoHeader.ExpectedMagic;
            hdr.AbiVersion = 1u;
            hdr.HeaderBytes = (uint)sizeof(BasaltBootInfoHeader);
            hdr.TscHz = ArchHal.CycleFrequencyHz;
            hdr.OnlineCpuCount = ArchHal.OnlineCpuCount;
            hdr.IommuActive = IommuDomainStore.IsHardwareActive ? (byte)1 : (byte)0;
            hdr.IommuBackendKind = (byte)IommuDomainStore.BackendKind;
            hdr.InterruptRemapActive = (IommuDomainStore.IsHardwareActive && ArchHal.IsInterruptRemapActive) ? (byte)1 : (byte)0;
            hdr.BootFlags = (byte)((config.AutoHalt & 1u) |
                ((uint)(UefiBootVariables.SecureBootActive & 1u) << 1) |
                ((uint)(UefiBootVariables.SetupModeActive & 1u) << 2) |
                ((UefiSipImageReader.ActiveBootSlot == 1 ? 1u : 0u) << 3) |
                ((uint)(UefiBootVariables.NvramBootRegistered & 1u) << 4) |
                ((uint)(config.HardwareCompat & 1u) << 5) |
                ((UefiSipImageReader.ActiveBootSlot == 2 ? 1u : 0u) << 6) |
                ((UefiSipImageReader.SlotLifecycleState == (byte)BootSlotLifecycleState.Promoting ? 1u : 0u) << 7));
            hdr.DeviceTableOffset = deviceTableOffset;
            hdr.ImageTableOffset = imageTableOffset;
            hdr.SupervisorRole = config.Profile != 0u ? config.Profile : 10u;
            hdr.TargetRounds = 1UL;
            hdr.Seed = config.Seed;

            if (GopConsole.PhysicalBase != 0UL && GopConsole.FrameBufferSize != 0UL)
            {
                ulong gopBytes = (GopConsole.FrameBufferSize + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL);
                ulong maxVmoBytes = (ulong)VmoStore.MaxMmioPagesPerVmo * PageTables.Page4K;
                if (gopBytes > maxVmoBytes)
                {
                    gopBytes = maxVmoBytes;
                }
                if (VmoStore.CreatePhysicalMmio(rootTask, GopConsole.PhysicalBase, gopBytes, writeCombining: true, out ulong gopVmoHandle) == KernelStatus.Ok)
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
            for (uint id = 1u; id <= (uint)IommuDomainStore.MaxDevices; id++)
            {
                DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(id);
                if (dev == null || dev->Active == 0)
                {
                    continue;
                }
                if (IommuDomainStore.GrantDeviceToTask(rootTask, id, out ulong rootDevCap) != KernelStatus.Ok)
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
                if (VmoStore.WriteBytes(rootTask, bootInfoRootVmo, entryOff, (byte*)&entry, (ulong)sizeof(BasaltBootDeviceEntry)) != KernelStatus.Ok)
                {
                    TaskManager.DestroyTask(rootTask);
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
                stagedAllImages &= StageImageVmoEntry(rootTask, bootInfoRootVmo, hdr.ImageTableOffset, ref imgCount, tag, imgPtr, imgLen);
            }
            if (!stagedAllImages || imgCount == 0u)
            {
                TaskManager.DestroyTask(rootTask);
                return false;
            }
            hdr.ImageCount = imgCount;

            byte* kernelImgPtr = UefiSipImageReader.GetKernelImagePtr();
            nuint kernelImgLen = UefiSipImageReader.StagedKernelBytes;
            if (kernelImgPtr != null && kernelImgLen >= 512 && kernelImgLen <= 0xFFFFFFFFu)
            {
                ulong kAligned = ((ulong)kernelImgLen + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL);
                if (VmoStore.Create(rootTask, kAligned, 0, out ulong kVmo) == KernelStatus.Ok &&
                    VmoStore.WriteBytes(rootTask, kVmo, 0UL, kernelImgPtr, (ulong)kernelImgLen) == KernelStatus.Ok &&
                    TaskManager.TryAttenuateHandleRights(rootTask, kVmo, ObjectKind.Vmo, BootRoRights, out ulong kRoHandle))
                {
                    hdr.KernelImageBytes = (uint)kernelImgLen;
                    hdr.KernelImageVmoHandle = kRoHandle;
                }
            }

            uint bootInfoSlot = HandleCodec.GetSlotIndex(bootInfoRootVmo);
            uint bootInfoGen = HandleCodec.GetGeneration(bootInfoRootVmo);
            hdr.BootInfoVmoHandle = HandleCodec.Pack(bootInfoGen, BootRoRights, ObjectKind.Vmo, bootInfoSlot);

            BasaltBootPlatformExt platformExt = default;
            platformExt.Magic = BasaltBootPlatformExt.ExpectedMagic;
            platformExt.StructBytes = (uint)sizeof(BasaltBootPlatformExt);
            platformExt.EntropySourceFlags = UefiEntropyAndTime.EntropySourceFlags;
            platformExt.BootUtcSeconds = UefiEntropyAndTime.BootUtcSeconds;
            platformExt.BootCycleAnchor = UefiEntropyAndTime.BootCycleAnchor;
            platformExt.UtcSourceFlags = UefiEntropyAndTime.UtcSourceFlags;
            platformExt.CpuFeatureFlags = ArchHal.CpuCryptoFeatureFlags;
            UefiEntropyAndTime.CopySeedToBuffer(platformExt.BootEntropySeed);
            if (ArchHal.TryReadHardwareRandom64(out ulong freshHwSeed))
            {
                platformExt.BootEntropySeed[0] ^= freshHwSeed;
                platformExt.EntropySourceFlags |= ArchHal.HardwareEntropyFlags;
            }
            byte* bootCfgPtr = UefiSipImageReader.GetBootCfgPtr();
            nuint bootCfgLen = UefiSipImageReader.StagedBootCfgBytes;
            if (bootCfgPtr != null && bootCfgLen > 0)
            {
                ulong cfgAligned = ((ulong)bootCfgLen + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL);
                if (VmoStore.Create(rootTask, cfgAligned, 0, out ulong cfgVmoHandle) == KernelStatus.Ok &&
                    VmoStore.WriteBytes(rootTask, cfgVmoHandle, 0UL, bootCfgPtr, (ulong)bootCfgLen) == KernelStatus.Ok &&
                    TaskManager.TryAttenuateHandleRights(rootTask, cfgVmoHandle, ObjectKind.Vmo, BootRoRights, out ulong cfgRoHandle))
                {
                    platformExt.BootCfgVmoHandle = cfgRoHandle;
                    platformExt.BootCfgBytes = (ulong)bootCfgLen;
                }
            }
            ulong actualPlatformExtOffset = (((ulong)hdr.ImageTableOffset + ((ulong)hdr.ImageCount * (ulong)sizeof(BasaltBootImageEntry))) + 63UL) & ~63UL;

            if (VmoStore.WriteBytes(rootTask, bootInfoRootVmo, actualPlatformExtOffset, (byte*)&platformExt, (ulong)sizeof(BasaltBootPlatformExt)) != KernelStatus.Ok ||
                VmoStore.WriteBytes(rootTask, bootInfoRootVmo, 0UL, (byte*)&hdr, (ulong)sizeof(BasaltBootInfoHeader)) != KernelStatus.Ok ||
                !TaskManager.TryAttenuateHandleRights(rootTask, bootInfoRootVmo, ObjectKind.Vmo, BootRoRights, out ulong attenuatedBootInfo) ||
                attenuatedBootInfo != hdr.BootInfoVmoHandle)
            {
                TaskManager.DestroyTask(rootTask);
                return false;
            }

            UefiSipImageReader.ReclaimStagingFrames();

            ulong* resultPtr = GetFirstVmoPageVirt(rootTask, resultVmo);
            if (resultPtr == null)
            {
                TaskManager.DestroyTask(rootTask);
                return false;
            }

            if (VmoStore.Create(rootTask, PageTables.Page4K, 0, out ulong svcRingVmo) != KernelStatus.Ok ||
                ChannelStore.CreateChannel(rootTask, svcRingVmo, 16u, out ulong hostServiceEp, out ulong rootServiceEp) != KernelStatus.Ok)
            {
                TaskManager.DestroyTask(rootTask);
                return false;
            }

            CpuNative.VolatileWriteU64(resultPtr + 10, rootServiceEp);
            CpuNative.VolatileWriteU64(resultPtr + 11, 2UL);

            ThreadControlBlock* rootThread = ThreadManager.CreateThread(rootTask, rootEntry, BootInfoVirtAddr, resultVirtAddr);
            if (rootThread == null)
            {
                TaskManager.DestroyTask(rootTask);
                return false;
            }

            AuditReport preLaunchAudit = KernelAudit.VerifyAll();
            WriteAuditSnapshot(resultPtr, in preLaunchAudit);

            _persistentSupTask = rootTask;
            _persistentSupThread = rootThread;
            _persistentResultPtr = resultPtr;
            _persistentHostServiceEp = hostServiceEp;
            Scheduler.SubmitThread(rootThread, 1u);
            return true;
        }

        /// <summary>Reports whether the persistent root task has posted a pending Ring-0 system command awaiting BSP processing.</summary>
        /// <returns>True when a non-zero system command opcode is queued for the BSP.</returns>
        internal static bool HasPendingSystemCommand()
        {
            return _persistentSupTask != null &&
                   _persistentResultPtr != null &&
                   CpuNative.VolatileReadU64(_persistentResultPtr + 48) != 0UL;
        }

        /// <summary>Wakes the BSP when the persistent root task has queued a Ring-0 system audit, reboot, halt, or serial log command.</summary>
        /// <param name="caller">Task entering a blocking WaitSetWait call.</param>
        internal static void NotifyBspIfSystemCommandPending(TaskControlBlock* caller)
        {
            if (caller != null &&
                caller == _persistentSupTask &&
                _persistentResultPtr != null &&
                CpuNative.VolatileReadU64(_persistentResultPtr + 48) != 0UL)
            {
                if (CpuLocal.Current()->CpuId != 0u)
                {
                    ArchHal.SendRescheduleIpi(0u);
                }
            }
        }

        /// <summary>Executes the permanent tickless BSP scheduler loop while servicing root system commands and verifying root residency.</summary>
        internal static void RunPersistentServiceLoop()
        {
            while (true)
            {
                ProcessPendingSystemCommand();

                if (_persistentSupTask == null ||
                    _persistentSupThread == null ||
                    (_persistentSupTask->State != TaskState.Running && _persistentSupTask->State != TaskState.Ready) ||
                    _persistentSupThread->State == ThreadState.Exited ||
                    _persistentSupThread->State == ThreadState.Free)
                {
                    ArchHal.SerialWriteLine("[FAIL] Persistent root task exited unexpectedly");
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    GopConsole.RenderBootFailureSummary("ROOT_EXIT_FAIL", 0UL, 0UL);
                    Platform.KernelPlatform.HaltOrQemuExit(0x21);
                }

                CpuNative.SaveAndDisableIrqs();
                ArchHal.DrainPendingIommuFaults();
                ulong nextWaitDeadline = ChannelStore.WakeExpiredWaitersOnCpu(0u, ArchHal.ReadCycleCounter());
                if (Scheduler.TryRunNextOnCurrentCore())
                {
                    continue;
                }
                if (HasPendingSystemCommand())
                {
                    ArchHal.DisarmTimer();
                    ArchHal.EnableIrqs();
                    continue;
                }
                if (nextWaitDeadline != TicklessPolicy.NoDeadline)
                {
                    ArchHal.ArmOneShotDeadline(nextWaitDeadline);
                }
                else
                {
                    ArchHal.DisarmTimer();
                }
                ArchHal.EnableIrqsAndHaltOnce();
            }
        }

        /// <summary>Processes an authenticated system audit, reboot, halt, or serial log request posted by the root task into its control VMO.</summary>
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
                IommuDomainStore.DrainPendingDestroyedVmoFlushes();
                AuditReport rep = KernelAudit.VerifyAll();
                WriteAuditSnapshot(_persistentResultPtr, in rep);
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                ChannelStore.Signal(_persistentSupTask, _persistentHostServiceEp, CpuNative.Rdtsc());
                return;
            }
            if (cmd == 2UL)
            {
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                ArchHal.HaltOtherCpus();
                Platform.KernelPlatform.HardwareReset();
            }
            if (cmd == 3UL)
            {
                ulong arg = CpuNative.VolatileReadU64(_persistentResultPtr + 47);
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                FlightRecorder.Record(
                    ArchHal.ReadCycleCounter(),
                    FlightRecorder.PackTag4('H', 'A', 'L', 'T'),
                    FlightRecorder.PackTag4('E', 'X', 'I', 'T'),
                    arg,
                    0UL);
                byte exitCode = arg == 0UL ? (byte)0x10 : (byte)0x21;
                if (arg == 0UL)
                {
                    GopConsole.FillBanner(0x0022AA44u, 32);
                }
                else
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    GopConsole.RenderBootFailureSummary("ROOT_HALT_FAIL", arg, 0UL);
                }
                Platform.KernelPlatform.HaltOrQemuExit(exitCode);
            }
            if (cmd == 4UL)
            {
                ulong len = CpuNative.VolatileReadU64(_persistentResultPtr + 47);
                if (len > MaxSerialLogBytes)
                {
                    len = MaxSerialLogBytes;
                }
                if (len > 0UL)
                {
                    ArchHal.SerialWriteAsciiBuffer(((byte*)_persistentResultPtr) + 0x400, (int)len);
                }
                CpuNative.VolatileWriteU64(_persistentResultPtr + 47, 0UL);
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                ChannelStore.Signal(_persistentSupTask, _persistentHostServiceEp, CpuNative.Rdtsc());
                return;
            }
            if (cmd == 5UL)
            {
                ulong targetVmoHandle = CpuNative.VolatileReadU64(_persistentResultPtr + 47);
                byte* snap = FlightRecorder.FinalizeSnapshot("LIVE", 0UL);
                ulong written = 0UL;
                if (targetVmoHandle != 0UL)
                {
                    if (VmoStore.WriteBytes(_persistentSupTask, targetVmoHandle, 0UL, snap, 4096UL) == KernelStatus.Ok)
                    {
                        written = 4096UL;
                    }
                }
                else
                {
                    byte* dst = ((byte*)_persistentResultPtr) + 0x400;
                    for (int i = 0; i < 1024; i++)
                    {
                        dst[i] = snap[FlightRecorderPage.SummaryByteOffset + i];
                    }
                    written = 1024UL;
                }
                CpuNative.VolatileWriteU64(_persistentResultPtr + 47, written);
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                ChannelStore.Signal(_persistentSupTask, _persistentHostServiceEp, CpuNative.Rdtsc());
                return;
            }
            if (cmd == 6UL)
            {
                uint compatFlags = (uint)CpuNative.VolatileReadU64(_persistentResultPtr + 47);
                ulong verifiedImgs = CpuNative.VolatileReadU64(_persistentResultPtr + 46);
                FlightRecorder.Record(
                    ArchHal.ReadCycleCounter(),
                    FlightRecorder.PackTag4('C', 'O', 'M', 'P'),
                    FlightRecorder.PackTag4('P', 'A', 'S', 'S'),
                    compatFlags,
                    verifiedImgs);
                DiagnosticQrCard.RenderHardwareCompatCard(compatFlags, verifiedImgs);
                CpuNative.VolatileWriteU64(_persistentResultPtr + 47, 0UL);
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                ChannelStore.Signal(_persistentSupTask, _persistentHostServiceEp, CpuNative.Rdtsc());
                return;
            }
            if (cmd == 7UL)
            {
                ulong txLen = CpuNative.VolatileReadU64(_persistentResultPtr + 47);
                if (txLen > 256UL)
                {
                    txLen = 256UL;
                }
                byte* ioBuf = ((byte*)_persistentResultPtr) + 0x400;
                ulong rxCount = 0UL;
                if (txLen > 0UL)
                {
                    ArchHal.SerialWriteAsciiBuffer(ioBuf, (int)txLen);
                }
                else
                {
                    while (rxCount < 24UL && ArchHal.TryReadSerialByte(out byte rxByte))
                    {
                        ioBuf[rxCount] = rxByte;
                        rxCount++;
                    }
                }
                CpuNative.VolatileWriteU64(_persistentResultPtr + 47, rxCount);
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                ChannelStore.Signal(_persistentSupTask, _persistentHostServiceEp, CpuNative.Rdtsc());
                return;
            }
            if (cmd == 8UL)
            {
                ushort targetBdf = (ushort)(CpuNative.VolatileReadU64(_persistentResultPtr + 47) & 0xFFFFUL);
                byte* ioBuf = ((byte*)_persistentResultPtr) + 0x400;
                for (int i = 0; i < 20; i++)
                {
                    ioBuf[i] = 0;
                }
                ulong foundVirtio = 0UL;
                for (uint id = 1u; id <= (uint)IommuDomainStore.MaxDevices; id++)
                {
                    DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(id);
                    if (dev != null && dev->Active != 0 && dev->Bdf == targetBdf)
                    {
                        if (dev->VirtioCapFlags != 0)
                        {
                            *(uint*)(ioBuf + 0x00) = dev->VirtioCommonOffset;
                            *(uint*)(ioBuf + 0x04) = dev->VirtioNotifyOffset;
                            *(uint*)(ioBuf + 0x08) = dev->VirtioNotifyMultiplier;
                            *(uint*)(ioBuf + 0x0C) = dev->VirtioDeviceCfgOffset;
                            ioBuf[0x10] = dev->VirtioCommonBar;
                            ioBuf[0x11] = dev->VirtioNotifyBar;
                            ioBuf[0x12] = dev->VirtioDeviceCfgBar;
                            ioBuf[0x13] = dev->VirtioCapFlags;
                            foundVirtio = 1UL;
                        }
                        break;
                    }
                }
                CpuNative.VolatileWriteU64(_persistentResultPtr + 47, foundVirtio);
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                ChannelStore.Signal(_persistentSupTask, _persistentHostServiceEp, CpuNative.Rdtsc());
                return;
            }
            if (cmd == 9UL)
            {
                CpuNative.VolatileWriteU64(_persistentResultPtr + 49, PhysicalAllocator.TotalFrameCount);
                CpuNative.VolatileWriteU64(_persistentResultPtr + 50, PhysicalAllocator.FreeFrameCount);
                CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
                ChannelStore.Signal(_persistentSupTask, _persistentHostServiceEp, CpuNative.Rdtsc());
                return;
            }
            CpuNative.VolatileWriteU64(_persistentResultPtr + 48, 0UL);
        }

        /// <summary>Writes a structured Ring-0 double-entry audit and hardware counter snapshot into control VMO slots 49 through 67.</summary>
        /// <param name="resultPtr">Higher-half pointer to the root task control VMO page.</param>
        /// <param name="rep">Completed kernel audit report.</param>
        private static void WriteAuditSnapshot(ulong* resultPtr, in AuditReport rep)
        {
            CpuNative.VolatileWriteU64(resultPtr + 49, rep.TotalFrames);
            CpuNative.VolatileWriteU64(resultPtr + 50, rep.FreeReported);
            CpuNative.VolatileWriteU64(resultPtr + 51, rep.KernelTableFrames + rep.IpcFrames + rep.CpuFrames);
            CpuNative.VolatileWriteU64(resultPtr + 52, rep.TaskFrames + rep.ThreadFrames);
            CpuNative.VolatileWriteU64(resultPtr + 53, rep.VmoFrames);
            CpuNative.VolatileWriteU64(resultPtr + 54, rep.IommuFrames);
            CpuNative.VolatileWriteU64(resultPtr + 55, rep.FrameAccountingDelta);
            CpuNative.VolatileWriteU64(resultPtr + 56, rep.Passed ? 1UL : 0UL);
            CpuNative.VolatileWriteU64(resultPtr + 57, rep.FreeBitmapPopcount);
            CpuNative.VolatileWriteU64(resultPtr + 58, rep.KernelTableFrames + rep.IpcFrames);
            CpuNative.VolatileWriteU64(resultPtr + 59, rep.CpuFrames);
            CpuNative.VolatileWriteU64(resultPtr + 60, rep.TaskFrames);
            CpuNative.VolatileWriteU64(resultPtr + 61, rep.ThreadFrames);
            CpuNative.VolatileWriteU64(resultPtr + 62, rep.RwxViolations);
            CpuNative.VolatileWriteU64(resultPtr + 63, rep.SupervisorBoundaryViolations);
            CpuNative.VolatileWriteU64(resultPtr + 64, rep.HandleIntegrityViolations);
            ulong timerCounters = ((ulong)Scheduler.ReadTotalTimerPreemptions() << 32) | Scheduler.ReadTotalTimerIrqs();
            ulong hwCounters = (ArchHal.CompletedTlbIpiAcks << 32) | (ArchHal.TotalIommuHardwareFaults & 0xFFFF_FFFFUL);
            CpuNative.VolatileWriteU64(resultPtr + 65, timerCounters);
            CpuNative.VolatileWriteU64(resultPtr + 66, hwCounters);
            CpuNative.VolatileWriteU64(resultPtr + 67, Scheduler.ReadTotalDirectHandoffs());
        }

        /// <summary>Creates a read-only image VMO copy inside <paramref name="rootTask"/> and appends a <see cref="BasaltBootImageEntry"/>.</summary>
        /// <param name="rootTask">Root task receiving the read-only image handle.</param>
        /// <param name="bootInfoRootVmo">Writable root boot info VMO handle in <paramref name="rootTask"/>.</param>
        /// <param name="imageTableOffset">Byte offset of the image entry table inside <paramref name="bootInfoRootVmo"/>.</param>
        /// <param name="imgCount">Running image entry count incremented on success.</param>
        /// <param name="nameTag">8-byte ASCII image tag.</param>
        /// <param name="bytes">Source binary bytes staged from UEFI.</param>
        /// <param name="byteLen">Exact byte length of <paramref name="bytes"/>.</param>
        /// <returns>True when the image VMO and directory entry were populated.</returns>
        private static bool StageImageVmoEntry(
            TaskControlBlock* rootTask,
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
            if (VmoStore.Create(rootTask, (ulong)byteLen, 0, out ulong rootImgVmo) != KernelStatus.Ok ||
                VmoStore.WriteBytes(rootTask, rootImgVmo, 0UL, bytes, (ulong)byteLen) != KernelStatus.Ok ||
                !TaskManager.TryAttenuateHandleRights(
                    rootTask,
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
            if (VmoStore.WriteBytes(rootTask, bootInfoRootVmo, entryOff, (byte*)&entry, (ulong)sizeof(BasaltBootImageEntry)) != KernelStatus.Ok)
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
