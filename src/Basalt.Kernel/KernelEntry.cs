using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Io;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Tasks;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel
{
    /// <summary>Implements the UEFI EfiMain entry point, higher-half pivot, SMP and IOMMU bring-up, and Ring-3 root task handoff.</summary>
    internal static unsafe class KernelEntry
    {
        /// <summary>UEFI AllocatePages mode allocating any available physical address.</summary>
        private const uint AllocateAnyPages = 0u;

        /// <summary>UEFI AllocatePages mode requesting pages at or below the supplied physical address ceiling.</summary>
        private const uint AllocateMaxAddress = 1u;

        /// <summary>UEFI memory type preserved across ExitBootServices as non-conventional loader data.</summary>
        private const uint EfiLoaderData = 2u;

        /// <summary>UEFI status code indicating the supplied memory-map buffer was too small.</summary>
        private const ulong EfiBufferTooSmall = 0x8000000000000005UL;

        /// <summary>Parsed boot configuration preserved across the permanent higher-half stack pivot.</summary>
        private static BootConfig _bootConfig;

        /// <summary>Physical address of the dynamically allocated UEFI memory-map EfiLoaderData buffer.</summary>
        private static ulong _savedMapPhys;

        /// <summary>Number of 4 KB pages backing <see cref="_savedMapPhys"/>.</summary>
        private static ulong _savedMapPages;

        /// <summary>Captured UEFI memory map valid byte length preserved for SMP low-memory trampoline selection.</summary>
        private static nuint _savedMapSize;

        /// <summary>Captured UEFI memory descriptor stride preserved for SMP low-memory trampoline selection.</summary>
        private static nuint _savedDescSize;

        /// <summary>Dynamically sizes an EfiLoaderData buffer and retries GetMemoryMap and ExitBootServices until firmware relinquishes platform ownership.</summary>
        /// <param name="imageHandle">UEFI image handle passed to EfiMain.</param>
        /// <param name="systemTable">UEFI system table passed to EfiMain.</param>
        /// <param name="mapPhys">Receives the 4 KB-aligned physical address of the memory-map buffer.</param>
        /// <param name="mapPages">Receives the count of 4 KB pages allocated for the memory-map buffer.</param>
        /// <param name="mapSize">Receives the valid byte length of the captured memory map.</param>
        /// <param name="descriptorSize">Receives the stride in bytes of each descriptor entry.</param>
        /// <returns>True once ExitBootServices succeeds.</returns>
        private static bool ExitUefiBootServices(
            void* imageHandle,
            EfiSystemTable* systemTable,
            out ulong mapPhys,
            out ulong mapPages,
            out nuint mapSize,
            out nuint descriptorSize)
        {
            mapPhys = 0UL;
            mapPages = 0UL;
            mapSize = 0;
            descriptorSize = 0;

            EfiBootServices* bs = systemTable->BootServices;
            ulong bufPhys = 0UL;
            ulong bufPages = 0UL;
            nuint probeSize = 0;
            nuint probeKey = 0;
            nuint probeDesc = 0;
            uint probeVer = 0;
            bs->GetMemoryMap(&probeSize, null, &probeKey, &probeDesc, &probeVer);
            if (probeDesc == 0)
            {
                probeDesc = 48;
            }
            if (probeSize < 4096)
            {
                probeSize = 4096;
            }

            nuint initialBytes = probeSize + (probeDesc * 64) + 65536;
            ulong initialPages = ((ulong)initialBytes + PhysicalAllocator.Page4K - 1UL) >> 12;
            if (initialPages < 16UL)
            {
                initialPages = 16UL;
            }
            ulong initPhys = 0x0000_0000_FFFF_F000UL;
            if (bs->AllocatePages(AllocateMaxAddress, EfiLoaderData, (nuint)initialPages, &initPhys) != 0 || initPhys == 0UL)
            {
                initPhys = 0UL;
                if (bs->AllocatePages(AllocateAnyPages, EfiLoaderData, (nuint)initialPages, &initPhys) != 0 || initPhys == 0UL)
                {
                    return false;
                }
            }
            bufPhys = initPhys;
            bufPages = initialPages;

            bool exitAttempted = false;
            for (int attempt = 0; attempt < 12; attempt++)
            {
                if (!exitAttempted)
                {
                    nuint neededBytes = probeSize + (probeDesc * 64) + 65536;
                    ulong neededPages = ((ulong)neededBytes + PhysicalAllocator.Page4K - 1UL) >> 12;
                    if (neededPages > bufPages)
                    {
                        bs->FreePages(bufPhys, (nuint)bufPages);
                        bufPhys = 0UL;
                        bufPages = 0UL;
                        ulong allocPhys = 0x0000_0000_FFFF_F000UL;
                        ulong allocStatus = bs->AllocatePages(AllocateMaxAddress, EfiLoaderData, (nuint)neededPages, &allocPhys);
                        if (allocStatus != 0 || allocPhys == 0UL)
                        {
                            allocPhys = 0UL;
                            allocStatus = bs->AllocatePages(AllocateAnyPages, EfiLoaderData, (nuint)neededPages, &allocPhys);
                            if (allocStatus != 0 || allocPhys == 0UL)
                            {
                                return false;
                            }
                        }
                        bufPhys = allocPhys;
                        bufPages = neededPages;
                    }
                }

                nuint size = (nuint)(bufPages * PhysicalAllocator.Page4K);
                nuint mapKey = 0;
                nuint descSize = 0;
                uint descVersion = 0;

                ulong getStatus = bs->GetMemoryMap(&size, (void*)bufPhys, &mapKey, &descSize, &descVersion);
                if (getStatus == EfiBufferTooSmall)
                {
                    if (exitAttempted)
                    {
                        return false;
                    }
                    probeSize = size;
                    if (descSize != 0)
                    {
                        probeDesc = descSize;
                    }
                    continue;
                }
                if (getStatus != 0)
                {
                    continue;
                }

                exitAttempted = true;
                ulong exitStatus = bs->ExitBootServices(imageHandle, mapKey);
                if (exitStatus == 0)
                {
                    mapPhys = bufPhys;
                    mapPages = bufPages;
                    mapSize = size;
                    descriptorSize = descSize;
                    return true;
                }
            }

            if (!exitAttempted && bufPhys != 0UL)
            {
                bs->FreePages(bufPhys, (nuint)bufPages);
            }
            return false;
        }

        /// <summary>Primary UEFI PE32+ entry point for BOOTX64.EFI executing early firmware handoff and higher-half transition.</summary>
        /// <param name="imageHandle">Firmware handle identifying the loaded EFI image.</param>
        /// <param name="systemTable">Firmware pointer to the UEFI System Table.</param>
        /// <returns>Zero on normal exit (never reached after pivoting to higher half).</returns>
        [UnmanagedCallersOnly(EntryPoint = "EfiMain")]
        internal static ulong EfiMain(void* imageHandle, EfiSystemTable* systemTable)
        {
            ArchHal.InitializeEarlySerial();
            FlightRecorder.Reset(ArchHal.ExpectedPeMachine);
            ArchHal.SerialWriteLine("[BASALT] Early boot start");

            const ulong EfiSystemTableSignature = 0x5453_5953_2049_4249UL;
            if (systemTable == null || systemTable->Signature != EfiSystemTableSignature || systemTable->BootServices == null)
            {
                ArchHal.SerialWriteLine("[FAIL] Invalid EFI_SYSTEM_TABLE");
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            ArchHal.InitializeEarlyAcpiConsole(systemTable);

            const uint MinUefiRevision = 2u << 16;
            uint uefiRevision = systemTable->Revision;
            if (uefiRevision < MinUefiRevision)
            {
                Telemetry.Begin("early_boot", "uefi_env", "fail");
                Telemetry.FieldHex("rev", uefiRevision);
                Telemetry.FieldDec("gop", 0UL);
                Telemetry.End();
                ArchHal.SerialWriteLine("[FAIL] UEFI firmware revision below 2.0");
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            UefiBootVariables.ReadSecureBootState(systemTable);
            bool bootSetOk = UefiSipImageReader.StageAndAuthenticateBootSet(
                imageHandle,
                systemTable,
                UefiBootVariables.SecureBootActive != 0,
                out _bootConfig);
            Telemetry.Begin("early_boot", "ab_slot_select", "pass");
            Telemetry.FieldDec("state", UefiSipImageReader.SlotLifecycleState);
            Telemetry.FieldDec("action", UefiSipImageReader.SlotActionCode);
            Telemetry.FieldDec("seq", UefiSipImageReader.SlotSequence);
            Telemetry.End();
            Telemetry.Begin("early_boot", "boot_set_auth", bootSetOk ? "pass" : "fail");
            Telemetry.FieldDec("slot", UefiSipImageReader.ActiveBootSlot);
            Telemetry.FieldDec("strict", UefiSipImageReader.BootSetStrictAuth ? 1UL : 0UL);
            Telemetry.FieldDec("verified_sips", bootSetOk ? UefiSipImageReader.StagedCount : 0UL);
            Telemetry.FieldDec("primary_err", (ulong)UefiSipImageReader.PrimaryAuthError);
            Telemetry.FieldDec("recovery_err", (ulong)UefiSipImageReader.RecoveryAuthError);
            Telemetry.End();
            if (!bootSetOk)
            {
                FlightRecorder.RecordFault(
                    0UL,
                    FlightRecorder.PackTag4('A', 'U', 'T', 'H'),
                    (ulong)UefiSipImageReader.PrimaryAuthError,
                    (ulong)UefiSipImageReader.RecoveryAuthError,
                    0UL);
                UefiBootVariables.WritePreExitBootFlightLog(
                    imageHandle,
                    systemTable,
                    readOnlyMode: false,
                    "BOOT_SET_AUTH_FAIL",
                    (ulong)UefiSipImageReader.PrimaryAuthError);
                if (GopConsole.Initialize(systemTable))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    GopConsole.RenderBootFailureSummary(
                        "BOOT_SET_AUTH_FAIL",
                        (ulong)UefiSipImageReader.PrimaryAuthError,
                        (ulong)UefiSipImageReader.RecoveryAuthError);
                }
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            KernelPlatform.RebootOnHalt = _bootConfig.AutoHalt == 2;
            UefiBootVariables.ProcessPreExitBootServices(imageHandle, systemTable, _bootConfig.HardwareCompat != 0);
            FlightRecorder.UpdatePlatformState(
                UefiSipImageReader.ActiveBootSlot,
                UefiBootVariables.SecureBootActive,
                UefiBootVariables.SetupModeActive,
                _bootConfig.HardwareCompat,
                1u,
                0UL,
                0,
                0,
                0);
            FlightRecorder.Record(
                0UL,
                FlightRecorder.PackTag4('U', 'E', 'F', 'I'),
                FlightRecorder.PackTag4('C', 'F', 'G', ' '),
                _bootConfig.RootImageTag,
                _bootConfig.Profile);
            Telemetry.Begin("boot", "config", "pass");
            Telemetry.FieldHex("root_tag", _bootConfig.RootImageTag);
            Telemetry.FieldDec("profile", _bootConfig.Profile);
            Telemetry.FieldHex("seed", _bootConfig.Seed);
            Telemetry.FieldDec("auto_halt", _bootConfig.AutoHalt);
            Telemetry.FieldDec("source", (ulong)_bootConfig.Source);
            Telemetry.End();

            bool gopActive = GopConsole.Initialize(systemTable);
            if (gopActive)
            {
                GopConsole.FillBanner(0x00204080u, 16);
            }

            Telemetry.Begin("early_boot", "uefi_env", "pass");
            Telemetry.FieldHex("rev", uefiRevision);
            Telemetry.FieldDec("gop", gopActive ? 1UL : 0UL);
            Telemetry.End();

            Telemetry.Begin("early_boot", "uefi_secboot", "pass");
            Telemetry.FieldDec("secure_boot", UefiBootVariables.SecureBootActive);
            Telemetry.FieldDec("setup_mode", UefiBootVariables.SetupModeActive);
            Telemetry.FieldDec("slot", UefiSipImageReader.ActiveBootSlot);
            Telemetry.FieldDec("nvram_boot", UefiBootVariables.NvramBootRegistered);
            Telemetry.End();

            if (!ArchHal.VerifyCpuAndFirmwareFloor(systemTable))
            {
                FlightRecorder.RecordFault(0UL, FlightRecorder.PackTag4('F', 'L', 'O', 'R'), uefiRevision, 0UL, 0UL);
                UefiBootVariables.WritePreExitBootFlightLog(imageHandle, systemTable, _bootConfig.HardwareCompat != 0, "CPU_FLOOR_FAIL", uefiRevision);
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary("CPU_FLOOR_FAIL", uefiRevision, 0UL);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            UefiEntropyAndTime.CapturePreExitBootServices(systemTable, ArchHal.ReadCycleCounter());
            ulong* hwEntropyWords = stackalloc ulong[8];
            int hwEntropyCount = 0;
            for (int r = 0; r < 8; r++)
            {
                if (ArchHal.TryReadHardwareRandom64(out ulong hwWord))
                {
                    hwEntropyWords[hwEntropyCount++] = hwWord;
                }
            }
            UefiEntropyAndTime.MixHardwareEntropy(
                hwEntropyCount > 0 ? ArchHal.HardwareEntropyFlags : 0u,
                hwEntropyWords,
                hwEntropyCount,
                ArchHal.ReadCycleCounter());
            Telemetry.Begin("early_boot", "uefi_rng_rtc", "pass");
            Telemetry.FieldHex("entropy_flags", UefiEntropyAndTime.EntropySourceFlags);
            Telemetry.FieldDec("utc_sec", UefiEntropyAndTime.BootUtcSeconds);
            Telemetry.FieldHex("utc_flags", UefiEntropyAndTime.UtcSourceFlags);
            Telemetry.End();

            if (!ExitUefiBootServices(imageHandle, systemTable, out ulong mapPhys, out ulong mapPages, out nuint mapSize, out nuint descSize))
            {
                Telemetry.Begin("early_boot", "exit_boot_services", "fail");
                Telemetry.End();
                FlightRecorder.RecordFault(0UL, FlightRecorder.PackTag4('E', 'X', 'B', 'S'), 1UL, 0UL, 0UL);
                UefiBootVariables.WritePreExitBootFlightLog(imageHandle, systemTable, _bootConfig.HardwareCompat != 0, "EXIT_BS_FAIL", 1UL);
                ArchHal.SerialWriteLine("[FAIL] ExitBootServices failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary("EXIT_BS_FAIL", 1UL, 0UL);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            CpuNative.SaveAndDisableIrqs();
            _savedMapPhys = mapPhys;
            _savedMapPages = mapPages;
            _savedMapSize = mapSize;
            _savedDescSize = descSize;

            Telemetry.Begin("early_boot", "exit_boot_services", "pass");
            Telemetry.FieldDec("map_bytes", mapSize);
            Telemetry.FieldDec("desc_bytes", descSize);
            Telemetry.End();
            ArchHal.SerialWriteLine("[BASALT] ExitBootServices complete");

            if (!PhysicalAllocatorUefiInit.Initialize((byte*)mapPhys, mapSize, descSize))
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            if (!ArchHal.PrepareHigherHalfAndActivate((byte*)mapPhys, mapSize, descSize, out _))
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            GopConsole.RebaseToHigherHalf(PageTables.HigherHalfBase);

            ulong higherHalfStackTop = CpuLocal.AllocateHigherHalfBootStack();
            ulong continuation = (ulong)(delegate* unmanaged<void>)&HigherHalfContinue;
            if (continuation < PageTables.HigherHalfBase)
            {
                continuation += PageTables.HigherHalfBase;
            }
            CpuNative.JumpToHigherHalf(higherHalfStackTop, continuation);
            return 0;
        }

        /// <summary>Higher-half kernel continuation invoked permanently on a higher-half stack with zero low-half return frames.</summary>
        [UnmanagedCallersOnly]
        private static void HigherHalfContinue()
        {
            ulong reclaimed = PageTables.ReleaseLowerHalfIdentityMap();
            ulong currentRip = CpuNative.GetCurrentRip();
            ulong currentRsp = CpuNative.ReadRsp();

            if (currentRip < PageTables.HigherHalfBase ||
                currentRsp < PageTables.HigherHalfBase ||
                ArchHal.AppliedBootRelocationCount == 0)
            {
                Telemetry.Begin("early_boot", "higher_half", "fail");
                Telemetry.End();
                ArchHal.SerialWriteLine("[FAIL] Higher-half RIP/RSP/relocation check failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary("HIGHER_HALF_FAIL", currentRip, ArchHal.AppliedBootRelocationCount);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            Telemetry.Begin("early_boot", "higher_half", "pass");
            Telemetry.FieldHex("rip", currentRip);
            Telemetry.FieldHex("rsp", currentRsp);
            Telemetry.FieldDec("relocs", ArchHal.AppliedBootRelocationCount);
            Telemetry.FieldDec("reclaimed", reclaimed);
            Telemetry.End();

            ArchHal.SerialWrite("[BASALT] Higher-half Ring-0 active (rip=");
            ArchHal.SerialWriteHex(currentRip);
            ArchHal.SerialWrite(" relocs=");
            ArchHal.SerialWriteDec(ArchHal.AppliedBootRelocationCount);
            ArchHal.SerialWriteLine(")");

            ArchHal.InitializeInterruptsAndBsp();

            AuditReport earlyAudit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("early_boot", "audit", in earlyAudit);
            if (!earlyAudit.Passed)
            {
                ArchHal.SerialWriteLine("[FAIL] Early boot double-entry kernel audit failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary(
                    "EARLY_AUDIT_FAIL",
                    earlyAudit.FrameAccountingDelta,
                    earlyAudit.HandleIntegrityViolations + earlyAudit.RwxViolations + earlyAudit.SupervisorBoundaryViolations);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            Telemetry.Begin("early_boot", "complete", "pass");
            Telemetry.End();
            ArchHal.SerialWriteLine("[BASALT] Early boot audit ok");

            byte* mapVirt = (byte*)PhysicalAllocator.PhysToVirt(_savedMapPhys);
            if (!ArchHal.InitializeSmp(mapVirt, _savedMapSize, _savedDescSize))
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary("SMP_INIT_FAIL", ArchHal.OnlineCpuCount, ArchHal.DiscoveredCpuCount);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            ArchHal.InitializeContextIsolationAfterSmp(_bootConfig.ForceKpti != 0);

            if (_savedMapPhys != 0UL && _savedMapPages > 0UL)
            {
                PhysicalAllocator.MarkRangeFree(_savedMapPhys, _savedMapPhys + (_savedMapPages * PhysicalAllocator.Page4K));
                _savedMapPhys = 0UL;
                _savedMapPages = 0UL;
                _savedMapSize = 0;
            }

            Scheduler.Initialize();
            ArchHal.InitializeIommuAfterSmp();
            uint iommuUnits = AcpiIommu.DrhdCount + AcpiIommu.IvhdCount;
            if (iommuUnits == 0u && IommuDomainStore.IsHardwareActive)
            {
                iommuUnits = 1u;
            }
            FlightRecorder.UpdatePlatformState(
                UefiSipImageReader.ActiveBootSlot,
                UefiBootVariables.SecureBootActive,
                UefiBootVariables.SetupModeActive,
                _bootConfig.HardwareCompat,
                ArchHal.OnlineCpuCount,
                ArchHal.CycleFrequencyHz,
                (byte)IommuDomainStore.BackendKind,
                (byte)iommuUnits,
                (ushort)IommuDomainStore.DeviceCount);
            FlightRecorder.Record(
                ArchHal.ReadCycleCounter(),
                FlightRecorder.PackTag4('I', 'O', 'M', 'U'),
                FlightRecorder.PackTag4('R', 'D', 'Y', ' '),
                (ulong)IommuDomainStore.BackendKind,
                IommuDomainStore.DeviceCount);
            TaskManager.Initialize();

            if (!RootBootHandoff.LaunchRootTask(in _bootConfig))
            {
                FlightRecorder.RecordFault(ArchHal.ReadCycleCounter(), FlightRecorder.PackTag4('R', 'O', 'O', 'T'), _bootConfig.RootImageTag, UefiSipImageReader.StagedCount, 0UL);
                ArchHal.SerialWriteLine("[FAIL] Root Ring-3 image launch failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary("ROOT_LAUNCH_FAIL", _bootConfig.RootImageTag, UefiSipImageReader.StagedCount);
                KernelPlatform.HaltOrQemuExit(0x21);
            }
            FlightRecorder.Record(
                ArchHal.ReadCycleCounter(),
                FlightRecorder.PackTag4('R', 'O', 'O', 'T'),
                FlightRecorder.PackTag4('U', 'P', ' ', ' '),
                _bootConfig.RootImageTag,
                UefiSipImageReader.StagedCount);

            RootBootHandoff.RunPersistentServiceLoop();
        }
    }
}
