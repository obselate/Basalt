using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Tasks;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel
{
    /// <summary>Static 64 KiB buffer capturing the UEFI physical memory map prior to ExitBootServices.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct MemoryMapBuffer64KiB
    {
        /// <summary>Raw 64 KiB memory map byte array.</summary>
        internal fixed byte Bytes[65536];
    }

    /// <summary>Implements the UEFI EfiMain entry point, higher-half pivot, SMP and IOMMU bring-up, and Ring-3 root task handoff.</summary>
    internal static unsafe class KernelEntry
    {
        /// <summary>Static memory map capture buffer.</summary>
        internal static MemoryMapBuffer64KiB MemoryMap;

        /// <summary>Parsed boot configuration preserved across the permanent higher-half stack pivot.</summary>
        private static BootConfig _bootConfig;

        /// <summary>Captured UEFI memory map valid byte length preserved for SMP low-memory trampoline selection.</summary>
        private static nuint _savedMapSize;

        /// <summary>Captured UEFI memory descriptor stride preserved for SMP low-memory trampoline selection.</summary>
        private static nuint _savedDescSize;

        /// <summary>Retries GetMemoryMap and ExitBootServices until firmware relinquishes platform ownership.</summary>
        /// <param name="imageHandle">UEFI image handle passed to EfiMain.</param>
        /// <param name="systemTable">UEFI system table passed to EfiMain.</param>
        /// <param name="mapSize">Receives the valid byte length of the captured memory map.</param>
        /// <param name="descriptorSize">Receives the stride in bytes of each descriptor entry.</param>
        /// <returns>True once ExitBootServices succeeds.</returns>
        private static bool ExitUefiBootServices(
            void* imageHandle,
            EfiSystemTable* systemTable,
            out nuint mapSize,
            out nuint descriptorSize)
        {
            mapSize = 0;
            descriptorSize = 0;

            fixed (MemoryMapBuffer64KiB* mapStorage = &MemoryMap)
            {
                byte* mapPtr = mapStorage->Bytes;
                for (int attempt = 0; attempt < 8; attempt++)
                {
                    nuint size = 65536;
                    nuint mapKey = 0;
                    nuint descSize = 0;
                    uint descVersion = 0;

                    ulong getStatus = systemTable->BootServices->GetMemoryMap(
                        &size, mapPtr, &mapKey, &descSize, &descVersion);
                    if (getStatus != 0)
                    {
                        continue;
                    }

                    ulong exitStatus = systemTable->BootServices->ExitBootServices(imageHandle, mapKey);
                    if (exitStatus == 0)
                    {
                        mapSize = size;
                        descriptorSize = descSize;
                        return true;
                    }
                }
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
            SerialCom1.Initialize();
            SerialCom1.WriteLine("[BASALT] Early boot start");

            if (systemTable == null || systemTable->BootServices == null)
            {
                SerialCom1.WriteLine("[FAIL] Invalid EFI_SYSTEM_TABLE");
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            const uint MinUefiRevision = (2u << 16) | 70u;
            uint uefiRevision = systemTable->Revision;
            if (uefiRevision < MinUefiRevision)
            {
                Telemetry.Begin("early_boot", "uefi_env", "fail");
                Telemetry.FieldHex("rev", uefiRevision);
                Telemetry.FieldDec("gop", 0UL);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] UEFI firmware revision below 2.7");
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            _bootConfig = UefiBootOptionsReader.Read(imageHandle, systemTable);
            KernelPlatform.RebootOnHalt = _bootConfig.AutoHalt == 2;
            UefiSipImageReader.StageFromBootVolume(imageHandle, systemTable);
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

            if (!CpuIdFloor.VerifyCpuIdFloor() || !CpuIdFloor.VerifyAcpiRsdp(systemTable))
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            if (!ExitUefiBootServices(imageHandle, systemTable, out nuint mapSize, out nuint descSize))
            {
                Telemetry.Begin("early_boot", "exit_boot_services", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] ExitBootServices failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            CpuNative.SaveAndDisableIrqs();
            _savedMapSize = mapSize;
            _savedDescSize = descSize;

            Telemetry.Begin("early_boot", "exit_boot_services", "pass");
            Telemetry.FieldDec("map_bytes", mapSize);
            Telemetry.FieldDec("desc_bytes", descSize);
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] ExitBootServices complete");

            fixed (MemoryMapBuffer64KiB* mapStorage = &MemoryMap)
            {
                if (!PhysicalAllocatorUefiInit.Initialize(mapStorage->Bytes, mapSize, descSize))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    KernelPlatform.HaltOrQemuExit(0x21);
                }
            }

            if (!PageTablesBootInit.PrepareHigherHalfAndActivate(out _))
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
                PageTablesBootInit.AppliedRelocationCount == 0)
            {
                Telemetry.Begin("early_boot", "higher_half", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Higher-half RIP/RSP/relocation check failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary("HIGHER_HALF_FAIL", currentRip, PageTablesBootInit.AppliedRelocationCount);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            Telemetry.Begin("early_boot", "higher_half", "pass");
            Telemetry.FieldHex("rip", currentRip);
            Telemetry.FieldHex("rsp", currentRsp);
            Telemetry.FieldDec("relocs", PageTablesBootInit.AppliedRelocationCount);
            Telemetry.FieldDec("reclaimed", reclaimed);
            Telemetry.End();

            SerialCom1.Write("[BASALT] Higher-half Ring-0 active (rip=");
            SerialCom1.WriteHex(currentRip);
            SerialCom1.Write(" relocs=");
            SerialCom1.WriteDec(PageTablesBootInit.AppliedRelocationCount);
            SerialCom1.WriteLine(")");

            DescriptorTables.InitializeIdt();
            CpuLocal.InitializeBsp();

            AuditReport earlyAudit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("early_boot", "audit", in earlyAudit);
            if (!earlyAudit.Passed)
            {
                SerialCom1.WriteLine("[FAIL] Early boot double-entry kernel audit failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary(
                    "EARLY_AUDIT_FAIL",
                    earlyAudit.FrameAccountingDelta,
                    earlyAudit.HandleIntegrityViolations + earlyAudit.RwxViolations + earlyAudit.SupervisorBoundaryViolations);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            Telemetry.Begin("early_boot", "complete", "pass");
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] Early boot audit ok");

            fixed (MemoryMapBuffer64KiB* mapStorage = &MemoryMap)
            {
                if (!SmpBoot.InitializeSmp(mapStorage->Bytes, _savedMapSize, _savedDescSize))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    GopConsole.RenderBootFailureSummary("SMP_INIT_FAIL", CpuLocal.OnlineCpuCount, AcpiMadt.DiscoveredCpuCount);
                    KernelPlatform.HaltOrQemuExit(0x21);
                }
            }

            Scheduler.Initialize();
            IommuHardware.InitializeAfterSmp();
            TaskManager.Initialize();

            if (!RootBootHandoff.LaunchRootTask(in _bootConfig))
            {
                SerialCom1.WriteLine("[FAIL] Root Ring-3 image launch failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary("ROOT_LAUNCH_FAIL", _bootConfig.RootImageTag, UefiSipImageReader.StagedCount);
                KernelPlatform.HaltOrQemuExit(0x21);
            }

            RootBootHandoff.RunPersistentServiceLoop();
        }
    }
}
