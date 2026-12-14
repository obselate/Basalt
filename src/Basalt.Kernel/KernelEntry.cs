using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Io;
using Basalt.Kernel.Memory;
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

    /// <summary>Implements the UEFI EfiMain entry point, higher-half pivot, Stage 1 and SMP bring-up, and runtime mode dispatch.</summary>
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

        /// <summary>Triggers controlled Ring-0 #PF (write to higher-half RX kernel text) and #GP (non-canonical access) faults and verifies recovery.</summary>
        /// <returns>True if both hardware exceptions were caught with expected vector, error code, and CR2.</returns>
        private static bool RunFaultSelfTests()
        {
            ulong targetRx = PageTables.KernelTextSampleAddress;
            TrapDispatcher.ArmSelfTest(14, CpuNative.GetPfResumeRip());
            CpuNative.TriggerWriteRxFault(targetRx);

            if (!TrapDispatcher.TestFaultCaptured ||
                TrapDispatcher.CapturedVector != 14 ||
                (TrapDispatcher.CapturedErrorCode & 0x3UL) != 0x3UL ||
                TrapDispatcher.CapturedCr2 != targetRx)
            {
                Telemetry.Begin("stage1", "selftest_pf", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Self-test #PF verification failed");
                return false;
            }

            Telemetry.Begin("stage1", "selftest_pf", "pass");
            Telemetry.FieldDec("vec", TrapDispatcher.CapturedVector);
            Telemetry.FieldHex("err", TrapDispatcher.CapturedErrorCode);
            Telemetry.FieldHex("cr2", TrapDispatcher.CapturedCr2);
            Telemetry.End();

            SerialCom1.Write("[BASALT] Self-test #PF caught (vec=14 err=");
            SerialCom1.WriteHex(TrapDispatcher.CapturedErrorCode);
            SerialCom1.Write(" cr2=");
            SerialCom1.WriteHex(TrapDispatcher.CapturedCr2);
            SerialCom1.WriteLine(")");

            TrapDispatcher.ArmSelfTest(13, CpuNative.GetGpResumeRip());
            CpuNative.TriggerGpFault();

            if (!TrapDispatcher.TestFaultCaptured || TrapDispatcher.CapturedVector != 13)
            {
                Telemetry.Begin("stage1", "selftest_gp", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Self-test #GP verification failed");
                return false;
            }

            Telemetry.Begin("stage1", "selftest_gp", "pass");
            Telemetry.FieldDec("vec", TrapDispatcher.CapturedVector);
            Telemetry.FieldHex("err", TrapDispatcher.CapturedErrorCode);
            Telemetry.End();

            SerialCom1.Write("[BASALT] Self-test #GP caught (vec=13 err=");
            SerialCom1.WriteHex(TrapDispatcher.CapturedErrorCode);
            SerialCom1.WriteLine(")");
            return true;
        }

        /// <summary>Primary UEFI PE32+ entry point for BOOTX64.EFI executing early firmware handoff and higher-half transition.</summary>
        /// <param name="imageHandle">Firmware handle identifying the loaded EFI image.</param>
        /// <param name="systemTable">Firmware pointer to the UEFI System Table.</param>
        /// <returns>Zero on normal exit (never reached after pivoting to higher half).</returns>
        [UnmanagedCallersOnly(EntryPoint = "EfiMain")]
        internal static ulong EfiMain(void* imageHandle, EfiSystemTable* systemTable)
        {
            SerialCom1.Initialize();
            SerialCom1.WriteLine("[BASALT] Stage 1 boot start");

            if (systemTable == null || systemTable->BootServices == null)
            {
                SerialCom1.WriteLine("[FAIL] Invalid EFI_SYSTEM_TABLE");
                CpuNative.QemuExit(0x21);
            }

            const uint MinUefiRevision = (2u << 16) | 70u;
            uint uefiRevision = systemTable->Revision;
            if (uefiRevision < MinUefiRevision)
            {
                Telemetry.Begin("stage1", "uefi_env", "fail");
                Telemetry.FieldHex("rev", uefiRevision);
                Telemetry.FieldDec("gop", 0UL);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] UEFI firmware revision below 2.7");
                CpuNative.QemuExit(0x21);
            }

            _bootConfig = UefiBootOptionsReader.Read(imageHandle, systemTable);
            UefiSipImageReader.StageFromBootVolume(imageHandle, systemTable);
            Telemetry.Begin("boot", "config", "pass");
            Telemetry.FieldStr("mode", _bootConfig.Mode == BootMode.Verify ? "verify" : "boot");
            Telemetry.FieldDec("stage_req", _bootConfig.Stage);
            Telemetry.FieldHex("seed", _bootConfig.Seed);
            Telemetry.FieldDec("smoke", _bootConfig.BootSmoke);
            Telemetry.FieldDec("source", (ulong)_bootConfig.Source);
            Telemetry.End();

            bool gopActive = GopConsole.Initialize(systemTable);
            if (gopActive)
            {
                GopConsole.FillBanner(0x00204080u, 16);
            }

            Telemetry.Begin("stage1", "uefi_env", "pass");
            Telemetry.FieldHex("rev", uefiRevision);
            Telemetry.FieldDec("gop", gopActive ? 1UL : 0UL);
            Telemetry.End();

            if (!CpuIdFloor.VerifyCpuIdFloor() || !CpuIdFloor.VerifyAcpiRsdp(systemTable))
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
            }

            if (!ExitUefiBootServices(imageHandle, systemTable, out nuint mapSize, out nuint descSize))
            {
                Telemetry.Begin("stage1", "exit_boot_services", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] ExitBootServices failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
            }

            CpuNative.SaveAndDisableIrqs();
            _savedMapSize = mapSize;
            _savedDescSize = descSize;

            Telemetry.Begin("stage1", "exit_boot_services", "pass");
            Telemetry.FieldDec("map_bytes", mapSize);
            Telemetry.FieldDec("desc_bytes", descSize);
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] ExitBootServices complete");

            fixed (MemoryMapBuffer64KiB* mapStorage = &MemoryMap)
            {
                if (!PhysicalAllocatorUefiInit.Initialize(mapStorage->Bytes, mapSize, descSize))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }
            }

            if (!PageTablesBootInit.PrepareHigherHalfAndActivate(out _))
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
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
                Telemetry.Begin("stage1", "higher_half", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Higher-half RIP/RSP/relocation verification failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary("HIGHER_HALF_FAIL", currentRip, PageTablesBootInit.AppliedRelocationCount);
                CpuNative.QemuExit(0x21);
            }

            Telemetry.Begin("stage1", "higher_half", "pass");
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

            if (!RunFaultSelfTests())
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary("SELFTEST_FAIL", TrapDispatcher.CapturedVector, TrapDispatcher.CapturedErrorCode);
                CpuNative.QemuExit(0x21);
            }

            AuditReport stage1Audit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("stage1", "audit", in stage1Audit);
            if (!stage1Audit.Passed)
            {
                SerialCom1.WriteLine("[FAIL] Stage 1 double-entry kernel audit failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                GopConsole.RenderBootFailureSummary(
                    "STAGE1_AUDIT_FAIL",
                    stage1Audit.FrameAccountingDelta,
                    stage1Audit.HandleIntegrityViolations + stage1Audit.RwxViolations + stage1Audit.SupervisorBoundaryViolations);
                CpuNative.QemuExit(0x21);
            }

            Telemetry.Begin("stage1", "complete", "pass");
            Telemetry.End();
            SerialCom1.WriteLine("[PASS] STAGE1");

            BootConfig config = _bootConfig;

            if (config.Mode == BootMode.Verify && config.Stage == 1)
            {
                GopConsole.FillBanner(0x0022AA44u, 32);
                CpuNative.QemuExit(0x10);
                return;
            }

            fixed (MemoryMapBuffer64KiB* mapStorage = &MemoryMap)
            {
                if (!SmpBoot.InitializeSmp(mapStorage->Bytes, _savedMapSize, _savedDescSize))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    GopConsole.RenderBootFailureSummary("SMP_INIT_FAIL", CpuLocal.OnlineCpuCount, AcpiMadt.DiscoveredCpuCount);
                    CpuNative.QemuExit(0x21);
                }
            }
            Scheduler.Initialize();
            IommuHardware.InitializeAfterSmp();

            if (config.Mode == BootMode.Boot)
            {
                TaskManager.Initialize();
                if (!Scheduler.VerifyIdleZeroTicks(10_000UL, out uint bootIdleIrqs))
                {
                    Telemetry.Begin("boot", "tickless_idle", "fail");
                    Telemetry.FieldDec("cpus", CpuLocal.OnlineCpuCount);
                    Telemetry.FieldDec("timer_irqs", bootIdleIrqs);
                    Telemetry.End();
                    SerialCom1.WriteLine("[FAIL] Boot mode tickless idle check saw periodic timer IRQs");
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    GopConsole.RenderBootFailureSummary("TICKLESS_IDLE_FAIL", CpuLocal.OnlineCpuCount, bootIdleIrqs);
                    CpuNative.QemuExit(0x21);
                }

                Telemetry.Begin("boot", "tickless_idle", "pass");
                Telemetry.FieldDec("cpus", CpuLocal.OnlineCpuCount);
                Telemetry.FieldDec("timer_irqs", bootIdleIrqs);
                Telemetry.End();

                ulong* handoffRes = stackalloc ulong[40];
                bool handoffOk = RootBootHandoff.RunAutonomousSupervisor(
                    RootBootHandoff.RoleBootSelfCheck,
                    targetRounds: 1UL,
                    seed: config.Seed,
                    bootSmoke: config.BootSmoke,
                    timeoutSeconds: 30UL,
                    handoffRes,
                    outResultCount: 40);
                Telemetry.Begin("boot", "root_handoff", handoffOk ? "pass" : "fail");
                Telemetry.FieldDec("tsc_hz", handoffRes[1]);
                Telemetry.FieldDec("child_ipc", handoffRes[2]);
                Telemetry.FieldDec("vmo_reply", handoffRes[3]);
                Telemetry.FieldDec("selective_vmo", handoffRes[4]);
                Telemetry.FieldDec("images_verified", handoffRes[5]);
                Telemetry.FieldDec("live_sup_audit", handoffRes[6]);
                Telemetry.FieldDec("gop_handoff", handoffRes[8]);
                Telemetry.FieldDec("gpu_pci", handoffRes[9]);
                Telemetry.FieldDec("runtime_diag", handoffRes[12]);
                Telemetry.FieldDec("svc_bus", handoffRes[13]);
                Telemetry.FieldDec("fs_persisted", handoffRes[14]);
                Telemetry.FieldDec("shell_pipes", handoffRes[15]);
                Telemetry.FieldDec("gpu_vk", handoffRes[16]);
                Telemetry.FieldDec("vk_comp", handoffRes[17]);
                Telemetry.FieldHex("frame_hash", handoffRes[18]);
                Telemetry.FieldDec("pico_elf", handoffRes[19]);
                Telemetry.FieldDec("pico_pe", handoffRes[20]);
                Telemetry.FieldHex("pico_frame_hash", handoffRes[21]);
                Telemetry.FieldDec("c_rust_elf", handoffRes[22]);
                Telemetry.FieldDec("c_win64_pe", handoffRes[23]);
                Telemetry.FieldDec("c_rust_fs", handoffRes[24]);
                Telemetry.FieldHex("c_rust_frame_hash", handoffRes[25]);
                Telemetry.FieldDec("console_c", handoffRes[26]);
                Telemetry.FieldDec("console_rust", handoffRes[27]);
                Telemetry.FieldHex("console_hash", handoffRes[28]);
                Telemetry.FieldDec("usb_xhci", handoffRes[29]);
                Telemetry.FieldDec("net_ipv4", handoffRes[30]);
                Telemetry.FieldHex("io_digest", handoffRes[31]);
                Telemetry.FieldDec("dyn_elf_cpp", handoffRes[32]);
                Telemetry.FieldDec("win64_dx12", handoffRes[33]);
                Telemetry.FieldDec("vendor_gpu", handoffRes[34]);
                Telemetry.FieldHex("dx12_frame_hash", handoffRes[35]);
                Telemetry.FieldDec("scale_pacing", handoffRes[36]);
                Telemetry.FieldDec("frame_p50_us", handoffRes[37]);
                Telemetry.FieldDec("frame_p99_us", handoffRes[38]);
                Telemetry.FieldDec("frame_p100_us", handoffRes[39]);
                Telemetry.End();
                if (!handoffOk)
                {
                    SerialCom1.Write("[FAIL] Boot mode autonomous root supervisor handoff failed (status=");
                    SerialCom1.WriteHex(handoffRes[0]);
                    SerialCom1.Write(" gop=");
                    SerialCom1.WriteHex(handoffRes[8]);
                    SerialCom1.Write(" gpu=");
                    SerialCom1.WriteHex(handoffRes[9]);
                    SerialCom1.Write(" w3=");
                    SerialCom1.WriteHex(handoffRes[12]);
                    SerialCom1.Write(" svc=");
                    SerialCom1.WriteHex(handoffRes[13]);
                    SerialCom1.Write(" fs=");
                    SerialCom1.WriteHex(handoffRes[14]);
                    SerialCom1.Write(" sh=");
                    SerialCom1.WriteHex(handoffRes[15]);
                    SerialCom1.Write(" gvk=");
                    SerialCom1.WriteHex(handoffRes[16]);
                    SerialCom1.Write(" cmp=");
                    SerialCom1.WriteHex(handoffRes[17]);
                    SerialCom1.Write(" elf=");
                    SerialCom1.WriteHex(handoffRes[19]);
                    SerialCom1.Write(" pe=");
                    SerialCom1.WriteHex(handoffRes[20]);
                    SerialCom1.Write(" cr=");
                    SerialCom1.WriteHex(handoffRes[22]);
                    SerialCom1.Write(" cw=");
                    SerialCom1.WriteHex(handoffRes[23]);
                    SerialCom1.Write(" cfs=");
                    SerialCom1.WriteHex(handoffRes[24]);
                    SerialCom1.Write(" usb=");
                    SerialCom1.WriteHex(handoffRes[29]);
                    SerialCom1.Write(" net=");
                    SerialCom1.WriteHex(handoffRes[30]);
                    SerialCom1.Write(" cpp=");
                    SerialCom1.WriteHex(handoffRes[32]);
                    SerialCom1.Write(" dx12=");
                    SerialCom1.WriteHex(handoffRes[33]);
                    SerialCom1.Write(" vgpu=");
                    SerialCom1.WriteHex(handoffRes[34]);
                    SerialCom1.Write(" pace=");
                    SerialCom1.WriteHex(handoffRes[36]);
                    SerialCom1.WriteLine(")");
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    GopConsole.RenderBootFailureSummary("ROOT_HANDOFF_FAIL", handoffRes[0], handoffRes[13]);
                    CpuNative.QemuExit(0x21);
                }

                AuditReport bootAudit = KernelAudit.VerifyAll();
                Telemetry.EmitAudit("boot", "audit", in bootAudit);
                if (!bootAudit.Passed)
                {
                    SerialCom1.WriteLine("[FAIL] Boot mode double-entry kernel audit failed");
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    GopConsole.RenderBootFailureSummary(
                        "BOOT_AUDIT_FAIL",
                        bootAudit.FrameAccountingDelta,
                        bootAudit.HandleIntegrityViolations + bootAudit.RwxViolations + bootAudit.SupervisorBoundaryViolations);
                    CpuNative.QemuExit(0x21);
                }

                GopConsole.FillBanner(0x0022AA44u, 32);
                Telemetry.Begin("boot", "ready", "pass");
                Telemetry.FieldDec("smoke", config.BootSmoke);
                Telemetry.End();
                SerialCom1.WriteLine("[PASS] BOOT_READY");

                if (config.BootSmoke != 0)
                {
                    CpuNative.QemuExit(0x10);
                }
                else
                {
                    GopConsole.RenderBootQualificationSummary(
                        CpuLocal.OnlineCpuCount,
                        LocalApic.TscHz,
                        (byte)IommuDomainStore.BackendKind,
                        IommuDomainStore.DeviceCount,
                        bootAudit.FreeReported,
                        handoffRes);
                    RootBootHandoff.RunPersistentServiceLoop();
                }
                return;
            }

            if (config.Mode == BootMode.Verify && config.Stage == 3)
            {
                if (!Stage3AProof.Run(config.Seed))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }

                AuditReport stage3aAudit = KernelAudit.VerifyAll();
                Telemetry.EmitAudit("stage3a", "audit", in stage3aAudit);
                if (!stage3aAudit.Passed)
                {
                    SerialCom1.WriteLine("[FAIL] Stage 3A final double-entry kernel audit failed");
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }

                GopConsole.FillBanner(0x0022AA44u, 32);
                Telemetry.Begin("stage3a", "complete", "pass");
                Telemetry.End();
                SerialCom1.WriteLine("[PASS] STAGE3A");
                CpuNative.QemuExit(0x10);
                return;
            }

            if (config.Mode == BootMode.Verify && config.Stage == 31)
            {
                if (!Stage3BProof.Run(config.Seed))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }

                AuditReport stage3bAudit = KernelAudit.VerifyAll();
                Telemetry.EmitAudit("stage3b", "audit", in stage3bAudit);
                if (!stage3bAudit.Passed)
                {
                    SerialCom1.WriteLine("[FAIL] Stage 3B final double-entry kernel audit failed");
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }

                GopConsole.FillBanner(0x0022AA44u, 32);
                Telemetry.Begin("stage3b", "complete", "pass");
                Telemetry.End();
                SerialCom1.WriteLine("[PASS] STAGE3B");
                CpuNative.QemuExit(0x10);
                return;
            }

            if (config.Mode == BootMode.Verify && config.Stage == 4)
            {
                if (!Stage4Proof.Run(config.Seed))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }

                AuditReport stage4Audit = KernelAudit.VerifyAll();
                Telemetry.EmitAudit("stage4", "audit", in stage4Audit);
                if (!stage4Audit.Passed)
                {
                    SerialCom1.WriteLine("[FAIL] Stage 4 final double-entry kernel audit failed");
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }

                GopConsole.FillBanner(0x0022AA44u, 32);
                Telemetry.Begin("stage4", "complete", "pass");
                Telemetry.End();
                SerialCom1.WriteLine("[PASS] STAGE4");
                CpuNative.QemuExit(0x10);
                return;
            }

            if (config.Mode == BootMode.Verify && config.Stage == 5)
            {
                if (!Stage5Proof.Run(config.Seed))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }

                AuditReport stage5Audit = KernelAudit.VerifyAll();
                Telemetry.EmitAudit("stage5", "audit", in stage5Audit);
                if (!stage5Audit.Passed)
                {
                    SerialCom1.WriteLine("[FAIL] Stage 5 final double-entry kernel audit failed");
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }

                GopConsole.FillBanner(0x0022AA44u, 32);
                Telemetry.Begin("stage5", "complete", "pass");
                Telemetry.End();
                SerialCom1.WriteLine("[PASS] STAGE5");
                CpuNative.QemuExit(0x10);
                return;
            }

            if (config.Mode == BootMode.Verify && config.Stage == 6)
            {
                if (!Stage6Proof.Run(config.Seed))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }

                AuditReport stage6Audit = KernelAudit.VerifyAll();
                Telemetry.EmitAudit("stage6", "audit", in stage6Audit);
                if (!stage6Audit.Passed)
                {
                    SerialCom1.WriteLine("[FAIL] Stage 6 final double-entry kernel audit failed");
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }

                GopConsole.FillBanner(0x0022AA44u, 32);
                Telemetry.Begin("stage6", "complete", "pass");
                Telemetry.End();
                SerialCom1.WriteLine("[PASS] STAGE6");
                CpuNative.QemuExit(0x10);
                return;
            }

            if (config.Mode != BootMode.Verify || config.Stage != 2)
            {
                Telemetry.Begin("boot", "stage_dispatch", "fail");
                Telemetry.FieldDec("stage_req", config.Stage);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Unsupported verification stage requested");
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
                return;
            }

            if (!Stage2Proof.Run(config.Seed))
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
            }

            AuditReport stage2Audit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("stage2", "audit", in stage2Audit);
            if (!stage2Audit.Passed)
            {
                SerialCom1.WriteLine("[FAIL] Stage 2 final double-entry kernel audit failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
            }

            GopConsole.FillBanner(0x0022AA44u, 32);
            Telemetry.Begin("stage2", "complete", "pass");
            Telemetry.End();
            SerialCom1.WriteLine("[PASS] STAGE2");
            CpuNative.QemuExit(0x10);
        }
    }
}
