using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Memory;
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

    /// <summary>Implements the UEFI EfiMain entry point, Stage 1 bring-up, runtime mode dispatch, and double-entry verification.</summary>
    internal static unsafe class KernelEntry
    {
        /// <summary>Static memory map capture buffer.</summary>
        internal static MemoryMapBuffer64KiB MemoryMap;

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

        /// <summary>Triggers controlled Ring-0 #PF (write to RX kernel text) and #GP (non-canonical access) faults and verifies recovery.</summary>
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

        /// <summary>Primary UEFI PE32+ entry point for BOOTX64.EFI.</summary>
        /// <param name="imageHandle">Firmware handle identifying the loaded EFI image.</param>
        /// <param name="systemTable">Firmware pointer to the UEFI System Table.</param>
        /// <returns>Zero on normal exit (never reached under bare-metal halt or QEMU debug-exit).</returns>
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

            BootConfig config = UefiBootOptionsReader.Read(imageHandle, systemTable);
            Telemetry.Begin("boot", "config", "pass");
            Telemetry.FieldStr("mode", config.Mode == BootMode.Verify ? "verify" : "boot");
            Telemetry.FieldDec("stage_req", config.Stage);
            Telemetry.FieldHex("seed", config.Seed);
            Telemetry.FieldDec("smoke", config.BootSmoke);
            Telemetry.FieldDec("source", (ulong)config.Source);
            Telemetry.End();

            if (GopConsole.Initialize(systemTable))
            {
                GopConsole.FillBanner(0x00204080u, 16);
            }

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

            Telemetry.Begin("stage1", "exit_boot_services", "pass");
            Telemetry.FieldDec("map_bytes", mapSize);
            Telemetry.FieldDec("desc_bytes", descSize);
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] ExitBootServices complete");

            DescriptorTables.Initialize();

            fixed (MemoryMapBuffer64KiB* mapStorage = &MemoryMap)
            {
                if (!PhysicalAllocatorUefiInit.Initialize(mapStorage->Bytes, mapSize, descSize))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }
            }

            if (!PageTablesBootInit.Initialize())
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
            }

            if (!RunFaultSelfTests())
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
            }

            AuditReport stage1Audit = KernelAudit.VerifyAll();
            Telemetry.EmitAudit("stage1", "audit", in stage1Audit);
            if (!stage1Audit.Passed)
            {
                SerialCom1.WriteLine("[FAIL] Stage 1 double-entry kernel audit failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
            }

            Telemetry.Begin("stage1", "complete", "pass");
            Telemetry.End();
            SerialCom1.WriteLine("[PASS] STAGE1");

            if (config.Mode == BootMode.Verify && config.Stage == 1)
            {
                GopConsole.FillBanner(0x0022AA44u, 32);
                CpuNative.QemuExit(0x10);
                return 0;
            }

            if (config.Mode == BootMode.Boot)
            {
                TaskManager.Initialize();
                AuditReport bootAudit = KernelAudit.VerifyAll();
                Telemetry.EmitAudit("boot", "audit", in bootAudit);
                if (!bootAudit.Passed)
                {
                    SerialCom1.WriteLine("[FAIL] Boot mode double-entry kernel audit failed");
                    GopConsole.FillBanner(0x00CC2222u, 32);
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
                    CpuNative.HaltLoop();
                }
                return 0;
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
            return 0;
        }
    }
}
