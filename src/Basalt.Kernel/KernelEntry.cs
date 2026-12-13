using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel
{
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct MemoryMapBuffer64KiB
    {
        internal fixed byte Bytes[65536];
    }

    internal static unsafe class KernelEntry
    {
        internal static MemoryMapBuffer64KiB MemoryMap;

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
                SerialCom1.WriteLine("[FAIL] Self-test #PF verification failed");
                return false;
            }

            SerialCom1.Write("[BASALT] Self-test #PF caught (vec=14 err=");
            SerialCom1.WriteHex(TrapDispatcher.CapturedErrorCode);
            SerialCom1.Write(" cr2=");
            SerialCom1.WriteHex(TrapDispatcher.CapturedCr2);
            SerialCom1.WriteLine(")");

            TrapDispatcher.ArmSelfTest(13, CpuNative.GetGpResumeRip());
            CpuNative.TriggerGpFault();

            if (!TrapDispatcher.TestFaultCaptured || TrapDispatcher.CapturedVector != 13)
            {
                SerialCom1.WriteLine("[FAIL] Self-test #GP verification failed");
                return false;
            }

            SerialCom1.Write("[BASALT] Self-test #GP caught (vec=13 err=");
            SerialCom1.WriteHex(TrapDispatcher.CapturedErrorCode);
            SerialCom1.WriteLine(")");
            return true;
        }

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
                SerialCom1.WriteLine("[FAIL] ExitBootServices failed");
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
            }

            SerialCom1.WriteLine("[BASALT] ExitBootServices complete");

            DescriptorTables.Initialize();

            fixed (MemoryMapBuffer64KiB* mapStorage = &MemoryMap)
            {
                if (!PhysicalAllocator.Initialize(mapStorage->Bytes, mapSize, descSize))
                {
                    GopConsole.FillBanner(0x00CC2222u, 32);
                    CpuNative.QemuExit(0x21);
                }
            }

            if (!PageTables.Initialize())
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
            }

            if (!RunFaultSelfTests())
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
            }

            SerialCom1.WriteLine("[PASS] STAGE1");

            if (!Stage2Proof.Run())
            {
                GopConsole.FillBanner(0x00CC2222u, 32);
                CpuNative.QemuExit(0x21);
            }

            GopConsole.FillBanner(0x0022AA44u, 32);
            SerialCom1.WriteLine("[PASS] STAGE2");
            CpuNative.QemuExit(0x10);
            return 0;
        }
    }
}
