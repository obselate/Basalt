using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Memory
{
    /// <summary>Populates <see cref="PhysicalAllocator"/> from the UEFI memory map after ExitBootServices.</summary>
    internal static unsafe class PhysicalAllocatorUefiInit
    {
        /// <summary>Parses firmware descriptors, reserves kernel and stack ranges, and activates physical frame allocation.</summary>
        /// <param name="memMapBuffer">Pointer to the captured UEFI memory map byte buffer.</param>
        /// <param name="memMapSize">Valid byte length of <paramref name="memMapBuffer"/>.</param>
        /// <param name="descriptorSize">Stride in bytes between consecutive <see cref="EfiMemoryDescriptor"/> entries.</param>
        /// <returns>True when at least 1,024 usable physical 4 KiB frames are available.</returns>
        internal static bool Initialize(byte* memMapBuffer, nuint memMapSize, nuint descriptorSize)
        {
            PhysicalAllocator.ResetEmpty(0x1_0000_0000UL);

            ulong imageBase = CpuNative.GetImageBase();
            uint peOffset = *(uint*)(imageBase + 0x3C);
            byte* peHeader = (byte*)(imageBase + peOffset);
            uint sizeOfImage = *(uint*)(peHeader + 24 + 56);
            ulong imageEnd = (imageBase + sizeOfImage + PhysicalAllocator.Page4K - 1) & ~(PhysicalAllocator.Page4K - 1);
            ulong currentRsp = CpuNative.ReadRsp();

            nuint descCount = memMapSize / descriptorSize;
            for (nuint i = 0; i < descCount; i++)
            {
                EfiMemoryDescriptor* desc = (EfiMemoryDescriptor*)(memMapBuffer + (i * descriptorSize));
                ulong regionStart = desc->PhysicalStart;
                ulong regionEnd = regionStart + (desc->NumberOfPages * PhysicalAllocator.Page4K);
                if (regionEnd > PhysicalAllocator.MaxPhysicalAddress)
                {
                    PhysicalAllocator.MaxPhysicalAddress = regionEnd;
                }
                if (desc->Type == 7)
                {
                    PhysicalAllocator.MarkRangeFree(regionStart, regionEnd);
                }
            }

            PhysicalAllocator.MarkRangeReserved(0, PhysicalAllocator.MinUsablePhys);
            PhysicalAllocator.MarkRangeReserved(imageBase, imageEnd);
            ulong stackLow = currentRsp > 0x2_0000UL ? (currentRsp - 0x2_0000UL) : 0;
            PhysicalAllocator.MarkRangeReserved(stackLow, currentRsp + 0x2_0000UL);

            if (GopConsole.FrameBufferBase != 0 && GopConsole.FrameBufferSize != 0)
            {
                ulong fbEnd = GopConsole.FrameBufferBase + GopConsole.FrameBufferSize;
                if (fbEnd > PhysicalAllocator.MaxPhysicalAddress)
                {
                    PhysicalAllocator.MaxPhysicalAddress = fbEnd;
                }
                PhysicalAllocator.MarkRangeReserved(GopConsole.FrameBufferBase, fbEnd);
            }

            if (PhysicalAllocator.FreeFrameCount < 1024)
            {
                Telemetry.Begin("stage1", "phys_alloc", "fail");
                Telemetry.FieldDec("free", PhysicalAllocator.FreeFrameCount);
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Insufficient physical frames");
                return false;
            }

            Telemetry.Begin("stage1", "phys_alloc", "pass");
            Telemetry.FieldDec("total", PhysicalAllocator.TotalFrameCount);
            Telemetry.FieldDec("free", PhysicalAllocator.FreeFrameCount);
            Telemetry.FieldHex("max_phys", PhysicalAllocator.MaxPhysicalAddress);
            Telemetry.End();

            SerialCom1.Write("[BASALT] Physical allocator active (free=");
            SerialCom1.WriteDec(PhysicalAllocator.FreeFrameCount);
            SerialCom1.WriteLine(" frames)");
            return true;
        }
    }
}
