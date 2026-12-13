using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Memory
{
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct FrameBitmap512KiB
    {
        internal fixed ulong Words[65536];
    }

    internal static unsafe class PhysicalAllocator
    {
        private const ulong Page4K = 0x1000UL;
        private const ulong Page2M = 0x20_0000UL;
        private const ulong MaxManagedFrames = 65536UL * 64UL;
        private const ulong MinUsablePhys = 0x20_0000UL;

        internal static FrameBitmap512KiB FreeBitmap;
        internal static ulong FreeFrameCount;
        internal static ulong TotalFrameCount;
        internal static ulong MaxPhysicalAddress;

        internal static ulong PhysToVirt(ulong phys)
        {
            return PageTables.IsActive ? (PageTables.HigherHalfBase + phys) : phys;
        }

        private static void MarkRangeFree(ulong* words, ulong startPhys, ulong endPhys)
        {
            ulong startFrame = (startPhys + Page4K - 1) >> 12;
            ulong endFrame = endPhys >> 12;
            if (startFrame < (MinUsablePhys >> 12))
            {
                startFrame = MinUsablePhys >> 12;
            }
            if (endFrame > MaxManagedFrames)
            {
                endFrame = MaxManagedFrames;
            }
            for (ulong f = startFrame; f < endFrame; f++)
            {
                ulong wordIdx = f >> 6;
                ulong bit = 1UL << (int)(f & 63UL);
                if ((words[wordIdx] & bit) == 0)
                {
                    words[wordIdx] |= bit;
                    FreeFrameCount++;
                    TotalFrameCount++;
                }
            }
        }

        private static void MarkRangeReserved(ulong* words, ulong startPhys, ulong endPhys)
        {
            ulong startFrame = startPhys >> 12;
            ulong endFrame = (endPhys + Page4K - 1) >> 12;
            if (endFrame > MaxManagedFrames)
            {
                endFrame = MaxManagedFrames;
            }
            for (ulong f = startFrame; f < endFrame; f++)
            {
                ulong wordIdx = f >> 6;
                ulong bit = 1UL << (int)(f & 63UL);
                if ((words[wordIdx] & bit) != 0)
                {
                    words[wordIdx] &= ~bit;
                    FreeFrameCount--;
                    TotalFrameCount--;
                }
            }
        }

        internal static bool Initialize(byte* memMapBuffer, nuint memMapSize, nuint descriptorSize)
        {
            FreeFrameCount = 0;
            TotalFrameCount = 0;
            MaxPhysicalAddress = 0x1_0000_0000UL;

            ulong imageBase = CpuNative.GetImageBase();
            uint peOffset = *(uint*)(imageBase + 0x3C);
            byte* peHeader = (byte*)(imageBase + peOffset);
            uint sizeOfImage = *(uint*)(peHeader + 24 + 56);
            ulong imageEnd = (imageBase + sizeOfImage + Page4K - 1) & ~(Page4K - 1);
            ulong currentRsp = CpuNative.ReadRsp();

            fixed (FrameBitmap512KiB* bmp = &FreeBitmap)
            {
                ulong* words = bmp->Words;
                for (int i = 0; i < 65536; i++)
                {
                    words[i] = 0;
                }

                nuint descCount = memMapSize / descriptorSize;
                for (nuint i = 0; i < descCount; i++)
                {
                    EfiMemoryDescriptor* desc = (EfiMemoryDescriptor*)(memMapBuffer + (i * descriptorSize));
                    ulong regionStart = desc->PhysicalStart;
                    ulong regionEnd = regionStart + (desc->NumberOfPages * Page4K);
                    if (regionEnd > MaxPhysicalAddress)
                    {
                        MaxPhysicalAddress = regionEnd;
                    }
                    if (desc->Type == 7)
                    {
                        MarkRangeFree(words, regionStart, regionEnd);
                    }
                }

                MarkRangeReserved(words, 0, MinUsablePhys);
                MarkRangeReserved(words, imageBase, imageEnd);
                ulong stackLow = currentRsp > 0x2_0000UL ? (currentRsp - 0x2_0000UL) : 0;
                MarkRangeReserved(words, stackLow, currentRsp + 0x2_0000UL);
                if (GopConsole.FrameBufferBase != 0 && GopConsole.FrameBufferSize != 0)
                {
                    ulong fbEnd = GopConsole.FrameBufferBase + GopConsole.FrameBufferSize;
                    if (fbEnd > MaxPhysicalAddress)
                    {
                        MaxPhysicalAddress = fbEnd;
                    }
                    MarkRangeReserved(words, GopConsole.FrameBufferBase, fbEnd);
                }
            }

            if (FreeFrameCount < 1024)
            {
                SerialCom1.WriteLine("[FAIL] Insufficient physical frames");
                return false;
            }

            SerialCom1.Write("[BASALT] Physical allocator active (free=");
            SerialCom1.WriteDec(FreeFrameCount);
            SerialCom1.WriteLine(" frames)");
            return true;
        }

        internal static ulong AllocZeroFrame4K()
        {
            fixed (FrameBitmap512KiB* bmp = &FreeBitmap)
            {
                ulong* words = bmp->Words;
                for (int w = 0; w < 65536; w++)
                {
                    ulong word = words[w];
                    if (word == 0)
                    {
                        continue;
                    }
                    for (int b = 0; b < 64; b++)
                    {
                        ulong bit = 1UL << b;
                        if ((word & bit) != 0)
                        {
                            words[w] = word & ~bit;
                            FreeFrameCount--;
                            ulong phys = (((ulong)(uint)w << 6) | (ulong)(uint)b) << 12;
                            ulong* virt = (ulong*)PhysToVirt(phys);
                            for (int i = 0; i < 512; i++)
                            {
                                virt[i] = 0;
                            }
                            return phys;
                        }
                    }
                }
            }
            return 0;
        }

        internal static void FreeFrame4K(ulong phys)
        {
            if ((phys & (Page4K - 1)) != 0)
            {
                return;
            }
            ulong frame = phys >> 12;
            if (frame < (MinUsablePhys >> 12) || frame >= MaxManagedFrames)
            {
                return;
            }
            fixed (FrameBitmap512KiB* bmp = &FreeBitmap)
            {
                ulong* words = bmp->Words;
                ulong wordIdx = frame >> 6;
                ulong bit = 1UL << (int)(frame & 63UL);
                if ((words[wordIdx] & bit) == 0)
                {
                    words[wordIdx] |= bit;
                    FreeFrameCount++;
                }
            }
        }

        internal static ulong AllocZeroFrame2M()
        {
            fixed (FrameBitmap512KiB* bmp = &FreeBitmap)
            {
                ulong* words = bmp->Words;
                for (int w = 8; w <= 65536 - 8; w += 8)
                {
                    bool allFree = true;
                    for (int k = 0; k < 8; k++)
                    {
                        if (words[w + k] != 0xFFFF_FFFF_FFFF_FFFFUL)
                        {
                            allFree = false;
                            break;
                        }
                    }
                    if (!allFree)
                    {
                        continue;
                    }
                    for (int k = 0; k < 8; k++)
                    {
                        words[w + k] = 0;
                    }
                    FreeFrameCount -= 512UL;
                    ulong phys = ((ulong)w << 6) << 12;
                    ulong* virt = (ulong*)PhysToVirt(phys);
                    for (ulong i = 0; i < (Page2M / 8UL); i++)
                    {
                        virt[i] = 0;
                    }
                    return phys;
                }
            }
            return 0;
        }

        internal static void FreeFrame2M(ulong phys)
        {
            if ((phys & (Page2M - 1)) != 0)
            {
                return;
            }
            ulong startFrame = phys >> 12;
            if (startFrame < (MinUsablePhys >> 12) || (startFrame + 512UL) > MaxManagedFrames)
            {
                return;
            }
            fixed (FrameBitmap512KiB* bmp = &FreeBitmap)
            {
                ulong* words = bmp->Words;
                ulong startWord = startFrame >> 6;
                for (ulong k = 0; k < 8; k++)
                {
                    words[startWord + k] = 0xFFFF_FFFF_FFFF_FFFFUL;
                }
                FreeFrameCount += 512UL;
            }
        }
    }
}
