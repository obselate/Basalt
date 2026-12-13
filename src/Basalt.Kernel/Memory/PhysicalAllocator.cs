using System.Runtime.InteropServices;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Memory
{
    /// <summary>Fixed 512 KiB bitmap storage tracking up to 4,194,304 physical 4 KiB frames (16 GiB RAM).</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct FrameBitmap512KiB
    {
        /// <summary>65,536 64-bit bitmap words where bit 1 indicates a free 4 KiB frame.</summary>
        internal fixed ulong Words[65536];
    }

    /// <summary>Manages physical 4 KiB and 2 MiB frames with deterministic zero-on-allocate semantics.</summary>
    internal static unsafe class PhysicalAllocator
    {
        /// <summary>Standard 4 KiB page size in bytes.</summary>
        internal const ulong Page4K = 0x1000UL;

        /// <summary>Huge 2 MiB page size in bytes.</summary>
        internal const ulong Page2M = 0x20_0000UL;

        /// <summary>Maximum number of 4 KiB physical frames tracked by <see cref="FreeBitmap"/>.</summary>
        internal const ulong MaxManagedFrames = 65536UL * 64UL;

        /// <summary>Lowest physical address eligible for dynamic allocation (2 MiB).</summary>
        internal const ulong MinUsablePhys = 0x20_0000UL;

        /// <summary>Static frame availability bitmap.</summary>
        internal static FrameBitmap512KiB FreeBitmap;

        /// <summary>Current count of free 4 KiB frames.</summary>
        internal static ulong FreeFrameCount;

        /// <summary>Total count of usable 4 KiB frames registered at initialization.</summary>
        internal static ulong TotalFrameCount;

        /// <summary>Highest observed physical byte address across firmware regions.</summary>
        internal static ulong MaxPhysicalAddress;

        /// <summary>Translates a physical address to its active virtual address through <see cref="KernelPlatform"/>.</summary>
        /// <param name="phys">The physical byte address.</param>
        /// <returns>The accessible virtual byte address.</returns>
        internal static ulong PhysToVirt(ulong phys)
        {
            return KernelPlatform.PhysToVirt(phys);
        }

        /// <summary>Clears the entire bitmap and resets frame accounting counters.</summary>
        /// <param name="initialMaxPhysicalAddress">Initial upper bound for <see cref="MaxPhysicalAddress"/>.</param>
        internal static void ResetEmpty(ulong initialMaxPhysicalAddress)
        {
            FreeFrameCount = 0;
            TotalFrameCount = 0;
            MaxPhysicalAddress = initialMaxPhysicalAddress;
            fixed (FrameBitmap512KiB* bmp = &FreeBitmap)
            {
                ulong* words = bmp->Words;
                for (int i = 0; i < 65536; i++)
                {
                    words[i] = 0;
                }
            }
        }

        /// <summary>Initializes the allocator directly from a contiguous physical range for deterministic testing.</summary>
        /// <param name="startPhys">Inclusive start physical address.</param>
        /// <param name="endPhys">Exclusive end physical address.</param>
        internal static void InitializeFromRange(ulong startPhys, ulong endPhys)
        {
            ResetEmpty(endPhys);
            MarkRangeFree(startPhys, endPhys);
        }

        /// <summary>Marks a physical byte range as usable and free, updating both free and total frame counts.</summary>
        /// <param name="startPhys">Inclusive start physical address.</param>
        /// <param name="endPhys">Exclusive end physical address.</param>
        internal static void MarkRangeFree(ulong startPhys, ulong endPhys)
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
            fixed (FrameBitmap512KiB* bmp = &FreeBitmap)
            {
                ulong* words = bmp->Words;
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
        }

        /// <summary>Marks a physical byte range as permanently reserved, removing any previously free bits.</summary>
        /// <param name="startPhys">Inclusive start physical address.</param>
        /// <param name="endPhys">Exclusive end physical address.</param>
        internal static void MarkRangeReserved(ulong startPhys, ulong endPhys)
        {
            ulong startFrame = startPhys >> 12;
            ulong endFrame = (endPhys + Page4K - 1) >> 12;
            if (endFrame > MaxManagedFrames)
            {
                endFrame = MaxManagedFrames;
            }
            fixed (FrameBitmap512KiB* bmp = &FreeBitmap)
            {
                ulong* words = bmp->Words;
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
        }

        /// <summary>Computes the exact population count of all free bits currently set in <see cref="FreeBitmap"/>.</summary>
        /// <returns>The total number of free 4 KiB frames represented in the bitmap.</returns>
        internal static ulong CountBitmapFreeFrames()
        {
            ulong total = 0;
            fixed (FrameBitmap512KiB* bmp = &FreeBitmap)
            {
                ulong* words = bmp->Words;
                for (int i = 0; i < 65536; i++)
                {
                    ulong v = words[i];
                    if (v == 0)
                    {
                        continue;
                    }
                    v -= (v >> 1) & 0x5555_5555_5555_5555UL;
                    v = (v & 0x3333_3333_3333_3333UL) + ((v >> 2) & 0x3333_3333_3333_3333UL);
                    v = (v + (v >> 4)) & 0x0F0F_0F0F_0F0F_0F0FUL;
                    total += (v * 0x0101_0101_0101_0101UL) >> 56;
                }
            }
            return total;
        }

        /// <summary>Allocates and zero-fills a single 4 KiB physical frame.</summary>
        /// <returns>The 4 KiB-aligned physical address, or 0 if out of memory.</returns>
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

        /// <summary>Returns a previously allocated 4 KiB physical frame to the free bitmap.</summary>
        /// <param name="phys">The 4 KiB-aligned physical address to release.</param>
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

        /// <summary>Allocates and zero-fills a 2 MiB-aligned contiguous physical block (512 frames).</summary>
        /// <returns>The 2 MiB-aligned physical address, or 0 if no contiguous 2 MiB block is available.</returns>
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

        /// <summary>Returns a 2 MiB-aligned contiguous block to the free bitmap safely without double-counting.</summary>
        /// <param name="phys">The 2 MiB-aligned physical address to release.</param>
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
                    ulong prev = words[startWord + k];
                    ulong cleared = ~prev;
                    if (cleared != 0)
                    {
                        words[startWord + k] = 0xFFFF_FFFF_FFFF_FFFFUL;
                        ulong v = cleared;
                        v -= (v >> 1) & 0x5555_5555_5555_5555UL;
                        v = (v & 0x3333_3333_3333_3333UL) + ((v >> 2) & 0x3333_3333_3333_3333UL);
                        v = (v + (v >> 4)) & 0x0F0F_0F0F_0F0F_0F0FUL;
                        FreeFrameCount += (v * 0x0101_0101_0101_0101UL) >> 56;
                    }
                }
            }
        }
    }
}
