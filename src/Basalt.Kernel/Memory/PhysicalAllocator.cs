using System.Runtime.InteropServices;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Memory
{
    /// <summary>Fixed 2 MiB bitmap storage tracking up to 16,777,216 physical 4 KiB frames (64 GiB RAM).</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct FrameBitmap2MiB
    {
        /// <summary>262,144 64-bit bitmap words where bit 1 indicates a free 4 KiB frame.</summary>
        internal fixed ulong Words[262144];
    }

    /// <summary>Manages physical 4 KiB, contiguous multi-page, and 2 MiB frames with roving TZCNT allocation and IRQ-safe locking.</summary>
    internal static unsafe class PhysicalAllocator
    {
        /// <summary>Standard 4 KiB page size in bytes.</summary>
        internal const ulong Page4K = 0x1000UL;

        /// <summary>Huge 2 MiB page size in bytes.</summary>
        internal const ulong Page2M = 0x20_0000UL;

        /// <summary>Total number of 64-bit words in <see cref="FrameBitmap2MiB"/> (64 GiB addressable).</summary>
        internal const int BitmapWordCount = 262144;

        /// <summary>Maximum number of 4 KiB physical frames tracked by <see cref="FreeBitmap"/>.</summary>
        internal const ulong MaxManagedFrames = (ulong)BitmapWordCount * 64UL;

        /// <summary>Lowest physical address eligible for dynamic allocation (2 MiB).</summary>
        internal const ulong MinUsablePhys = 0x20_0000UL;

        /// <summary>First 64-bit bitmap word covering addresses at or above <see cref="MinUsablePhys"/>.</summary>
        private const int MinSearchWord = 8;

        /// <summary>Number of searchable bitmap words covering addresses at or above <see cref="MinUsablePhys"/>.</summary>
        private const int SearchableWordCount = BitmapWordCount - MinSearchWord;

        /// <summary>Rank-4 IRQ-safe ticket spinlock protecting the physical frame bitmap and counters.</summary>
        internal static TicketSpinLock AllocLock;

        /// <summary>Static frame availability bitmap.</summary>
        internal static FrameBitmap2MiB FreeBitmap;

        /// <summary>Current count of free 4 KiB frames.</summary>
        internal static ulong FreeFrameCount;

        /// <summary>Total count of usable 4 KiB frames registered at initialization.</summary>
        internal static ulong TotalFrameCount;

        /// <summary>Highest observed physical byte address across firmware regions.</summary>
        internal static ulong MaxPhysicalAddress;

        /// <summary>Roving bitmap word cursor avoiding repeated scans from word 0 on every 4 KiB allocation.</summary>
        private static int _nextSearchWord;

        /// <summary>Roving 8-word-aligned bitmap cursor avoiding repeated scans from word 0 on every 2 MiB allocation.</summary>
        private static int _nextSearchWord2M;

        /// <summary>Translates a physical address to its active virtual address through <see cref="KernelPlatform"/>.</summary>
        /// <param name="phys">The physical byte address.</param>
        /// <returns>The accessible virtual byte address.</returns>
        internal static ulong PhysToVirt(ulong phys)
        {
            return KernelPlatform.PhysToVirt(phys);
        }

        /// <summary>Clears the entire bitmap and resets frame accounting counters and the roving search cursor.</summary>
        /// <param name="initialMaxPhysicalAddress">Initial upper bound for <see cref="MaxPhysicalAddress"/>.</param>
        internal static void ResetEmpty(ulong initialMaxPhysicalAddress)
        {
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                FreeFrameCount = 0;
                TotalFrameCount = 0;
                MaxPhysicalAddress = initialMaxPhysicalAddress;
                _nextSearchWord = MinSearchWord;
                _nextSearchWord2M = MinSearchWord;
                fixed (FrameBitmap2MiB* bmp = &FreeBitmap)
                {
                    ulong* words = bmp->Words;
                    for (int i = 0; i < BitmapWordCount; i++)
                    {
                        words[i] = 0;
                    }
                }
                IrqSpinLock.Release(lk, tok);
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
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                fixed (FrameBitmap2MiB* bmp = &FreeBitmap)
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
                IrqSpinLock.Release(lk, tok);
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
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                fixed (FrameBitmap2MiB* bmp = &FreeBitmap)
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
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Computes the exact population count of all free bits while the caller holds <see cref="AllocLock"/>.</summary>
        /// <returns>The total number of free 4 KiB frames represented in the bitmap.</returns>
        internal static ulong CountBitmapFreeFramesLocked()
        {
            ulong total = 0;
            int limitWords = BitmapWordCount;
            if (MaxPhysicalAddress > 0 && MaxPhysicalAddress < (MaxManagedFrames << 12))
            {
                ulong needed = ((MaxPhysicalAddress + 0x3FFFFUL) >> 18) + 1UL;
                limitWords = needed < (ulong)BitmapWordCount ? (int)needed : BitmapWordCount;
            }
            fixed (FrameBitmap2MiB* bmp = &FreeBitmap)
            {
                ulong* words = bmp->Words;
                for (int i = 0; i < limitWords; i++)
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

        /// <summary>Acquires <see cref="AllocLock"/> and returns the exact population count of all free bits.</summary>
        /// <returns>The total number of free 4 KiB frames represented in the bitmap.</returns>
        internal static ulong CountBitmapFreeFrames()
        {
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                ulong total = CountBitmapFreeFramesLocked();
                IrqSpinLock.Release(lk, tok);
                return total;
            }
        }

        /// <summary>Allocates and zero-fills a single 4 KiB physical frame using a roving cursor and BMI1 TZCNT.</summary>
        /// <returns>The 4 KiB-aligned physical address, or 0 if out of memory.</returns>
        internal static ulong AllocZeroFrame4K()
        {
            ulong phys = 0;
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                fixed (FrameBitmap2MiB* bmp = &FreeBitmap)
                {
                    ulong* words = bmp->Words;
                    int start = _nextSearchWord;
                    if (start < MinSearchWord || start >= BitmapWordCount)
                    {
                        start = MinSearchWord;
                    }
                    for (int offset = 0; offset < SearchableWordCount; offset++)
                    {
                        int w = start + offset;
                        if (w >= BitmapWordCount)
                        {
                            w -= SearchableWordCount;
                        }
                        ulong word = words[w];
                        if (word == 0)
                        {
                            continue;
                        }
                        int b = KernelPlatform.TrailingZeroCount64(word);
                        ulong bit = 1UL << b;
                        words[w] = word & ~bit;
                        FreeFrameCount--;
                        _nextSearchWord = w;
                        phys = (((ulong)(uint)w << 6) | (ulong)(uint)b) << 12;
                        break;
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }

            if (phys != 0)
            {
                KernelPlatform.ZeroPage4K(PhysToVirt(phys));
            }
            return phys;
        }

        /// <summary>Allocates and zero-fills a physically contiguous run of 1 to 64 4 KiB frames across any bitmap word boundary.</summary>
        /// <param name="frameCount">Number of contiguous 4 KiB frames requested (1 to 64).</param>
        /// <returns>Base physical address of the contiguous run, or 0 if unavailable.</returns>
        internal static ulong AllocZeroContiguous4K(uint frameCount)
        {
            if (frameCount == 0 || frameCount > 64u)
            {
                return 0;
            }
            if (frameCount == 1u)
            {
                return AllocZeroFrame4K();
            }

            ulong phys = 0;

            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                fixed (FrameBitmap2MiB* bmp = &FreeBitmap)
                {
                    ulong* words = bmp->Words;
                    int startWord = _nextSearchWord;
                    if (startWord < MinSearchWord || startWord >= BitmapWordCount)
                    {
                        startWord = MinSearchWord;
                    }

                    ulong foundFrame = 0;
                    bool found = false;

                    for (int pass = 0; pass < 2 && !found; pass++)
                    {
                        int beginW = pass == 0 ? startWord : MinSearchWord;
                        int endW = pass == 0 ? BitmapWordCount : (startWord < (BitmapWordCount - 1) ? startWord + 1 : BitmapWordCount);
                        ulong runStart = 0;
                        uint runLen = 0;

                        for (int w = beginW; w < endW; w++)
                        {
                            ulong word = words[w];
                            if (word == 0)
                            {
                                runLen = 0;
                                continue;
                            }
                            if (word == 0xFFFF_FFFF_FFFF_FFFFUL)
                            {
                                if (runLen == 0)
                                {
                                    runStart = (ulong)(uint)w << 6;
                                }
                                runLen += 64u;
                                if (runLen >= frameCount)
                                {
                                    foundFrame = runStart;
                                    found = true;
                                    break;
                                }
                                continue;
                            }
                            for (int b = 0; b < 64; b++)
                            {
                                if (((word >> b) & 1UL) != 0)
                                {
                                    if (runLen == 0)
                                    {
                                        runStart = ((ulong)(uint)w << 6) | (ulong)(uint)b;
                                    }
                                    runLen++;
                                    if (runLen == frameCount)
                                    {
                                        foundFrame = runStart;
                                        found = true;
                                        break;
                                    }
                                }
                                else
                                {
                                    runLen = 0;
                                }
                            }
                            if (found)
                            {
                                break;
                            }
                        }
                    }

                    if (found)
                    {
                        for (uint i = 0; i < frameCount; i++)
                        {
                            ulong f = foundFrame + i;
                            words[f >> 6] &= ~(1UL << (int)(f & 63UL));
                        }
                        FreeFrameCount -= frameCount;
                        int nextW = (int)((foundFrame + frameCount) >> 6);
                        _nextSearchWord = nextW >= MinSearchWord && nextW < BitmapWordCount ? nextW : MinSearchWord;
                        phys = foundFrame << 12;
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }

            if (phys != 0)
            {
                ulong baseVirt = PhysToVirt(phys);
                for (uint i = 0; i < frameCount; i++)
                {
                    KernelPlatform.ZeroPage4K(baseVirt + ((ulong)i * Page4K));
                }
            }
            return phys;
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
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                fixed (FrameBitmap2MiB* bmp = &FreeBitmap)
                {
                    ulong* words = bmp->Words;
                    ulong wordIdx = frame >> 6;
                    ulong bit = 1UL << (int)(frame & 63UL);
                    if ((words[wordIdx] & bit) == 0)
                    {
                        words[wordIdx] |= bit;
                        FreeFrameCount++;
                        if ((int)wordIdx >= MinSearchWord && (int)wordIdx < _nextSearchWord)
                        {
                            _nextSearchWord = (int)wordIdx;
                        }
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Allocates and zero-fills a 2 MiB-aligned contiguous physical block (512 frames).</summary>
        /// <returns>The 2 MiB-aligned physical address, or 0 if no contiguous 2 MiB block is available.</returns>
        internal static ulong AllocZeroFrame2M()
        {
            ulong phys = 0;
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                fixed (FrameBitmap2MiB* bmp = &FreeBitmap)
                {
                    ulong* words = bmp->Words;
                    int slotCount = (BitmapWordCount - MinSearchWord) / 8;
                    int startW = _nextSearchWord2M;
                    if (startW < MinSearchWord || startW > BitmapWordCount - 8 || (startW & 7) != 0)
                    {
                        startW = MinSearchWord;
                    }
                    for (int idx = 0; idx < slotCount; idx++)
                    {
                        int w = startW + (idx * 8);
                        if (w >= BitmapWordCount)
                        {
                            w -= slotCount * 8;
                        }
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
                        int nextW = w + 8;
                        _nextSearchWord2M = nextW < BitmapWordCount ? nextW : MinSearchWord;
                        phys = ((ulong)w << 6) << 12;
                        break;
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }

            if (phys != 0)
            {
                ulong* virt = (ulong*)PhysToVirt(phys);
                for (ulong i = 0; i < (Page2M / 8UL); i++)
                {
                    virt[i] = 0;
                }
            }
            return phys;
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
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                fixed (FrameBitmap2MiB* bmp = &FreeBitmap)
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
                IrqSpinLock.Release(lk, tok);
            }
        }
    }
}
