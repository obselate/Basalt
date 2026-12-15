using Basalt.Kernel.Arch;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Memory
{
    /// <summary>Populates <see cref="PhysicalAllocator"/> with boot-proportional dynamic bitmaps from the UEFI memory map after ExitBootServices.</summary>
    internal static unsafe class PhysicalAllocatorUefiInit
    {
        /// <summary>Parses firmware descriptors, carves boot-proportional free/seen/quarantined bitmaps, reserves kernel and stack ranges, and activates physical frame allocation.</summary>
        /// <param name="memMapBuffer">Pointer to the captured UEFI memory map byte buffer.</param>
        /// <param name="memMapSize">Valid byte length of <paramref name="memMapBuffer"/>.</param>
        /// <param name="descriptorSize">Stride in bytes between consecutive <see cref="EfiMemoryDescriptor"/> entries.</param>
        /// <returns>True when at least 1,024 usable physical 4 KiB frames are available.</returns>
        internal static bool Initialize(byte* memMapBuffer, nuint memMapSize, nuint descriptorSize)
        {
            if (memMapBuffer == null || descriptorSize == 0 || memMapSize < descriptorSize)
            {
                return false;
            }

            ulong imageBase = CpuNative.GetImageBase();
            uint peOffset = *(uint*)(imageBase + 0x3C);
            byte* peHeader = (byte*)(imageBase + peOffset);
            uint sizeOfImage = *(uint*)(peHeader + 24 + 56);
            ulong imageEnd = (imageBase + sizeOfImage + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL);
            ulong currentRsp = CpuNative.ReadRsp();
            ulong stackLow = currentRsp > 0x2_0000UL ? ((currentRsp - 0x2_0000UL) & ~(PhysicalAllocator.Page4K - 1UL)) : 0UL;
            ulong stackHigh = (currentRsp + 0x2_0000UL + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL);
            ulong fbBase = GopConsole.FrameBufferBase;
            ulong fbEnd = (fbBase != 0UL && GopConsole.FrameBufferSize != 0UL) ? (fbBase + GopConsole.FrameBufferSize) : 0UL;

            ulong maxRamPhys = imageEnd > (PhysicalAllocator.MinUsablePhys + PhysicalAllocator.Page2M)
                ? imageEnd
                : (PhysicalAllocator.MinUsablePhys + PhysicalAllocator.Page2M);
            ulong maxObservedPhys = 0x1_0000_0000UL;

            nuint descCount = memMapSize / descriptorSize;
            for (nuint i = 0; i < descCount; i++)
            {
                EfiMemoryDescriptor* desc = (EfiMemoryDescriptor*)(memMapBuffer + (i * descriptorSize));
                if (desc->NumberOfPages == 0UL)
                {
                    continue;
                }
                ulong regionStart = desc->PhysicalStart;
                ulong byteLen = desc->NumberOfPages * PhysicalAllocator.Page4K;
                if (byteLen / PhysicalAllocator.Page4K != desc->NumberOfPages || regionStart > PhysicalAllocator.MaxSupportedPhysBytes)
                {
                    continue;
                }
                ulong regionEnd = regionStart + byteLen;
                if (regionEnd < regionStart || regionEnd > PhysicalAllocator.MaxSupportedPhysBytes)
                {
                    regionEnd = PhysicalAllocator.MaxSupportedPhysBytes;
                }

                if (desc->Type != 11u && desc->Type != 12u && regionEnd > maxObservedPhys)
                {
                    maxObservedPhys = regionEnd;
                }
                if ((desc->Type == 1u || desc->Type == 2u || desc->Type == 3u || desc->Type == 4u || desc->Type == 7u) &&
                    regionEnd > maxRamPhys)
                {
                    maxRamPhys = regionEnd;
                }
            }

            int wordCount = PhysicalAllocator.ComputeBitmapWordCount(maxRamPhys);
            ulong bytesPerBitmap = (((ulong)(uint)wordCount * 8UL) + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL);
            ulong totalBitmapBytes = bytesPerBitmap * 3UL;

            ulong bmpBase = FindBitmapPlacement(
                memMapBuffer,
                descCount,
                descriptorSize,
                totalBitmapBytes,
                imageBase,
                imageEnd,
                stackLow,
                stackHigh,
                fbBase,
                fbEnd,
                preferBelow4GiB: true);
            if (bmpBase == 0UL)
            {
                bmpBase = FindBitmapPlacement(
                    memMapBuffer,
                    descCount,
                    descriptorSize,
                    totalBitmapBytes,
                    imageBase,
                    imageEnd,
                    stackLow,
                    stackHigh,
                    fbBase,
                    fbEnd,
                    preferBelow4GiB: false);
            }
            if (bmpBase == 0UL)
            {
                Telemetry.Begin("early_boot", "phys_alloc", "fail");
                Telemetry.FieldDec("free", 0UL);
                Telemetry.End();
                ArchHal.SerialWriteLine("[FAIL] Could not place dynamic physical frame bitmaps");
                return false;
            }

            PhysicalAllocator.BindDynamicBitmaps(
                bmpBase,
                bmpBase + bytesPerBitmap,
                bmpBase + (bytesPerBitmap * 2UL),
                wordCount,
                maxObservedPhys);

            for (nuint i = 0; i < descCount; i++)
            {
                EfiMemoryDescriptor* desc = (EfiMemoryDescriptor*)(memMapBuffer + (i * descriptorSize));
                if (desc->Type != 7u || desc->NumberOfPages == 0UL)
                {
                    continue;
                }
                ulong regionStart = desc->PhysicalStart;
                ulong byteLen = desc->NumberOfPages * PhysicalAllocator.Page4K;
                if (byteLen / PhysicalAllocator.Page4K != desc->NumberOfPages || regionStart >= PhysicalAllocator.MaxSupportedPhysBytes)
                {
                    continue;
                }
                ulong regionEnd = regionStart + byteLen;
                if (regionEnd < regionStart || regionEnd > PhysicalAllocator.MaxSupportedPhysBytes)
                {
                    regionEnd = PhysicalAllocator.MaxSupportedPhysBytes;
                }
                PhysicalAllocator.MarkRangeFree(regionStart, regionEnd);
            }

            PhysicalAllocator.MarkRangeReserved(0UL, PhysicalAllocator.MinUsablePhys);
            PhysicalAllocator.MarkRangeReserved(imageBase, imageEnd);
            PhysicalAllocator.MarkRangeReserved(stackLow, stackHigh);
            PhysicalAllocator.MarkRangeReserved(bmpBase, bmpBase + totalBitmapBytes);

            if (fbBase != 0UL && fbEnd > fbBase)
            {
                PhysicalAllocator.MarkRangeReserved(fbBase, fbEnd);
            }

            PhysicalAllocator.FinalizeEmergencyReserve();

            if (PhysicalAllocator.FreeFrameCount < 1024UL)
            {
                Telemetry.Begin("early_boot", "phys_alloc", "fail");
                Telemetry.FieldDec("free", PhysicalAllocator.FreeFrameCount);
                Telemetry.End();
                ArchHal.SerialWriteLine("[FAIL] Insufficient physical frames");
                return false;
            }

            Telemetry.Begin("early_boot", "phys_alloc", "pass");
            Telemetry.FieldDec("total", PhysicalAllocator.TotalFrameCount);
            Telemetry.FieldDec("free", PhysicalAllocator.FreeFrameCount);
            Telemetry.FieldHex("max_phys", PhysicalAllocator.MaxPhysicalAddress);
            Telemetry.FieldDec("bmp_words", (ulong)(uint)PhysicalAllocator.BitmapWordCount);
            Telemetry.FieldDec("reserve", PhysicalAllocator.RootEmergencyReserveFrames);
            Telemetry.End();

            ArchHal.SerialWrite("[BASALT] Physical allocator active (free=");
            ArchHal.SerialWriteDec(PhysicalAllocator.FreeFrameCount);
            ArchHal.SerialWrite(" frames, bmp_words=");
            ArchHal.SerialWriteDec((ulong)(uint)PhysicalAllocator.BitmapWordCount);
            ArchHal.SerialWriteLine(")");
            return true;
        }

        /// <summary>Finds a 4 KiB-aligned contiguous conventional RAM span of <paramref name="requiredBytes"/> disjoint from the kernel image, boot stack, and framebuffer.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="descCount">Number of memory descriptors.</param>
        /// <param name="descriptorSize">Stride in bytes between descriptors.</param>
        /// <param name="requiredBytes">Contiguous byte length required for all three dynamic bitmaps.</param>
        /// <param name="imageBase">Kernel image inclusive start physical address.</param>
        /// <param name="imageEnd">Kernel image exclusive end physical address.</param>
        /// <param name="stackLow">Boot stack inclusive start physical address.</param>
        /// <param name="stackHigh">Boot stack exclusive end physical address.</param>
        /// <param name="fbBase">GOP framebuffer inclusive start physical address, or 0.</param>
        /// <param name="fbEnd">GOP framebuffer exclusive end physical address, or 0.</param>
        /// <param name="preferBelow4GiB">True to restrict placement below 4 GiB on the first pass.</param>
        /// <returns>4 KiB-aligned physical base address, or 0 if no span fits.</returns>
        private static ulong FindBitmapPlacement(
            byte* memMapBuffer,
            nuint descCount,
            nuint descriptorSize,
            ulong requiredBytes,
            ulong imageBase,
            ulong imageEnd,
            ulong stackLow,
            ulong stackHigh,
            ulong fbBase,
            ulong fbEnd,
            bool preferBelow4GiB)
        {
            ulong ceiling = preferBelow4GiB ? 0x1_0000_0000UL : PhysicalAllocator.MaxSupportedPhysBytes;
            for (nuint i = 0; i < descCount; i++)
            {
                EfiMemoryDescriptor* desc = (EfiMemoryDescriptor*)(memMapBuffer + (i * descriptorSize));
                if (desc->Type != 7u || desc->NumberOfPages == 0UL)
                {
                    continue;
                }
                ulong start = desc->PhysicalStart;
                ulong byteLen = desc->NumberOfPages * PhysicalAllocator.Page4K;
                if (byteLen / PhysicalAllocator.Page4K != desc->NumberOfPages)
                {
                    continue;
                }
                ulong end = start + byteLen;
                if (end < start)
                {
                    continue;
                }
                if (start < PhysicalAllocator.MinUsablePhys)
                {
                    start = PhysicalAllocator.MinUsablePhys;
                }
                if (end > ceiling)
                {
                    end = ceiling;
                }
                start = (start + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL);
                if (end <= start || (end - start) < requiredBytes)
                {
                    continue;
                }

                ulong candidate = start;
                while (candidate + requiredBytes <= end)
                {
                    ulong candEnd = candidate + requiredBytes;
                    if (RangesOverlap(candidate, candEnd, imageBase, imageEnd))
                    {
                        candidate = (imageEnd + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL);
                        continue;
                    }
                    if (RangesOverlap(candidate, candEnd, stackLow, stackHigh))
                    {
                        candidate = (stackHigh + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL);
                        continue;
                    }
                    if (fbBase != 0UL && fbEnd > fbBase && RangesOverlap(candidate, candEnd, fbBase, fbEnd))
                    {
                        candidate = (fbEnd + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL);
                        continue;
                    }
                    return candidate;
                }
            }
            return 0UL;
        }

        /// <summary>Reports whether two half-open physical byte intervals overlap.</summary>
        /// <param name="aStart">First range inclusive start.</param>
        /// <param name="aEnd">First range exclusive end.</param>
        /// <param name="bStart">Second range inclusive start.</param>
        /// <param name="bEnd">Second range exclusive end.</param>
        /// <returns>True when the ranges intersect.</returns>
        private static bool RangesOverlap(ulong aStart, ulong aEnd, ulong bStart, ulong bEnd)
        {
            return aStart < bEnd && bStart < aEnd;
        }
    }
}
