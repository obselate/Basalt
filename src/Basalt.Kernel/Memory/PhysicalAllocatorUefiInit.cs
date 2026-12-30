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
        /// <returns>True when at least 1,024 usable physical 4 KB frames are available.</returns>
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

            ulong maxObservedPhys = 0x1_0000_0000UL;
            ulong maxUsableEnd = 0UL;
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
                if (TryGetUsableConventionalRange(memMapBuffer, i, descriptorSize, out _, out ulong usableEnd) && usableEnd > maxUsableEnd)
                {
                    maxUsableEnd = usableEnd;
                }
            }

            uint regionCount = CollectMergedRegions(memMapBuffer, descCount, descriptorSize, null, out ulong totalCompactFrames);
            if (regionCount == 0u || totalCompactFrames == 0UL)
            {
                Telemetry.Begin("early_boot", "phys_alloc", "fail");
                Telemetry.FieldDec("free", 0UL);
                Telemetry.End();
                ArchHal.SerialWriteLine("[FAIL] No usable conventional RAM regions found");
                return false;
            }

            bool useDenseIdentity = maxUsableEnd <= (16UL << 30) &&
                (maxUsableEnd >> 12) <= ((totalCompactFrames * 2UL) + 4096UL);
            int wordCount = useDenseIdentity
                ? PhysicalAllocator.ComputeBitmapWordCount(maxUsableEnd)
                : PhysicalAllocator.ComputeCompactBitmapWordCount(totalCompactFrames);
            ulong bytesPerBitmap = (((ulong)(uint)wordCount * 8UL) + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL);
            int summaryWords = PhysicalAllocator.ComputeSummary2MWordCount(wordCount);
            ulong summaryBytes = (((ulong)(uint)summaryWords * 8UL) + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL);
            ulong regionsBytes = useDenseIdentity
                ? 0UL
                : ((((ulong)regionCount * (ulong)sizeof(PhysRamRegion)) + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL));
            ulong totalMetaBytes = (bytesPerBitmap * 4UL) + summaryBytes + regionsBytes;

            ulong bmpBase = FindBitmapPlacement(
                memMapBuffer,
                descCount,
                descriptorSize,
                totalMetaBytes,
                imageBase,
                imageEnd,
                stackLow,
                stackHigh,
                fbBase,
                fbEnd,
                preferBelow4GB: true);
            if (bmpBase == 0UL)
            {
                bmpBase = FindBitmapPlacement(
                    memMapBuffer,
                    descCount,
                    descriptorSize,
                    totalMetaBytes,
                    imageBase,
                    imageEnd,
                    stackLow,
                    stackHigh,
                    fbBase,
                    fbEnd,
                    preferBelow4GB: false);
            }
            if (bmpBase == 0UL)
            {
                Telemetry.Begin("early_boot", "phys_alloc", "fail");
                Telemetry.FieldDec("free", 0UL);
                Telemetry.End();
                ArchHal.SerialWriteLine("[FAIL] Could not place dynamic physical frame bitmaps");
                return false;
            }

            ulong freePhys = bmpBase;
            ulong seenPhys = freePhys + bytesPerBitmap;
            ulong qPhys = seenPhys + bytesPerBitmap;
            ulong allocPhys = qPhys + bytesPerBitmap;
            ulong summaryPhys = allocPhys + bytesPerBitmap;

            PhysicalAllocator.BindDynamicBitmaps(
                freePhys,
                seenPhys,
                qPhys,
                allocPhys,
                summaryPhys,
                wordCount,
                maxObservedPhys);

            if (useDenseIdentity)
            {
                for (nuint i = 0; i < descCount; i++)
                {
                    if (TryGetUsableConventionalRange(memMapBuffer, i, descriptorSize, out ulong rStart, out ulong rEnd))
                    {
                        PhysicalAllocator.MarkRangeFree(rStart, rEnd);
                    }
                }
            }
            else
            {
                ulong regionsPhys = summaryPhys + summaryBytes;
                PhysRamRegion* regionsOut = (PhysRamRegion*)KernelPlatform.PhysToVirt(regionsPhys);
                _ = CollectMergedRegions(memMapBuffer, descCount, descriptorSize, regionsOut, out _);
                PhysicalAllocator.BindRamRegions(regionsPhys, regionCount);

                for (uint r = 0u; r < regionCount; r++)
                {
                    ulong rStart = regionsOut[r].BaseFrame << 12;
                    ulong rEnd = (regionsOut[r].BaseFrame + regionsOut[r].FrameCount) << 12;
                    PhysicalAllocator.MarkRangeFree(rStart, rEnd);
                }
            }

            PhysicalAllocator.MarkRangeReserved(0UL, PhysicalAllocator.MinUsablePhys);
            PhysicalAllocator.MarkRangeReserved(imageBase, imageEnd);
            PhysicalAllocator.MarkRangeReserved(stackLow, stackHigh);
            PhysicalAllocator.MarkRangeReserved(bmpBase, bmpBase + totalMetaBytes);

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

        /// <summary>Merges all conventional RAM descriptors in sorted non-overlapping order without heap allocation, optionally populating <paramref name="regionsOut"/>.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="descCount">Number of memory descriptors.</param>
        /// <param name="descriptorSize">Stride in bytes between descriptors.</param>
        /// <param name="regionsOut">Optional destination array receiving sorted merged <see cref="PhysRamRegion"/> entries.</param>
        /// <param name="totalFrames">Receives the exact count of merged usable 4 KB physical frames.</param>
        /// <returns>Exact number of sorted merged <see cref="PhysRamRegion"/> entries.</returns>
        private static uint CollectMergedRegions(
            byte* memMapBuffer,
            nuint descCount,
            nuint descriptorSize,
            PhysRamRegion* regionsOut,
            out ulong totalFrames)
        {
            totalFrames = 0UL;
            uint count = 0u;
            ulong prevEnd = PhysicalAllocator.MinUsablePhys;
            while (true)
            {
                ulong bestStart = 0xFFFF_FFFF_FFFF_FFFFUL;
                ulong bestEnd = 0UL;
                for (nuint i = 0; i < descCount; i++)
                {
                    if (!TryGetUsableConventionalRange(memMapBuffer, i, descriptorSize, out ulong s, out ulong e))
                    {
                        continue;
                    }
                    if (e <= prevEnd)
                    {
                        continue;
                    }
                    if (s < prevEnd)
                    {
                        s = prevEnd;
                    }
                    if (s < bestStart || (s == bestStart && e > bestEnd))
                    {
                        bestStart = s;
                        bestEnd = e;
                    }
                }
                if (bestStart == 0xFFFF_FFFF_FFFF_FFFFUL)
                {
                    break;
                }

                bool extended = true;
                while (extended)
                {
                    extended = false;
                    for (nuint i = 0; i < descCount; i++)
                    {
                        if (!TryGetUsableConventionalRange(memMapBuffer, i, descriptorSize, out ulong s, out ulong e))
                        {
                            continue;
                        }
                        if (s <= bestEnd && e > bestEnd)
                        {
                            bestEnd = e;
                            extended = true;
                        }
                    }
                }

                ulong frames = (bestEnd - bestStart) >> 12;
                if (frames > 0UL)
                {
                    if (regionsOut != null)
                    {
                        regionsOut[count] = new PhysRamRegion
                        {
                            BaseFrame = bestStart >> 12,
                            FrameCount = frames,
                            BitmapBaseBit = totalFrames
                        };
                    }
                    totalFrames += frames;
                    count++;
                }
                prevEnd = bestEnd;
            }
            return count;
        }

        /// <summary>Extracts a page-aligned conventional RAM interval clamped to [MinUsablePhys, MaxSupportedPhysBytes).</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="index">Descriptor index.</param>
        /// <param name="descriptorSize">Stride in bytes between descriptors.</param>
        /// <param name="startPhys">Receives inclusive page-aligned start address.</param>
        /// <param name="endPhys">Receives exclusive page-aligned end address.</param>
        /// <returns>True when the descriptor yields at least one usable 4 KB frame.</returns>
        private static bool TryGetUsableConventionalRange(
            byte* memMapBuffer,
            nuint index,
            nuint descriptorSize,
            out ulong startPhys,
            out ulong endPhys)
        {
            startPhys = 0UL;
            endPhys = 0UL;
            EfiMemoryDescriptor* desc = (EfiMemoryDescriptor*)(memMapBuffer + (index * descriptorSize));
            if (desc->Type != 7u || desc->NumberOfPages == 0UL)
            {
                return false;
            }
            ulong start = desc->PhysicalStart;
            ulong byteLen = desc->NumberOfPages * PhysicalAllocator.Page4K;
            if (byteLen / PhysicalAllocator.Page4K != desc->NumberOfPages || start >= PhysicalAllocator.MaxSupportedPhysBytes)
            {
                return false;
            }
            ulong end = start + byteLen;
            if (end < start || end > PhysicalAllocator.MaxSupportedPhysBytes)
            {
                end = PhysicalAllocator.MaxSupportedPhysBytes;
            }
            if (start < PhysicalAllocator.MinUsablePhys)
            {
                start = PhysicalAllocator.MinUsablePhys;
            }
            start = (start + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL);
            end &= ~(PhysicalAllocator.Page4K - 1UL);
            if (end <= start)
            {
                return false;
            }
            startPhys = start;
            endPhys = end;
            return true;
        }

        /// <summary>Finds a 4 KB-aligned contiguous conventional RAM span of <paramref name="requiredBytes"/> disjoint from the kernel image, boot stack, and framebuffer.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="descCount">Number of memory descriptors.</param>
        /// <param name="descriptorSize">Stride in bytes between descriptors.</param>
        /// <param name="requiredBytes">Contiguous byte length required for all four dynamic bitmaps and the region table.</param>
        /// <param name="imageBase">Kernel image inclusive start physical address.</param>
        /// <param name="imageEnd">Kernel image exclusive end physical address.</param>
        /// <param name="stackLow">Boot stack inclusive start physical address.</param>
        /// <param name="stackHigh">Boot stack exclusive end physical address.</param>
        /// <param name="fbBase">GOP framebuffer inclusive start physical address, or 0.</param>
        /// <param name="fbEnd">GOP framebuffer exclusive end physical address, or 0.</param>
        /// <param name="preferBelow4GB">True to restrict placement below 4 GB on the first pass.</param>
        /// <returns>4 KB-aligned physical base address, or 0 if no span fits.</returns>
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
            bool preferBelow4GB)
        {
            ulong ceiling = preferBelow4GB ? 0x1_0000_0000UL : PhysicalAllocator.MaxSupportedPhysBytes;
            for (nuint i = 0; i < descCount; i++)
            {
                if (!TryGetUsableConventionalRange(memMapBuffer, i, descriptorSize, out ulong start, out ulong end))
                {
                    continue;
                }
                if (end > ceiling)
                {
                    end = ceiling;
                }
                if (end <= start || (end - start) < requiredBytes)
                {
                    continue;
                }

                ulong candidate = start;
                while (candidate <= end && (end - candidate) >= requiredBytes)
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
