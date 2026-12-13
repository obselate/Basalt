using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Validates and loads multi-section PE32+ executables into isolated Ring-3 tasks via W^X Virtual Memory Objects.</summary>
    internal static unsafe class PeImageLoader
    {
        /// <summary>PE32+ DOS header magic signature (MZ).</summary>
        private const ushort DosMagic = 0x5A4D;

        /// <summary>PE32+ NT header signature (PE\0\0).</summary>
        private const uint PeSignature = 0x00004550u;

        /// <summary>COFF machine identifier for x86_64 (IMAGE_FILE_MACHINE_AMD64).</summary>
        private const ushort MachineAmd64 = 0x8664;

        /// <summary>PE32+ optional header magic value.</summary>
        private const ushort OptionalMagicPe32Plus = 0x020B;

        /// <summary>Section characteristic bit marking discardable metadata sections such as .reloc.</summary>
        private const uint ImageScnMemDiscardable = 0x02000000u;

        /// <summary>Section characteristic bit marking executable code.</summary>
        private const uint ImageScnMemExecute = 0x20000000u;

        /// <summary>Section characteristic bit marking writable data.</summary>
        private const uint ImageScnMemWrite = 0x80000000u;

        /// <summary>Base relocation type indicating a 64-bit absolute virtual address fixup.</summary>
        private const ushort ImageRelBasedDir64 = 10;

        /// <summary>Maximum number of PE32+ sections supported per Ring-3 image.</summary>
        private const int MaxSections = 16;

        /// <summary>Parses a PE32+ image, enforces strict W^X, allocates per-section VMOs, applies DIR64 relocations, and maps sections into <paramref name="task"/>.</summary>
        /// <param name="task">Target Ring-3 task receiving the mapped PE32+ sections.</param>
        /// <param name="imageBytes">Pointer to the raw PE32+ file image bytes.</param>
        /// <param name="imageLength">Total length in bytes of <paramref name="imageBytes"/>.</param>
        /// <param name="targetBaseOverride">Optional page-aligned load base overriding the PE preferred ImageBase, or 0 to use the preferred base.</param>
        /// <param name="entryRip">Receives the resolved Ring-3 entry point virtual address on success.</param>
        /// <param name="loadedBase">Receives the resolved Ring-3 image base virtual address on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus LoadPe32Plus(
            TaskControlBlock* task,
            byte* imageBytes,
            nuint imageLength,
            ulong targetBaseOverride,
            out ulong entryRip,
            out ulong loadedBase)
        {
            entryRip = 0;
            loadedBase = 0;

            if (task == null || imageBytes == null || imageLength < 64)
            {
                return KernelStatus.InvalidArgument;
            }
            if (*(ushort*)imageBytes != DosMagic)
            {
                return KernelStatus.InvalidArgument;
            }

            uint peOffset = *(uint*)(imageBytes + 0x3C);
            if ((ulong)peOffset + 24UL > imageLength)
            {
                return KernelStatus.InvalidArgument;
            }

            byte* peHeader = imageBytes + peOffset;
            if (*(uint*)peHeader != PeSignature)
            {
                return KernelStatus.InvalidArgument;
            }
            if (*(ushort*)(peHeader + 4) != MachineAmd64)
            {
                return KernelStatus.InvalidArgument;
            }

            ushort sectionCount = *(ushort*)(peHeader + 6);
            ushort optHeaderSize = *(ushort*)(peHeader + 20);
            if (sectionCount == 0 || sectionCount > MaxSections || optHeaderSize < 112)
            {
                return KernelStatus.InvalidArgument;
            }

            ulong sectionTableEnd = (ulong)peOffset + 24UL + optHeaderSize + ((ulong)sectionCount * 40UL);
            if (sectionTableEnd > imageLength)
            {
                return KernelStatus.InvalidArgument;
            }

            if (*(ushort*)(peHeader + 24) != OptionalMagicPe32Plus)
            {
                return KernelStatus.InvalidArgument;
            }

            uint entryPointRva = *(uint*)(peHeader + 40);
            ulong preferredBase = *(ulong*)(peHeader + 48);
            uint sizeOfImage = *(uint*)(peHeader + 80);
            uint numDataDirs = *(uint*)(peHeader + 132);
            uint relocRva = (numDataDirs > 5u && optHeaderSize >= 160) ? *(uint*)(peHeader + 176) : 0u;
            uint relocSize = (numDataDirs > 5u && optHeaderSize >= 160) ? *(uint*)(peHeader + 180) : 0u;

            ulong loadBase = targetBaseOverride != 0 ? targetBaseOverride : preferredBase;
            if ((loadBase & (PageTables.Page4K - 1)) != 0 || sizeOfImage < PageTables.Page4K)
            {
                return KernelStatus.InvalidArgument;
            }
            if (loadBase < PageTables.UserVirtMin ||
                loadBase + sizeOfImage > VmoStore.UserMapMax ||
                loadBase + sizeOfImage <= loadBase)
            {
                return KernelStatus.InvalidArgument;
            }
            if (entryPointRva >= sizeOfImage)
            {
                return KernelStatus.InvalidArgument;
            }

            byte* sections = peHeader + 24 + optHeaderSize;
            bool entryInExecSection = false;
            int loadableCount = 0;

            uint* secRvas = stackalloc uint[MaxSections];
            ulong* secSpans = stackalloc ulong[MaxSections];
            uint* secRawPtrs = stackalloc uint[MaxSections];
            uint* secRawSizes = stackalloc uint[MaxSections];
            uint* secProts = stackalloc uint[MaxSections];
            uint* secVmoIds = stackalloc uint[MaxSections];
            int createdVmoCount = 0;

            for (int s = 0; s < sectionCount; s++)
            {
                byte* sec = sections + (s * 40);
                uint virtSize = *(uint*)(sec + 8);
                uint virtAddr = *(uint*)(sec + 12);
                uint rawSize = *(uint*)(sec + 16);
                uint rawPtr = *(uint*)(sec + 20);
                uint chars = *(uint*)(sec + 36);

                if ((chars & ImageScnMemDiscardable) != 0)
                {
                    continue;
                }

                uint span = virtSize > rawSize ? virtSize : rawSize;
                if (span == 0)
                {
                    continue;
                }

                bool isExec = (chars & ImageScnMemExecute) != 0;
                bool isWrite = (chars & ImageScnMemWrite) != 0;
                if (isExec && isWrite)
                {
                    return KernelStatus.WxViolation;
                }

                if ((virtAddr & (PageTables.Page4K - 1)) != 0)
                {
                    return KernelStatus.InvalidArgument;
                }
                if (rawSize > 0 && ((ulong)rawPtr + rawSize > imageLength || (ulong)rawPtr + rawSize < rawPtr))
                {
                    return KernelStatus.InvalidArgument;
                }

                ulong alignedSpan = ((ulong)span + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL);
                if ((ulong)virtAddr + alignedSpan > sizeOfImage || (ulong)virtAddr + alignedSpan < virtAddr)
                {
                    return KernelStatus.InvalidArgument;
                }

                if (isExec && entryPointRva >= virtAddr && entryPointRva < (ulong)virtAddr + alignedSpan)
                {
                    entryInExecSection = true;
                }

                MapProt prot = isExec
                    ? (MapProt.Read | MapProt.Execute)
                    : (isWrite ? (MapProt.Read | MapProt.Write) : MapProt.Read);

                secRvas[loadableCount] = virtAddr;
                secSpans[loadableCount] = alignedSpan;
                secRawPtrs[loadableCount] = rawPtr;
                secRawSizes[loadableCount] = rawSize;
                secProts[loadableCount] = (uint)prot;
                secVmoIds[loadableCount] = 0;
                loadableCount++;
            }

            if (loadableCount == 0 || !entryInExecSection)
            {
                return KernelStatus.InvalidArgument;
            }

            KernelStatus failStatus = KernelStatus.Ok;
            for (int k = 0; k < loadableCount; k++)
            {
                KernelStatus createStatus = VmoStore.CreateInternal(task->TaskId, secSpans[k], out uint vmoId);
                if (createStatus != KernelStatus.Ok)
                {
                    failStatus = createStatus;
                    break;
                }
                secVmoIds[createdVmoCount++] = vmoId;

                if (secRawSizes[k] > 0)
                {
                    ulong copyLen = secRawSizes[k] < secSpans[k] ? secRawSizes[k] : secSpans[k];
                    KernelStatus copyStatus = VmoStore.WriteBytesById(vmoId, 0, imageBytes + secRawPtrs[k], copyLen);
                    if (copyStatus != KernelStatus.Ok)
                    {
                        failStatus = copyStatus;
                        break;
                    }
                }
            }

            if (failStatus != KernelStatus.Ok)
            {
                RollbackSectionVmos(secVmoIds, createdVmoCount);
                return failStatus;
            }

            if (loadBase != preferredBase && relocRva != 0 && relocSize >= 8u)
            {
                if (!TryResolveRawOffset(sections, sectionCount, relocRva, relocSize, imageLength, out ulong relocFileOffset))
                {
                    RollbackSectionVmos(secVmoIds, createdVmoCount);
                    return KernelStatus.InvalidArgument;
                }

                ulong delta = loadBase - preferredBase;
                ulong cursor = relocFileOffset;
                ulong relocEnd = relocFileOffset + relocSize;
                while (cursor + 8UL <= relocEnd && failStatus == KernelStatus.Ok)
                {
                    uint pageRva = *(uint*)(imageBytes + cursor);
                    uint blockSize = *(uint*)(imageBytes + cursor + 4);
                    if (blockSize < 8u || cursor + blockSize > relocEnd)
                    {
                        failStatus = KernelStatus.InvalidArgument;
                        break;
                    }
                    uint count = (blockSize - 8u) >> 1;
                    ushort* entries = (ushort*)(imageBytes + cursor + 8);
                    for (uint i = 0; i < count; i++)
                    {
                        ushort entry = entries[i];
                        ushort relocType = (ushort)(entry >> 12);
                        uint offset = entry & 0x0FFFu;
                        if (relocType == 0)
                        {
                            continue;
                        }
                        if (relocType != ImageRelBasedDir64)
                        {
                            failStatus = KernelStatus.InvalidArgument;
                            break;
                        }
                        ulong targetRva = (ulong)pageRva + offset;
                        int secIdx = FindSectionContainingRva(secRvas, secSpans, loadableCount, targetRva, 8UL);
                        if (secIdx < 0)
                        {
                            failStatus = KernelStatus.InvalidArgument;
                            break;
                        }
                        ulong secOffset = targetRva - secRvas[secIdx];
                        ulong value = 0;
                        KernelStatus readSt = VmoStore.ReadBytesById(secVmoIds[secIdx], secOffset, (byte*)&value, 8UL);
                        if (readSt != KernelStatus.Ok)
                        {
                            failStatus = readSt;
                            break;
                        }
                        value += delta;
                        KernelStatus writeSt = VmoStore.WriteBytesById(secVmoIds[secIdx], secOffset, (byte*)&value, 8UL);
                        if (writeSt != KernelStatus.Ok)
                        {
                            failStatus = writeSt;
                            break;
                        }
                    }
                    cursor += blockSize;
                }

                if (failStatus != KernelStatus.Ok)
                {
                    RollbackSectionVmos(secVmoIds, createdVmoCount);
                    return failStatus;
                }
            }

            for (int k = 0; k < loadableCount; k++)
            {
                KernelStatus mapStatus = VmoStore.MapInternalById(
                    task,
                    secVmoIds[k],
                    loadBase + secRvas[k],
                    0,
                    secSpans[k],
                    (MapProt)secProts[k],
                    allowSystemUserRange: false,
                    out _);
                if (mapStatus != KernelStatus.Ok)
                {
                    RollbackSectionVmos(secVmoIds, createdVmoCount);
                    return mapStatus;
                }
            }

            loadedBase = loadBase;
            entryRip = loadBase + entryPointRva;
            return KernelStatus.Ok;
        }

        /// <summary>Destroys every internal section VMO created during a partially failed PE32+ load so zero frames or PTEs leak.</summary>
        /// <param name="secVmoIds">Array of created zero-based VMO identifiers.</param>
        /// <param name="count">Number of created VMOs to destroy.</param>
        private static void RollbackSectionVmos(uint* secVmoIds, int count)
        {
            for (int i = 0; i < count; i++)
            {
                VmoStore.DestroyVmoById(secVmoIds[i]);
            }
        }

        /// <summary>Resolves a directory RVA span to a bounds-checked raw file offset across the PE32+ section table.</summary>
        /// <param name="sections">Pointer to the first 40-byte PE section header.</param>
        /// <param name="sectionCount">Total section count in the PE header.</param>
        /// <param name="rva">Directory virtual RVA to locate.</param>
        /// <param name="size">Directory byte size.</param>
        /// <param name="imageLength">Total raw PE file byte length.</param>
        /// <param name="fileOffset">Receives the raw byte offset into the PE file buffer.</param>
        /// <returns>True when the full directory span lies inside a valid raw section.</returns>
        private static bool TryResolveRawOffset(
            byte* sections,
            ushort sectionCount,
            uint rva,
            uint size,
            nuint imageLength,
            out ulong fileOffset)
        {
            fileOffset = 0;
            for (int s = 0; s < sectionCount; s++)
            {
                byte* sec = sections + (s * 40);
                uint virtAddr = *(uint*)(sec + 12);
                uint rawSize = *(uint*)(sec + 16);
                uint rawPtr = *(uint*)(sec + 20);
                if (rva >= virtAddr && (ulong)rva + size <= (ulong)virtAddr + rawSize)
                {
                    ulong off = (ulong)rawPtr + (rva - virtAddr);
                    if (off + size <= imageLength)
                    {
                        fileOffset = off;
                        return true;
                    }
                }
            }
            return false;
        }

        /// <summary>Finds the loadable section index whose mapped RVA window fully contains [<paramref name="rva"/>, <paramref name="rva"/> + <paramref name="length"/>).</summary>
        /// <param name="secRvas">Array of loadable section RVAs.</param>
        /// <param name="secSpans">Array of page-rounded loadable section byte lengths.</param>
        /// <param name="count">Number of loadable sections.</param>
        /// <param name="rva">Target RVA.</param>
        /// <param name="length">Byte span required at <paramref name="rva"/>.</param>
        /// <returns>Zero-based index into the loadable section arrays, or -1 if unmapped.</returns>
        private static int FindSectionContainingRva(uint* secRvas, ulong* secSpans, int count, ulong rva, ulong length)
        {
            for (int i = 0; i < count; i++)
            {
                ulong start = secRvas[i];
                ulong end = start + secSpans[i];
                if (rva >= start && rva + length <= end && rva + length >= rva)
                {
                    return i;
                }
            }
            return -1;
        }
    }
}
