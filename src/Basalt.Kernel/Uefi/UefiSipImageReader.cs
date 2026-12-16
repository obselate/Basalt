using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Uefi
{
    /// <summary>Describes one binary dynamically loaded from \EFI\BASALT\ into EfiLoaderData pages prior to ExitBootServices.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct StagedBootImage
    {
        /// <summary>Little-endian 8-byte ASCII image identifier tag derived from the filename stem.</summary>
        internal ulong NameTag;

        /// <summary>4 KiB-aligned physical address below 4 GiB holding the staged file bytes.</summary>
        internal ulong PhysicalAddress;

        /// <summary>Exact valid file byte length.</summary>
        internal nuint ByteLength;
    }

    /// <summary>Dynamically enumerates and stages Ring-3 G# SIPs and foreign guests from \EFI\BASALT\ into EfiLoaderData pages prior to ExitBootServices.</summary>
    internal static unsafe class UefiSipImageReader
    {
        /// <summary>UEFI file open mode flag for read-only access.</summary>
        private const ulong EfiFileModeRead = 0x0000000000000001UL;

        /// <summary>UEFI EFI_FILE_INFO attribute bit indicating a directory entry.</summary>
        private const ulong EfiFileDirectory = 0x0000000000000010UL;

        /// <summary>UEFI AllocatePages mode requesting pages at or below the supplied physical address ceiling.</summary>
        private const uint AllocateMaxAddress = 1u;

        /// <summary>UEFI memory type preserved across ExitBootServices as non-conventional loader data.</summary>
        private const uint EfiLoaderData = 2u;

        /// <summary>UEFI status code indicating the caller-supplied directory entry buffer was too small.</summary>
        private const ulong EfiBufferTooSmall = 0x8000000000000005UL;

        /// <summary>Maximum byte size supported per staged binary (32 MiB).</summary>
        internal const nuint MaxSipBytes = 32u * 1024u * 1024u;

        /// <summary>Physical address of the dynamically allocated <see cref="StagedBootImage"/> descriptor array.</summary>
        private static ulong _tablePhys;

        /// <summary>Number of 4 KiB pages backing <see cref="_tablePhys"/>.</summary>
        private static ulong _tablePages;

        /// <summary>Current descriptor capacity of <see cref="_tablePhys"/>.</summary>
        private static uint _tableCapacity;

        /// <summary>Count of binaries currently staged in the dynamic descriptor table.</summary>
        internal static uint StagedCount;

        /// <summary>Active boot directory slot (0 for primary \EFI\BASALT, 1 for fallback \EFI\BASALT.PREV).</summary>
        internal static byte ActiveBootSlot;

        /// <summary>4 KiB-aligned physical address below 4 GiB holding the staged kernel EFI binary for Ring-3 installer handoff.</summary>
        internal static ulong StagedKernelPhys;

        /// <summary>Exact file byte length of the staged kernel EFI binary.</summary>
        internal static nuint StagedKernelBytes;

        /// <summary>Returns a readable pointer to the staged kernel EFI binary in the active address space, or null if absent.</summary>
        /// <returns>Pointer to staged kernel EFI bytes, or null.</returns>
        internal static byte* GetKernelImagePtr()
        {
            return StagedKernelBytes > 0 ? ResolveDataPtr(StagedKernelPhys) : null;
        }

        /// <summary>Returns a pointer to the descriptor slot at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based staged image index.</param>
        /// <returns>Pointer to the <see cref="StagedBootImage"/> record, or null if unallocated.</returns>
        private static StagedBootImage* GetSlot(uint index)
        {
            if (_tablePhys == 0UL || index >= _tableCapacity)
            {
                return null;
            }
            return ((StagedBootImage*)ResolveDataPtr(_tablePhys)) + index;
        }

        /// <summary>Ensures the dynamic descriptor table has space for at least one additional <see cref="StagedBootImage"/> entry.</summary>
        /// <param name="bootServices">Active UEFI Boot Services dispatch table.</param>
        /// <returns>True when capacity is available.</returns>
        private static bool EnsureTableCapacity(EfiBootServices* bootServices)
        {
            if (StagedCount < _tableCapacity && _tablePhys != 0UL)
            {
                return true;
            }
            ulong newPages = _tablePages == 0UL ? 1UL : (_tablePages * 2UL);
            ulong newPhys = 0x0000_0000_FFFF_F000UL;
            if (bootServices->AllocatePages(AllocateMaxAddress, EfiLoaderData, (nuint)newPages, &newPhys) != 0 || newPhys == 0UL)
            {
                return false;
            }
            ulong totalBytes = newPages * PhysicalAllocator.Page4K;
            byte* dstBytes = (byte*)newPhys;
            for (ulong i = 0; i < totalBytes; i++)
            {
                dstBytes[i] = 0;
            }
            if (_tablePhys != 0UL)
            {
                StagedBootImage* oldSlots = (StagedBootImage*)_tablePhys;
                StagedBootImage* newSlots = (StagedBootImage*)newPhys;
                for (uint i = 0; i < StagedCount; i++)
                {
                    newSlots[i] = oldSlots[i];
                }
                bootServices->FreePages(_tablePhys, (nuint)_tablePages);
            }
            _tablePhys = newPhys;
            _tablePages = newPages;
            _tableCapacity = (uint)(totalBytes / (ulong)sizeof(StagedBootImage));
            return StagedCount < _tableCapacity;
        }

        /// <summary>Converts a staged physical base address into an accessible pointer before or after higher-half activation.</summary>
        /// <param name="physAddr">Physical address below 4 GiB returned by UEFI AllocatePages.</param>
        /// <returns>Readable byte pointer in the active address space.</returns>
        private static byte* ResolveDataPtr(ulong physAddr)
        {
            if (physAddr == 0)
            {
                return null;
            }
            return (byte*)(PageTables.IsActive ? (PageTables.HigherHalfBase + physAddr) : physAddr);
        }

        /// <summary>Retrieves the staged image at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based index below <see cref="StagedCount"/>.</param>
        /// <param name="nameTag">Receives the 8-byte ASCII image tag.</param>
        /// <param name="dataPtr">Receives a readable pointer to the image bytes.</param>
        /// <param name="byteLength">Receives the exact file byte length.</param>
        /// <returns>True when <paramref name="index"/> is in bounds.</returns>
        internal static bool TryGetImage(uint index, out ulong nameTag, out byte* dataPtr, out nuint byteLength)
        {
            nameTag = 0;
            dataPtr = null;
            byteLength = 0;
            if (index >= StagedCount)
            {
                return false;
            }
            StagedBootImage* slot = GetSlot(index);
            nameTag = slot->NameTag;
            dataPtr = ResolveDataPtr(slot->PhysicalAddress);
            byteLength = slot->ByteLength;
            return dataPtr != null && byteLength > 0;
        }

        /// <summary>Looks up a staged binary pointer by its 8-byte ASCII <paramref name="nameTag"/>.</summary>
        /// <param name="nameTag">Little-endian 8-byte ASCII image identifier tag.</param>
        /// <returns>Pointer to the staged image bytes, or null if not present.</returns>
        internal static byte* GetPtrByTag(ulong nameTag)
        {
            for (uint i = 0; i < StagedCount; i++)
            {
                StagedBootImage* slot = GetSlot(i);
                if (slot->NameTag == nameTag)
                {
                    return ResolveDataPtr(slot->PhysicalAddress);
                }
            }
            return null;
        }

        /// <summary>Looks up a staged binary byte length by its 8-byte ASCII <paramref name="nameTag"/>.</summary>
        /// <param name="nameTag">Little-endian 8-byte ASCII image identifier tag.</param>
        /// <returns>Exact staged byte length, or 0 if not present.</returns>
        internal static nuint GetLengthByTag(ulong nameTag)
        {
            for (uint i = 0; i < StagedCount; i++)
            {
                StagedBootImage* slot = GetSlot(i);
                if (slot->NameTag == nameTag)
                {
                    return slot->ByteLength;
                }
            }
            return 0;
        }

        /// <summary>Enumerates \EFI\BASALT\ on the boot volume and stages every regular executable into EfiLoaderData pages before ExitBootServices.</summary>
        /// <param name="imageHandle">UEFI image handle passed to EfiMain.</param>
        /// <param name="systemTable">UEFI system table passed to EfiMain.</param>
        internal static void StageFromBootVolume(void* imageHandle, EfiSystemTable* systemTable)
        {
            StagedCount = 0;
            ActiveBootSlot = 0;
            StagedKernelPhys = 0UL;
            StagedKernelBytes = 0;
            _tablePhys = 0UL;
            _tablePages = 0UL;
            _tableCapacity = 0u;
            if (imageHandle == null || systemTable == null || systemTable->BootServices == null)
            {
                return;
            }

            EfiGuid loadedGuid = EfiGuids.LoadedImageProtocol;
            void* loadedPtr = null;
            if (systemTable->BootServices->HandleProtocol(imageHandle, &loadedGuid, &loadedPtr) != 0 || loadedPtr == null)
            {
                return;
            }

            EfiLoadedImageProtocol* loadedImage = (EfiLoadedImageProtocol*)loadedPtr;
            if (loadedImage->DeviceHandle == null)
            {
                return;
            }

            EfiGuid sfsGuid = EfiGuids.SimpleFileSystemProtocol;
            void* sfsPtr = null;
            if (systemTable->BootServices->HandleProtocol(loadedImage->DeviceHandle, &sfsGuid, &sfsPtr) != 0 || sfsPtr == null)
            {
                return;
            }

            EfiSimpleFileSystemProtocol* sfs = (EfiSimpleFileSystemProtocol*)sfsPtr;
            EfiFileProtocol* rootDir = null;
            if (sfs->OpenVolume(sfs, &rootDir) != 0 || rootDir == null)
            {
                return;
            }

            bool loadedPrimary = StageDirectoryIntoTable(rootDir, "\\EFI\\BASALT", systemTable->BootServices);
            if (!loadedPrimary || GetLengthByTag(RootBootHandoff.ImageTagSupervisor) == 0)
            {
                ReleaseStagedBeforeExitBootServices(systemTable->BootServices);
                if (StageDirectoryIntoTable(rootDir, "\\EFI\\BASALT.PREV", systemTable->BootServices) &&
                    GetLengthByTag(RootBootHandoff.ImageTagSupervisor) != 0)
                {
                    ActiveBootSlot = 1;
                }
                else
                {
                    ReleaseStagedBeforeExitBootServices(systemTable->BootServices);
                    ActiveBootSlot = 0;
                    StageDirectoryIntoTable(rootDir, "\\EFI\\BASALT", systemTable->BootServices);
                }
            }

            StageRunningKernelBinary(rootDir, systemTable->BootServices);
            rootDir->Close(rootDir);
        }

        /// <summary>Stages all regular executable files from <paramref name="dirPathLiteral"/> into the dynamic descriptor table.</summary>
        /// <param name="rootDir">Open UEFI ESP root directory handle.</param>
        /// <param name="dirPathLiteral">Backslash-delimited directory path relative to the ESP root.</param>
        /// <param name="bootServices">Active UEFI Boot Services dispatch table.</param>
        /// <returns>True when the directory opened cleanly and at least one binary was staged.</returns>
        private static bool StageDirectoryIntoTable(EfiFileProtocol* rootDir, string dirPathLiteral, EfiBootServices* bootServices)
        {
            EfiFileProtocol* basaltDir = null;
            ulong openDirStatus;
            fixed (char* dirPath = dirPathLiteral)
            {
                openDirStatus = rootDir->Open(rootDir, &basaltDir, dirPath, EfiFileModeRead, 0);
            }
            if (openDirStatus != 0 || basaltDir == null)
            {
                return false;
            }

            basaltDir->SetPosition(basaltDir, 0);
            byte* infoBuf = stackalloc byte[1024];
            while (EnsureTableCapacity(bootServices))
            {
                nuint infoSize = 1024;
                ulong readSt = basaltDir->Read(basaltDir, &infoSize, infoBuf);
                if (readSt == EfiBufferTooSmall)
                {
                    continue;
                }
                if (readSt != 0 || infoSize == 0)
                {
                    break;
                }
                if (infoSize < 82)
                {
                    continue;
                }

                ulong fileSize = *(ulong*)(infoBuf + 8);
                ulong attr = *(ulong*)(infoBuf + 72);
                char* fileName = (char*)(infoBuf + 80);

                if ((attr & EfiFileDirectory) != 0 || fileSize == 0 || fileSize > MaxSipBytes)
                {
                    continue;
                }
                if (IsSkippedEntryName(fileName))
                {
                    continue;
                }

                ulong nameTag = ComputeImageNameTag(fileName);
                if (nameTag == 0 || GetLengthByTag(nameTag) != 0)
                {
                    continue;
                }

                ulong pages = (fileSize + 4095UL) >> 12;
                ulong allocPhys = 0x0000_0000_FFFF_F000UL;
                if (bootServices->AllocatePages(AllocateMaxAddress, EfiLoaderData, (nuint)pages, &allocPhys) != 0 || allocPhys == 0)
                {
                    continue;
                }

                nuint bytesRead = ReadFileIntoBuffer(basaltDir, fileName, (byte*)allocPhys, (nuint)fileSize);
                if (bytesRead != (nuint)fileSize)
                {
                    bootServices->FreePages(allocPhys, (nuint)pages);
                    continue;
                }

                StagedBootImage* dst = GetSlot(StagedCount++);
                dst->NameTag = nameTag;
                dst->PhysicalAddress = allocPhys;
                dst->ByteLength = bytesRead;
            }

            SortStagedImagesByTag();
            basaltDir->Close(basaltDir);
            return StagedCount > 0;
        }

        /// <summary>Frees all UEFI-allocated staging buffers prior to ExitBootServices when switching A/B boot slots.</summary>
        /// <param name="bootServices">Active UEFI Boot Services dispatch table.</param>
        private static void ReleaseStagedBeforeExitBootServices(EfiBootServices* bootServices)
        {
            for (uint i = 0; i < StagedCount; i++)
            {
                StagedBootImage* slot = GetSlot(i);
                if (slot != null && slot->PhysicalAddress != 0UL && slot->ByteLength > 0)
                {
                    ulong pages = ((ulong)slot->ByteLength + 4095UL) >> 12;
                    bootServices->FreePages(slot->PhysicalAddress, (nuint)pages);
                    *slot = default;
                }
            }
            StagedCount = 0;
        }

        /// <summary>Stages the running architecture's signed UEFI kernel image separately for read-only Ring-3 installer handoff.</summary>
        /// <param name="rootDir">Open UEFI ESP root directory handle.</param>
        /// <param name="bootServices">Active UEFI Boot Services dispatch table.</param>
        private static void StageRunningKernelBinary(EfiFileProtocol* rootDir, EfiBootServices* bootServices)
        {
            bool isArm64 = ArchHal.ExpectedPeMachine == 0xAA64u;
            string p0 = isArm64 ? "\\EFI\\BASALT\\BOOTAA64.EFI" : "\\EFI\\BASALT\\BOOTX64.EFI";
            string p1 = isArm64 ? "\\EFI\\BOOT\\BOOTAA64.EFI" : "\\EFI\\BOOT\\BOOTX64.EFI";
            string p2 = isArm64 ? "\\EFI\\BASALT.PREV\\BOOTAA64.EFI" : "\\EFI\\BASALT.PREV\\BOOTX64.EFI";
            if (ActiveBootSlot != 0)
            {
                if (TryStageSingleKernelPath(rootDir, p2, bootServices) ||
                    TryStageSingleKernelPath(rootDir, p1, bootServices) ||
                    TryStageSingleKernelPath(rootDir, p0, bootServices))
                {
                    return;
                }
            }
            else
            {
                if (TryStageSingleKernelPath(rootDir, p0, bootServices) ||
                    TryStageSingleKernelPath(rootDir, p1, bootServices) ||
                    TryStageSingleKernelPath(rootDir, p2, bootServices))
                {
                    return;
                }
            }
        }

        /// <summary>Attempts to read one candidate UEFI kernel binary path into dedicated EfiLoaderData pages.</summary>
        /// <param name="rootDir">Open UEFI ESP root directory handle.</param>
        /// <param name="pathLiteral">Candidate ESP file path.</param>
        /// <param name="bootServices">Active UEFI Boot Services dispatch table.</param>
        /// <returns>True when the kernel binary was staged cleanly.</returns>
        private static bool TryStageSingleKernelPath(EfiFileProtocol* rootDir, string pathLiteral, EfiBootServices* bootServices)
        {
            EfiFileProtocol* file = null;
            ulong st;
            fixed (char* pathPtr = pathLiteral)
            {
                st = rootDir->Open(rootDir, &file, pathPtr, EfiFileModeRead, 0);
            }
            if (st != 0 || file == null)
            {
                return false;
            }

            const ulong MaxKernelBytes = 2UL * 1024UL * 1024UL;
            ulong pages = MaxKernelBytes >> 12;
            ulong allocPhys = 0x0000_0000_FFFF_F000UL;
            if (bootServices->AllocatePages(AllocateMaxAddress, EfiLoaderData, (nuint)pages, &allocPhys) != 0 || allocPhys == 0)
            {
                file->Close(file);
                return false;
            }

            nuint totalRead = 0;
            byte* dst = (byte*)allocPhys;
            while (totalRead < (nuint)MaxKernelBytes)
            {
                nuint chunk = (nuint)MaxKernelBytes - totalRead;
                if (file->Read(file, &chunk, dst + totalRead) != 0)
                {
                    totalRead = 0;
                    break;
                }
                if (chunk == 0)
                {
                    break;
                }
                totalRead += chunk;
            }
            file->Close(file);

            if (totalRead < 512)
            {
                bootServices->FreePages(allocPhys, (nuint)pages);
                return false;
            }

            ulong usedPages = ((ulong)totalRead + 4095UL) >> 12;
            if (usedPages < pages)
            {
                bootServices->FreePages(allocPhys + (usedPages << 12), (nuint)(pages - usedPages));
            }
            StagedKernelPhys = allocPhys;
            StagedKernelBytes = totalRead;
            return true;
        }

        /// <summary>Returns all EfiLoaderData physical pages used for boot binary staging back to <see cref="PhysicalAllocator"/> after VMO copy completes.</summary>
        internal static void ReclaimStagingFrames()
        {
            for (uint i = 0; i < StagedCount; i++)
            {
                StagedBootImage* slot = GetSlot(i);
                if (slot != null && slot->PhysicalAddress != 0UL && slot->ByteLength > 0)
                {
                    ulong startPhys = slot->PhysicalAddress & ~(PhysicalAllocator.Page4K - 1UL);
                    ulong pageCount = ((ulong)slot->ByteLength + PhysicalAllocator.Page4K - 1UL) >> 12;
                    ulong endPhys = startPhys + (pageCount * PhysicalAllocator.Page4K);
                    PhysicalAllocator.MarkRangeFree(startPhys, endPhys);
                }
                if (slot != null)
                {
                    *slot = default;
                }
            }
            StagedCount = 0;
            if (_tablePhys != 0UL && _tablePages > 0UL)
            {
                ulong tblStart = _tablePhys & ~(PhysicalAllocator.Page4K - 1UL);
                ulong tblEnd = tblStart + (_tablePages * PhysicalAllocator.Page4K);
                PhysicalAllocator.MarkRangeFree(tblStart, tblEnd);
            }
            _tablePhys = 0UL;
            _tablePages = 0UL;
            _tableCapacity = 0u;
            if (StagedKernelPhys != 0UL && StagedKernelBytes > 0)
            {
                ulong kStart = StagedKernelPhys & ~(PhysicalAllocator.Page4K - 1UL);
                ulong kPages = ((ulong)StagedKernelBytes + PhysicalAllocator.Page4K - 1UL) >> 12;
                PhysicalAllocator.MarkRangeFree(kStart, kStart + (kPages * PhysicalAllocator.Page4K));
            }
            StagedKernelPhys = 0UL;
            StagedKernelBytes = 0;
        }

        /// <summary>Sorts the dynamic staged-image descriptor table in ascending order of <see cref="StagedBootImage.NameTag"/> for deterministic boot handoff ordering.</summary>
        private static void SortStagedImagesByTag()
        {
            for (uint i = 1; i < StagedCount; i++)
            {
                StagedBootImage key = *GetSlot(i);
                uint j = i;
                while (j > 0 && GetSlot(j - 1)->NameTag > key.NameTag)
                {
                    *GetSlot(j) = *GetSlot(j - 1);
                    j--;
                }
                *GetSlot(j) = key;
            }
        }

        /// <summary>Checks whether a UTF-16 directory entry name should be skipped (dot entries or BOOT.CFG).</summary>
        /// <param name="name">Null-terminated UTF-16 filename.</param>
        /// <returns>True when the entry is not a staged binary.</returns>
        private static bool IsSkippedEntryName(char* name)
        {
            if (name[0] == '\0')
            {
                return true;
            }
            if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0')))
            {
                return true;
            }
            return EqualsIgnoreCaseAscii(name, "BOOT.CFG") ||
                   EqualsIgnoreCaseAscii(name, "NVRAM.REQ") ||
                   EqualsIgnoreCaseAscii(name, "LASTBOOT.LOG") ||
                   EqualsIgnoreCaseAscii(name, "BOOTX64.EFI") ||
                   EqualsIgnoreCaseAscii(name, "BOOTAA64.EFI");
        }

        /// <summary>Packs the uppercase filename stem before the last dot into an 8-byte little-endian ASCII tag.</summary>
        /// <param name="fileName">Null-terminated UTF-16 filename.</param>
        /// <returns>Non-zero 8-byte ASCII image tag, or 0 if invalid.</returns>
        private static ulong ComputeImageNameTag(char* fileName)
        {
            int len = 0;
            int lastDot = -1;
            while (fileName[len] != '\0' && len < 128)
            {
                if (fileName[len] == '.')
                {
                    lastDot = len;
                }
                len++;
            }
            int stemLen = lastDot > 0 ? lastDot : len;
            if (stemLen <= 0)
            {
                return 0;
            }

            int copyLen = stemLen < 8 ? stemLen : 8;
            ulong tag = 0;
            for (int i = 0; i < copyLen; i++)
            {
                char c = fileName[i];
                if (c >= 'a' && c <= 'z')
                {
                    c = (char)(c - 32);
                }
                if (c < 0x20 || c > 0x7E)
                {
                    return 0;
                }
                tag |= ((ulong)(byte)c) << (i * 8);
            }
            return tag;
        }

        /// <summary>Compares a null-terminated UTF-16 string with an ASCII literal ignoring ASCII case.</summary>
        /// <param name="utf16">Null-terminated UTF-16 string pointer.</param>
        /// <param name="ascii">Expected uppercase ASCII string.</param>
        /// <returns>True when lengths and characters match case-insensitively.</returns>
        private static bool EqualsIgnoreCaseAscii(char* utf16, string ascii)
        {
            fixed (char* asc = ascii)
            {
                int i = 0;
                int len = ascii.Length;
                while (i < len)
                {
                    char c = utf16[i];
                    if (c >= 'a' && c <= 'z')
                    {
                        c = (char)(c - 32);
                    }
                    if (c != asc[i])
                    {
                        return false;
                    }
                    i++;
                }
                return utf16[i] == '\0';
            }
        }

        /// <summary>Reads an entire file from <paramref name="dir"/> into <paramref name="dst"/> up to <paramref name="expectedBytes"/>.</summary>
        /// <param name="dir">Open \EFI\BASALT directory handle.</param>
        /// <param name="fileName">Null-terminated UTF-16 filename relative to <paramref name="dir"/>.</param>
        /// <param name="dst">Destination byte buffer pointer.</param>
        /// <param name="expectedBytes">Allocated capacity of <paramref name="dst"/> in bytes.</param>
        /// <returns>Total bytes read, or 0 on error.</returns>
        private static nuint ReadFileIntoBuffer(EfiFileProtocol* dir, char* fileName, byte* dst, nuint expectedBytes)
        {
            EfiFileProtocol* file = null;
            if (dir->Open(dir, &file, fileName, EfiFileModeRead, 0) != 0 || file == null)
            {
                return 0;
            }

            nuint totalRead = 0;
            while (totalRead < expectedBytes)
            {
                nuint chunk = expectedBytes - totalRead;
                if (file->Read(file, &chunk, dst + totalRead) != 0)
                {
                    totalRead = 0;
                    break;
                }
                if (chunk == 0)
                {
                    break;
                }
                totalRead += chunk;
            }

            file->Close(file);
            return totalRead;
        }
    }
}
