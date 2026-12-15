using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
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

    /// <summary>Static descriptor table holding up to 48 dynamically discovered <see cref="StagedBootImage"/> entries.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct StagedBootImageTable
    {
        /// <summary>Raw byte backing store sized for 48 staged boot image descriptors.</summary>
        internal fixed byte Bytes[48 * 24];
    }

    /// <summary>Dynamically enumerates and stages Ring-3 G# SIPs and foreign guests from \EFI\BASALT\ prior to ExitBootServices.</summary>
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

        /// <summary>Maximum number of binaries dynamically staged from \EFI\BASALT\.</summary>
        internal const uint MaxStagedImages = 48u;

        /// <summary>Maximum byte size supported per staged binary (32 MiB).</summary>
        internal const nuint MaxSipBytes = 32u * 1024u * 1024u;

        /// <summary>Static descriptor array for all dynamically staged boot binaries.</summary>
        private static StagedBootImageTable _images;

        /// <summary>Count of binaries currently staged in <see cref="_images"/>.</summary>
        internal static uint StagedCount;

        /// <summary>Gets a pointer to the staged SUPERVISOR.EXE bytes, or null if absent.</summary>
        internal static byte* SupervisorPtr => GetPtrByTag(RootBootHandoff.ImageTagSupervisor);

        /// <summary>Gets the staged byte length of SUPERVISOR.EXE, or 0 if absent.</summary>
        internal static nuint SupervisorLength => GetLengthByTag(RootBootHandoff.ImageTagSupervisor);

        /// <summary>Gets a pointer to the staged RINGBENCH.EXE bytes, or null if absent.</summary>
        internal static byte* RingBenchPtr => GetPtrByTag(RootBootHandoff.ImageTagRingBench);

        /// <summary>Gets the staged byte length of RINGBENCH.EXE, or 0 if absent.</summary>
        internal static nuint RingBenchLength => GetLengthByTag(RootBootHandoff.ImageTagRingBench);

        /// <summary>Gets a pointer to the staged PICOHOST.EXE bytes, or null if absent.</summary>
        internal static byte* PicoHostPtr => GetPtrByTag(RootBootHandoff.ImageTagPicoHost);

        /// <summary>Gets the staged byte length of PICOHOST.EXE, or 0 if absent.</summary>
        internal static nuint PicoHostLength => GetLengthByTag(RootBootHandoff.ImageTagPicoHost);

        /// <summary>Gets a pointer to the staged NVME.EXE bytes, or null if absent.</summary>
        internal static byte* NvmeDriverPtr => GetPtrByTag(RootBootHandoff.ImageTagNvme);

        /// <summary>Gets the staged byte length of NVME.EXE, or 0 if absent.</summary>
        internal static nuint NvmeDriverLength => GetLengthByTag(RootBootHandoff.ImageTagNvme);

        /// <summary>Gets a pointer to the staged GUESTELF.ELF bytes, or null if absent.</summary>
        internal static byte* GuestElfPtr => GetPtrByTag(RootBootHandoff.ImageTagGuestElf);

        /// <summary>Gets the staged byte length of GUESTELF.ELF, or 0 if absent.</summary>
        internal static nuint GuestElfLength => GetLengthByTag(RootBootHandoff.ImageTagGuestElf);

        /// <summary>Gets a pointer to the staged GUESTPE.EXE bytes, or null if absent.</summary>
        internal static byte* GuestPePtr => GetPtrByTag(RootBootHandoff.ImageTagGuestPe);

        /// <summary>Gets the staged byte length of GUESTPE.EXE, or 0 if absent.</summary>
        internal static nuint GuestPeLength => GetLengthByTag(RootBootHandoff.ImageTagGuestPe);

        /// <summary>Gets a pointer to the staged ABIFUZZ.EXE bytes, or null if absent.</summary>
        internal static byte* AbiFuzzerPtr => GetPtrByTag(RootBootHandoff.ImageTagAbiFuzz);

        /// <summary>Gets the staged byte length of ABIFUZZ.EXE, or 0 if absent.</summary>
        internal static nuint AbiFuzzerLength => GetLengthByTag(RootBootHandoff.ImageTagAbiFuzz);

        /// <summary>Gets a pointer to the staged CHAOS.EXE bytes, or null if absent.</summary>
        internal static byte* ChaosInspectorPtr => GetPtrByTag(RootBootHandoff.ImageTagChaos);

        /// <summary>Gets the staged byte length of CHAOS.EXE, or 0 if absent.</summary>
        internal static nuint ChaosInspectorLength => GetLengthByTag(RootBootHandoff.ImageTagChaos);

        /// <summary>Gets a pointer to the staged ABIV1.EXE bytes, or null if absent.</summary>
        internal static byte* AbiClientV1Ptr => GetPtrByTag(RootBootHandoff.ImageTagAbiV1);

        /// <summary>Gets the staged byte length of ABIV1.EXE, or 0 if absent.</summary>
        internal static nuint AbiClientV1Length => GetLengthByTag(RootBootHandoff.ImageTagAbiV1);

        /// <summary>Returns a pointer to the descriptor slot at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based staged image index.</param>
        /// <returns>Pointer to the <see cref="StagedBootImage"/> record.</returns>
        private static StagedBootImage* GetSlot(uint index)
        {
            fixed (StagedBootImageTable* tbl = &_images)
            {
                return ((StagedBootImage*)tbl->Bytes) + index;
            }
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

            EfiFileProtocol* basaltDir = null;
            ulong openDirStatus;
            fixed (char* dirPath = "\\EFI\\BASALT")
            {
                openDirStatus = rootDir->Open(rootDir, &basaltDir, dirPath, EfiFileModeRead, 0);
            }
            if (openDirStatus != 0 || basaltDir == null)
            {
                rootDir->Close(rootDir);
                return;
            }

            basaltDir->SetPosition(basaltDir, 0);
            byte* infoBuf = stackalloc byte[1024];
            while (StagedCount < MaxStagedImages)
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
                if (systemTable->BootServices->AllocatePages(AllocateMaxAddress, EfiLoaderData, (nuint)pages, &allocPhys) != 0 || allocPhys == 0)
                {
                    continue;
                }

                nuint bytesRead = ReadFileIntoBuffer(basaltDir, fileName, (byte*)allocPhys, (nuint)fileSize);
                if (bytesRead != (nuint)fileSize)
                {
                    continue;
                }

                StagedBootImage* dst = GetSlot(StagedCount++);
                dst->NameTag = nameTag;
                dst->PhysicalAddress = allocPhys;
                dst->ByteLength = bytesRead;
            }

            SortStagedImagesByTag();

            basaltDir->Close(basaltDir);
            rootDir->Close(rootDir);
        }

        /// <summary>Returns all EfiLoaderData physical pages used for boot binary staging back to <see cref="PhysicalAllocator"/> after VMO copy completes.</summary>
        internal static void ReclaimStagingFrames()
        {
            for (uint i = 0; i < StagedCount; i++)
            {
                StagedBootImage* slot = GetSlot(i);
                if (slot->PhysicalAddress != 0UL && slot->ByteLength > 0)
                {
                    ulong startPhys = slot->PhysicalAddress & ~(PhysicalAllocator.Page4K - 1UL);
                    ulong pageCount = ((ulong)slot->ByteLength + PhysicalAllocator.Page4K - 1UL) >> 12;
                    ulong endPhys = startPhys + (pageCount * PhysicalAllocator.Page4K);
                    PhysicalAllocator.MarkRangeFree(startPhys, endPhys);
                }
                *slot = default;
            }
            StagedCount = 0;
        }

        /// <summary>Sorts <see cref="_images"/> in ascending order of <see cref="StagedBootImage.NameTag"/> for deterministic boot handoff ordering.</summary>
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
            return EqualsIgnoreCaseAscii(name, "BOOT.CFG");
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

            if (stemLen == 9 && StartsWithIgnoreCaseAscii(fileName, "RINGBENCH"))
            {
                return RootBootHandoff.ImageTagRingBench;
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

        /// <summary>Checks whether a UTF-16 string starts with an ASCII literal ignoring ASCII case.</summary>
        /// <param name="utf16">Null-terminated UTF-16 string pointer.</param>
        /// <param name="ascii">Expected uppercase ASCII prefix.</param>
        /// <returns>True when the prefix matches case-insensitively.</returns>
        private static bool StartsWithIgnoreCaseAscii(char* utf16, string ascii)
        {
            fixed (char* asc = ascii)
            {
                int len = ascii.Length;
                for (int i = 0; i < len; i++)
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
                }
                return true;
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
