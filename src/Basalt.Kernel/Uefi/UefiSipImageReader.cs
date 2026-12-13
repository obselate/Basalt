using System.Runtime.InteropServices;

namespace Basalt.Kernel.Uefi
{
    /// <summary>Zero-initialized 64 KiB BSS staging buffer holding one Ring-3 G# SIP PE32+ executable loaded from the ESP.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct SipBootBlob64KiB
    {
        /// <summary>Raw PE32+ image bytes read prior to ExitBootServices.</summary>
        internal fixed byte Bytes[65536];
    }

    /// <summary>Loads Ring-3 G# SIP binaries and Stage 4 guest executables from the UEFI boot volume prior to ExitBootServices.</summary>
    internal static unsafe class UefiSipImageReader
    {
        /// <summary>UEFI file open mode flag for read-only access.</summary>
        private const ulong EfiFileModeRead = 0x0000000000000001UL;

        /// <summary>Maximum byte size supported per staged boot SIP or guest binary.</summary>
        internal const nuint MaxSipBytes = 65536;

        /// <summary>BSS staging buffer for \EFI\BASALT\SUPERVISOR.EXE.</summary>
        internal static SipBootBlob64KiB SupervisorBlob;

        /// <summary>BSS staging buffer for \EFI\BASALT\RINGBENCH.EXE.</summary>
        internal static SipBootBlob64KiB RingBenchBlob;

        /// <summary>BSS staging buffer for \EFI\BASALT\PICOHOST.EXE.</summary>
        internal static SipBootBlob64KiB PicoHostBlob;

        /// <summary>BSS staging buffer for \EFI\BASALT\NVME.EXE.</summary>
        internal static SipBootBlob64KiB NvmeDriverBlob;

        /// <summary>BSS staging buffer for \EFI\BASALT\GUESTELF.ELF.</summary>
        internal static SipBootBlob64KiB GuestElfBlob;

        /// <summary>BSS staging buffer for \EFI\BASALT\GUESTPE.EXE.</summary>
        internal static SipBootBlob64KiB GuestPeBlob;

        /// <summary>BSS staging buffer for \EFI\BASALT\ABIFUZZ.EXE.</summary>
        internal static SipBootBlob64KiB AbiFuzzerBlob;

        /// <summary>BSS staging buffer for \EFI\BASALT\CHAOS.EXE.</summary>
        internal static SipBootBlob64KiB ChaosInspectorBlob;

        /// <summary>BSS staging buffer for the immutable frozen-ABI compatibility client \EFI\BASALT\ABIV1.EXE.</summary>
        internal static SipBootBlob64KiB AbiClientV1Blob;

        /// <summary>Valid byte length of <see cref="SupervisorBlob"/>, or 0 if not present.</summary>
        internal static nuint SupervisorLength;

        /// <summary>Valid byte length of <see cref="RingBenchBlob"/>, or 0 if not present.</summary>
        internal static nuint RingBenchLength;

        /// <summary>Valid byte length of <see cref="PicoHostBlob"/>, or 0 if not present.</summary>
        internal static nuint PicoHostLength;

        /// <summary>Valid byte length of <see cref="NvmeDriverBlob"/>, or 0 if not present.</summary>
        internal static nuint NvmeDriverLength;

        /// <summary>Valid byte length of <see cref="GuestElfBlob"/>, or 0 if not present.</summary>
        internal static nuint GuestElfLength;

        /// <summary>Valid byte length of <see cref="GuestPeBlob"/>, or 0 if not present.</summary>
        internal static nuint GuestPeLength;

        /// <summary>Valid byte length of <see cref="AbiFuzzerBlob"/>, or 0 if not present.</summary>
        internal static nuint AbiFuzzerLength;

        /// <summary>Valid byte length of <see cref="ChaosInspectorBlob"/>, or 0 if not present.</summary>
        internal static nuint ChaosInspectorLength;

        /// <summary>Valid byte length of <see cref="AbiClientV1Blob"/>, or 0 if not present.</summary>
        internal static nuint AbiClientV1Length;

        /// <summary>Reads all staged SIP and Stage 4 guest binaries from \EFI\BASALT\ on the boot volume before ExitBootServices.</summary>
        /// <param name="imageHandle">UEFI image handle passed to EfiMain.</param>
        /// <param name="systemTable">UEFI system table passed to EfiMain.</param>
        internal static void StageFromBootVolume(void* imageHandle, EfiSystemTable* systemTable)
        {
            SupervisorLength = 0;
            RingBenchLength = 0;
            PicoHostLength = 0;
            NvmeDriverLength = 0;
            GuestElfLength = 0;
            GuestPeLength = 0;
            AbiFuzzerLength = 0;
            ChaosInspectorLength = 0;
            AbiClientV1Length = 0;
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

            fixed (SipBootBlob64KiB* supBlob = &SupervisorBlob)
            {
                SupervisorLength = ReadFileIntoBuffer(rootDir, "\\EFI\\BASALT\\SUPERVISOR.EXE", supBlob->Bytes, MaxSipBytes);
            }
            fixed (SipBootBlob64KiB* benchBlob = &RingBenchBlob)
            {
                RingBenchLength = ReadFileIntoBuffer(rootDir, "\\EFI\\BASALT\\RINGBENCH.EXE", benchBlob->Bytes, MaxSipBytes);
            }
            fixed (SipBootBlob64KiB* picoBlob = &PicoHostBlob)
            {
                PicoHostLength = ReadFileIntoBuffer(rootDir, "\\EFI\\BASALT\\PICOHOST.EXE", picoBlob->Bytes, MaxSipBytes);
            }
            fixed (SipBootBlob64KiB* nvmeBlob = &NvmeDriverBlob)
            {
                NvmeDriverLength = ReadFileIntoBuffer(rootDir, "\\EFI\\BASALT\\NVME.EXE", nvmeBlob->Bytes, MaxSipBytes);
            }
            fixed (SipBootBlob64KiB* elfBlob = &GuestElfBlob)
            {
                GuestElfLength = ReadFileIntoBuffer(rootDir, "\\EFI\\BASALT\\GUESTELF.ELF", elfBlob->Bytes, MaxSipBytes);
            }
            fixed (SipBootBlob64KiB* peBlob = &GuestPeBlob)
            {
                GuestPeLength = ReadFileIntoBuffer(rootDir, "\\EFI\\BASALT\\GUESTPE.EXE", peBlob->Bytes, MaxSipBytes);
            }
            fixed (SipBootBlob64KiB* fuzzBlob = &AbiFuzzerBlob)
            {
                AbiFuzzerLength = ReadFileIntoBuffer(rootDir, "\\EFI\\BASALT\\ABIFUZZ.EXE", fuzzBlob->Bytes, MaxSipBytes);
            }
            fixed (SipBootBlob64KiB* chaosBlob = &ChaosInspectorBlob)
            {
                ChaosInspectorLength = ReadFileIntoBuffer(rootDir, "\\EFI\\BASALT\\CHAOS.EXE", chaosBlob->Bytes, MaxSipBytes);
            }
            fixed (SipBootBlob64KiB* abiV1Blob = &AbiClientV1Blob)
            {
                AbiClientV1Length = ReadFileIntoBuffer(rootDir, "\\EFI\\BASALT\\ABIV1.EXE", abiV1Blob->Bytes, MaxSipBytes);
            }

            rootDir->Close(rootDir);
        }

        /// <summary>Reads an entire file from <paramref name="rootDir"/> into <paramref name="dst"/> up to <paramref name="maxBytes"/>.</summary>
        /// <param name="rootDir">Open root directory handle on the UEFI FAT32 volume.</param>
        /// <param name="path">Backslash-delimited UEFI file path.</param>
        /// <param name="dst">Destination byte buffer pointer.</param>
        /// <param name="maxBytes">Capacity of <paramref name="dst"/> in bytes.</param>
        /// <returns>Total bytes read, or 0 if the file could not be opened or exceeded capacity.</returns>
        private static nuint ReadFileIntoBuffer(EfiFileProtocol* rootDir, string path, byte* dst, nuint maxBytes)
        {
            EfiFileProtocol* file = null;
            ulong status;
            fixed (char* pathPtr = path)
            {
                status = rootDir->Open(rootDir, &file, pathPtr, EfiFileModeRead, 0);
            }
            if (status != 0 || file == null)
            {
                return 0;
            }

            nuint totalRead = 0;
            while (totalRead < maxBytes)
            {
                nuint chunk = maxBytes - totalRead;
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

            if (totalRead == maxBytes)
            {
                byte extra = 0;
                nuint probe = 1;
                if (file->Read(file, &probe, &extra) == 0 && probe > 0)
                {
                    totalRead = 0;
                }
            }

            file->Close(file);
            return totalRead;
        }
    }
}
