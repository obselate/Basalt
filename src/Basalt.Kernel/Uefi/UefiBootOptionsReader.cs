namespace Basalt.Kernel.Uefi
{
    /// <summary>Reads runtime boot options from ESP \EFI\BASALT\BOOT.CFG and UEFI LoadOptions prior to ExitBootServices.</summary>
    internal static unsafe class UefiBootOptionsReader
    {
        /// <summary>UEFI file open mode flag for read-only access.</summary>
        private const ulong EfiFileModeRead = 0x0000000000000001UL;

        /// <summary>Reads boot configuration from the loaded image volume and UEFI LoadOptions.</summary>
        /// <param name="imageHandle">The UEFI image handle passed to EfiMain.</param>
        /// <param name="systemTable">The UEFI system table passed to EfiMain.</param>
        /// <returns>The resolved <see cref="BootConfig"/> with LoadOptions taking precedence over BOOT.CFG.</returns>
        internal static BootConfig Read(void* imageHandle, EfiSystemTable* systemTable)
        {
            BootConfig config = BootOptions.CreateDefault();
            if (imageHandle == null || systemTable == null || systemTable->BootServices == null)
            {
                return config;
            }

            EfiGuid loadedGuid = EfiGuids.LoadedImageProtocol;
            void* loadedPtr = null;
            ulong status = systemTable->BootServices->HandleProtocol(imageHandle, &loadedGuid, &loadedPtr);
            if (status != 0 || loadedPtr == null)
            {
                return config;
            }

            EfiLoadedImageProtocol* loadedImage = (EfiLoadedImageProtocol*)loadedPtr;
            if (loadedImage->DeviceHandle != null)
            {
                TryReadBootCfgFile(loadedImage->DeviceHandle, systemTable->BootServices, ref config);
            }

            if (loadedImage->LoadOptions != null && loadedImage->LoadOptionsSize >= 2)
            {
                int charCount = (int)(loadedImage->LoadOptionsSize / 2u);
                BootOptions.ParseUtf16((char*)loadedImage->LoadOptions, charCount, BootConfigSource.LoadOptions, ref config);
            }

            return config;
        }

        /// <summary>Attempts to read and parse \EFI\BASALT\BOOT.CFG from the boot volume.</summary>
        /// <param name="deviceHandle">Device handle owning the boot volume.</param>
        /// <param name="bootServices">UEFI boot services pointer.</param>
        /// <param name="config">Configuration structure updated if the file exists and parses cleanly.</param>
        private static void TryReadBootCfgFile(void* deviceHandle, EfiBootServices* bootServices, ref BootConfig config)
        {
            EfiGuid sfsGuid = EfiGuids.SimpleFileSystemProtocol;
            void* sfsPtr = null;
            if (bootServices->HandleProtocol(deviceHandle, &sfsGuid, &sfsPtr) != 0 || sfsPtr == null)
            {
                return;
            }

            EfiSimpleFileSystemProtocol* sfs = (EfiSimpleFileSystemProtocol*)sfsPtr;
            EfiFileProtocol* rootDir = null;
            if (sfs->OpenVolume(sfs, &rootDir) != 0 || rootDir == null)
            {
                return;
            }

            EfiFileProtocol* cfgFile = null;
            string cfgPath = "\\EFI\\BASALT\\BOOT.CFG";
            ulong openStatus;
            fixed (char* pathPtr = cfgPath)
            {
                openStatus = rootDir->Open(rootDir, &cfgFile, pathPtr, EfiFileModeRead, 0);
            }

            if (openStatus == 0 && cfgFile != null)
            {
                byte* buffer = stackalloc byte[512];
                nuint readSize = 512;
                if (cfgFile->Read(cfgFile, &readSize, buffer) == 0 && readSize > 0)
                {
                    BootOptions.ParseAscii(buffer, (int)readSize, BootConfigSource.BootCfgFile, ref config);
                }
                cfgFile->Close(cfgFile);
            }

            rootDir->Close(rootDir);
        }
    }
}
