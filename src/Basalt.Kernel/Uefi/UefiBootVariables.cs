using Basalt.Kernel.Arch;
using Basalt.Kernel.Audit;

namespace Basalt.Kernel.Uefi
{
    /// <summary>Queries UEFI Secure Boot NVRAM state, applies pending installer Boot#### requests, and flushes prior flight-recorder logs strictly before ExitBootServices.</summary>
    internal static unsafe class UefiBootVariables
    {
        /// <summary>UEFI file open mode permitting read and write access for request consumption.</summary>
        private const ulong EfiFileModeReadWrite = 0x0000000000000003UL;

        /// <summary>UEFI file open mode creating or overwriting a file for flight-recorder log persistence.</summary>
        private const ulong EfiFileModeReadWriteCreate = 0x8000000000000003UL;

        /// <summary>UEFI non-volatile boot-service and runtime variable attributes.</summary>
        private const uint EfiVarAttrNvBsRt = 0x00000007u;

        /// <summary>UEFI memory type used for temporary pool allocations prior to ExitBootServices.</summary>
        private const uint EfiLoaderData = 2u;

        /// <summary>UEFI status code indicating a variable buffer was too small.</summary>
        private const ulong EfiBufferTooSmall = 0x8000000000000005UL;

        /// <summary>UEFI status code indicating a requested variable does not exist.</summary>
        private const ulong EfiNotFound = 0x800000000000000EUL;

        /// <summary>Magic signature validating an 80-byte installer NVRAM.REQ payload ("BASALTNV").</summary>
        private const ulong NvramReqMagic = 0x564E_544C_4153_4142UL;

        /// <summary>Non-zero when UEFI firmware reports SecureBoot equal to 1.</summary>
        internal static byte SecureBootActive;

        /// <summary>Non-zero when UEFI firmware reports SetupMode equal to 1.</summary>
        internal static byte SetupModeActive;

        /// <summary>Non-zero when a pending installer NVRAM.REQ entry was committed to Boot#### and BootOrder.</summary>
        internal static byte NvramBootRegistered;

        /// <summary>Reads only UEFI SecureBoot and SetupMode variables without modifying NVRAM or the ESP.</summary>
        /// <param name="systemTable">UEFI system table passed to EfiMain.</param>
        internal static void ReadSecureBootState(EfiSystemTable* systemTable)
        {
            SecureBootActive = 0;
            SetupModeActive = 0;
            if (systemTable == null || systemTable->RuntimeServices == null || systemTable->RuntimeServices->GetVariable == null)
            {
                return;
            }
            EfiRuntimeServices* rt = systemTable->RuntimeServices;
            EfiGuid globalGuid = EfiGuids.GlobalVariable;
            byte sbVal = 0;
            uint attr = 0;
            nuint sz = 1;
            fixed (char* sbName = "SecureBoot")
            {
                if (rt->GetVariable(sbName, &globalGuid, &attr, &sz, &sbVal) == 0 && sz == 1)
                {
                    SecureBootActive = sbVal != 0 ? (byte)1 : (byte)0;
                }
            }
            byte smVal = 0;
            sz = 1;
            fixed (char* smName = "SetupMode")
            {
                if (rt->GetVariable(smName, &globalGuid, &attr, &sz, &smVal) == 0 && sz == 1)
                {
                    SetupModeActive = smVal != 0 ? (byte)1 : (byte)0;
                }
            }
        }

        /// <summary>Reads UEFI SecureBoot and SetupMode state, flushes any prior BasaltFlightRec variable to \EFI\BASALT\LASTBOOT.LOG, and consumes \EFI\BASALT\NVRAM.REQ before ExitBootServices unless read-only mode is active.</summary>
        /// <param name="imageHandle">UEFI image handle passed to EfiMain.</param>
        /// <param name="systemTable">UEFI system table passed to EfiMain.</param>
        /// <param name="readOnlyMode">True when profile=hwcheck read-only hardware compatibility mode forbids any ESP or NVRAM writes.</param>
        internal static void ProcessPreExitBootServices(void* imageHandle, EfiSystemTable* systemTable, bool readOnlyMode)
        {
            NvramBootRegistered = 0;
            ReadSecureBootState(systemTable);
            if (systemTable == null || systemTable->RuntimeServices == null)
            {
                return;
            }
            EfiRuntimeServices* rt = systemTable->RuntimeServices;
            if (!readOnlyMode && imageHandle != null && systemTable->BootServices != null && rt->SetVariable != null)
            {
                TryFlushPriorFlightRecorderVariable(imageHandle, systemTable, rt);
                TryApplyPendingNvramRequest(imageHandle, systemTable, rt);
            }
        }

        /// <summary>Writes the finalized 4 KB BFLT0001 flight recorder directly to \EFI\BASALT\LASTBOOT.LOG on a pre-ExitBootServices failure unless read-only mode is active.</summary>
        /// <param name="imageHandle">UEFI image handle passed to EfiMain.</param>
        /// <param name="systemTable">UEFI system table passed to EfiMain.</param>
        /// <param name="readOnlyMode">True to suppress ESP writes in read-only compatibility mode.</param>
        /// <param name="stageLabel">Short uppercase failure stage label.</param>
        /// <param name="statusWord">Primary diagnostic status word.</param>
        internal static void WritePreExitBootFlightLog(
            void* imageHandle,
            EfiSystemTable* systemTable,
            bool readOnlyMode,
            string stageLabel,
            ulong statusWord)
        {
            if (readOnlyMode || imageHandle == null || systemTable == null || systemTable->BootServices == null)
            {
                return;
            }
            byte* snapshot = FlightRecorder.FinalizeSnapshot(stageLabel, statusWord);
            TryWriteEspFile(imageHandle, systemTable, "\\EFI\\BASALT\\LASTBOOT.LOG", snapshot, 4096);
        }

        /// <summary>Flushes a saved BasaltFlightRec UEFI NV variable into \EFI\BASALT\LASTBOOT.LOG and clears the variable.</summary>
        /// <param name="imageHandle">UEFI image handle passed to EfiMain.</param>
        /// <param name="systemTable">UEFI system table passed to EfiMain.</param>
        /// <param name="rt">Active UEFI Runtime Services table.</param>
        private static void TryFlushPriorFlightRecorderVariable(void* imageHandle, EfiSystemTable* systemTable, EfiRuntimeServices* rt)
        {
            EfiGuid vendorGuid = EfiGuids.BasaltVendor;
            byte* buf = stackalloc byte[4096];
            uint attr = 0;
            nuint sz = 4096;
            fixed (char* varName = "BasaltFlightRec")
            {
                if (rt->GetVariable(varName, &vendorGuid, &attr, &sz, buf) != 0 || sz == 0 || sz > 4096)
                {
                    return;
                }
                if (TryWriteEspFile(imageHandle, systemTable, "\\EFI\\BASALT\\LASTBOOT.LOG", buf, sz))
                {
                    rt->SetVariable(varName, &vendorGuid, 0u, 0, null);
                }
            }
        }

        /// <summary>Writes raw bytes to a file path on the boot ESP using UEFI SimpleFileSystemProtocol prior to ExitBootServices.</summary>
        /// <param name="imageHandle">UEFI image handle passed to EfiMain.</param>
        /// <param name="systemTable">UEFI system table passed to EfiMain.</param>
        /// <param name="espPath">Backslash-delimited ESP file path.</param>
        /// <param name="data">Pointer to bytes to write.</param>
        /// <param name="byteLen">Exact byte length to write.</param>
        /// <returns>True when the file was created and written cleanly.</returns>
        private static bool TryWriteEspFile(void* imageHandle, EfiSystemTable* systemTable, string espPath, byte* data, nuint byteLen)
        {
            if (data == null || byteLen == 0)
            {
                return false;
            }
            EfiGuid loadedGuid = EfiGuids.LoadedImageProtocol;
            void* loadedPtr = null;
            if (systemTable->BootServices->HandleProtocol(imageHandle, &loadedGuid, &loadedPtr) != 0 || loadedPtr == null)
            {
                return false;
            }
            EfiLoadedImageProtocol* li = (EfiLoadedImageProtocol*)loadedPtr;
            if (li->DeviceHandle == null)
            {
                return false;
            }
            EfiGuid sfsGuid = EfiGuids.SimpleFileSystemProtocol;
            void* sfsPtr = null;
            if (systemTable->BootServices->HandleProtocol(li->DeviceHandle, &sfsGuid, &sfsPtr) != 0 || sfsPtr == null)
            {
                return false;
            }
            EfiSimpleFileSystemProtocol* sfs = (EfiSimpleFileSystemProtocol*)sfsPtr;
            EfiFileProtocol* rootDir = null;
            if (sfs->OpenVolume(sfs, &rootDir) != 0 || rootDir == null)
            {
                return false;
            }
            EfiFileProtocol* outFile = null;
            ulong openSt;
            fixed (char* p = espPath)
            {
                openSt = rootDir->Open(rootDir, &outFile, p, EfiFileModeReadWriteCreate, 0);
            }
            if (openSt != 0 || outFile == null || outFile->Write == null)
            {
                if (outFile != null)
                {
                    outFile->Close(outFile);
                }
                rootDir->Close(rootDir);
                return false;
            }
            nuint toWrite = byteLen;
            ulong writeSt = outFile->Write(outFile, &toWrite, data);
            outFile->Close(outFile);
            rootDir->Close(rootDir);
            return writeSt == 0 && toWrite == byteLen;
        }

        /// <summary>Reads and consumes \EFI\BASALT\NVRAM.REQ on the boot ESP to register Basalt OS in UEFI Boot#### and BootOrder.</summary>
        /// <param name="imageHandle">UEFI image handle passed to EfiMain.</param>
        /// <param name="systemTable">UEFI system table passed to EfiMain.</param>
        /// <param name="rt">Active UEFI Runtime Services table.</param>
        private static void TryApplyPendingNvramRequest(void* imageHandle, EfiSystemTable* systemTable, EfiRuntimeServices* rt)
        {
            EfiGuid loadedGuid = EfiGuids.LoadedImageProtocol;
            void* loadedPtr = null;
            if (systemTable->BootServices->HandleProtocol(imageHandle, &loadedGuid, &loadedPtr) != 0 || loadedPtr == null)
            {
                return;
            }

            EfiLoadedImageProtocol* li = (EfiLoadedImageProtocol*)loadedPtr;
            if (li->DeviceHandle == null)
            {
                return;
            }

            EfiGuid sfsGuid = EfiGuids.SimpleFileSystemProtocol;
            void* sfsPtr = null;
            if (systemTable->BootServices->HandleProtocol(li->DeviceHandle, &sfsGuid, &sfsPtr) != 0 || sfsPtr == null)
            {
                return;
            }

            EfiSimpleFileSystemProtocol* sfs = (EfiSimpleFileSystemProtocol*)sfsPtr;
            EfiFileProtocol* rootDir = null;
            if (sfs->OpenVolume(sfs, &rootDir) != 0 || rootDir == null)
            {
                return;
            }

            EfiFileProtocol* reqFile = null;
            ulong openSt;
            fixed (char* reqPath = "\\EFI\\BASALT\\NVRAM.REQ")
            {
                openSt = rootDir->Open(rootDir, &reqFile, reqPath, EfiFileModeReadWrite, 0);
            }
            if (openSt != 0 || reqFile == null)
            {
                rootDir->Close(rootDir);
                return;
            }

            byte* reqBuf = stackalloc byte[80];
            nuint reqLen = 80;
            ulong readSt = reqFile->Read(reqFile, &reqLen, reqBuf);
            reqFile->Close(reqFile);

            if (readSt != 0 || reqLen < 80 || *(ulong*)reqBuf != NvramReqMagic)
            {
                rootDir->Close(rootDir);
                return;
            }

            uint partNum = *(uint*)(reqBuf + 0x08);
            uint bootNum = *(uint*)(reqBuf + 0x0C) & 0xFFFFu;
            ulong startLba = *(ulong*)(reqBuf + 0x10);
            ulong sizeLbas = *(ulong*)(reqBuf + 0x18);
            byte* partGuid = reqBuf + 0x20;
            byte* pathAscii = reqBuf + 0x30;
            if (partNum == 0 || sizeLbas == 0)
            {
                rootDir->Close(rootDir);
                return;
            }
            if (bootNum == 0)
            {
                bootNum = 0x005Au;
            }

            char* bootVarName = stackalloc char[9];
            bootVarName[0] = 'B';
            bootVarName[1] = 'o';
            bootVarName[2] = 'o';
            bootVarName[3] = 't';
            bootVarName[4] = HexDigit((bootNum >> 12) & 0xFu);
            bootVarName[5] = HexDigit((bootNum >> 8) & 0xFu);
            bootVarName[6] = HexDigit((bootNum >> 4) & 0xFu);
            bootVarName[7] = HexDigit(bootNum & 0xFu);
            bootVarName[8] = '\0';

            char* filePathU16 = stackalloc char[36];
            int pathChars = 0;
            while (pathChars < 31 && pathAscii[pathChars] != 0)
            {
                filePathU16[pathChars] = (char)pathAscii[pathChars];
                pathChars++;
            }
            if (pathChars < 8)
            {
                string defPath = ArchHal.ExpectedPeMachine == 0xAA64u
                    ? "\\EFI\\BASALT\\BOOTAA64.EFI"
                    : "\\EFI\\BASALT\\BOOTX64.EFI";
                pathChars = defPath.Length;
                fixed (char* dp = defPath)
                {
                    for (int i = 0; i < pathChars; i++)
                    {
                        filePathU16[i] = dp[i];
                    }
                }
            }
            filePathU16[pathChars] = '\0';

            int fileNodeBytes = 4 + ((pathChars + 1) * 2);
            int dpBytes = 42 + fileNodeBytes + 4;
            int descBytes = 20;
            int totalOptBytes = 6 + descBytes + dpBytes;
            byte* optBuf = stackalloc byte[256];
            for (int i = 0; i < 256; i++)
            {
                optBuf[i] = 0;
            }

            *(uint*)(optBuf + 0) = 1u;
            *(ushort*)(optBuf + 4) = (ushort)dpBytes;
            string label = "Basalt OS";
            fixed (char* lbl = label)
            {
                for (int i = 0; i < label.Length; i++)
                {
                    *(ushort*)(optBuf + 6 + (i * 2)) = lbl[i];
                }
            }

            int pos = 6 + descBytes;
            optBuf[pos + 0] = 0x04;
            optBuf[pos + 1] = 0x01;
            *(ushort*)(optBuf + pos + 2) = 42;
            *(uint*)(optBuf + pos + 4) = partNum;
            *(ulong*)(optBuf + pos + 8) = startLba;
            *(ulong*)(optBuf + pos + 16) = sizeLbas;
            for (int i = 0; i < 16; i++)
            {
                optBuf[pos + 24 + i] = partGuid[i];
            }
            optBuf[pos + 40] = 0x02;
            optBuf[pos + 41] = 0x02;
            pos += 42;

            optBuf[pos + 0] = 0x04;
            optBuf[pos + 1] = 0x04;
            *(ushort*)(optBuf + pos + 2) = (ushort)fileNodeBytes;
            for (int i = 0; i <= pathChars; i++)
            {
                *(ushort*)(optBuf + pos + 4 + (i * 2)) = filePathU16[i];
            }
            pos += fileNodeBytes;

            optBuf[pos + 0] = 0x7F;
            optBuf[pos + 1] = 0xFF;
            *(ushort*)(optBuf + pos + 2) = 4;

            EfiGuid globalGuid = EfiGuids.GlobalVariable;
            if (rt->SetVariable(bootVarName, &globalGuid, EfiVarAttrNvBsRt, (nuint)totalOptBytes, optBuf) != 0)
            {
                rootDir->Close(rootDir);
                return;
            }

            EfiBootServices* bs = systemTable->BootServices;
            fixed (char* ordName = "BootOrder")
            {
                uint ordAttr = 0;
                nuint ordBytes = 0;
                ulong probeSt = rt->GetVariable(ordName, &globalGuid, &ordAttr, &ordBytes, null);
                if (probeSt == EfiNotFound)
                {
                    ushort singleEntry = (ushort)bootNum;
                    if (rt->SetVariable(ordName, &globalGuid, EfiVarAttrNvBsRt, 2, &singleEntry) == 0)
                    {
                        NvramBootRegistered = 1;
                    }
                }
                else if (probeSt == EfiBufferTooSmall && ordBytes > 0 && (ordBytes & 1u) == 0 && bs->AllocatePool != null && bs->FreePool != null)
                {
                    void* curPool = null;
                    void* newPool = null;
                    nuint newCapBytes = ordBytes + 2;
                    if (newCapBytes > ordBytes &&
                        bs->AllocatePool(EfiLoaderData, ordBytes, &curPool) == 0 && curPool != null &&
                        bs->AllocatePool(EfiLoaderData, newCapBytes, &newPool) == 0 && newPool != null)
                    {
                        nuint actualBytes = ordBytes;
                        if (rt->GetVariable(ordName, &globalGuid, &ordAttr, &actualBytes, curPool) == 0 && (actualBytes & 1u) == 0)
                        {
                            ushort* curOrder = (ushort*)curPool;
                            ushort* newOrder = (ushort*)newPool;
                            nuint ordCount = actualBytes / 2u;
                            nuint newCount = 0;
                            newOrder[newCount++] = (ushort)bootNum;
                            for (nuint i = 0; i < ordCount; i++)
                            {
                                if (curOrder[i] != (ushort)bootNum)
                                {
                                    newOrder[newCount++] = curOrder[i];
                                }
                            }
                            if (rt->SetVariable(ordName, &globalGuid, EfiVarAttrNvBsRt, newCount * 2u, newOrder) == 0)
                            {
                                NvramBootRegistered = 1;
                            }
                        }
                    }
                    if (curPool != null)
                    {
                        bs->FreePool(curPool);
                    }
                    if (newPool != null)
                    {
                        bs->FreePool(newPool);
                    }
                }
            }

            if (NvramBootRegistered != 0)
            {
                EfiFileProtocol* delFile = null;
                fixed (char* reqPath = "\\EFI\\BASALT\\NVRAM.REQ")
                {
                    if (rootDir->Open(rootDir, &delFile, reqPath, EfiFileModeReadWrite, 0) == 0 && delFile != null)
                    {
                        if (delFile->Delete != null)
                        {
                            delFile->Delete(delFile);
                        }
                        else
                        {
                            delFile->Close(delFile);
                        }
                    }
                }
            }
            rootDir->Close(rootDir);
        }

        /// <summary>Converts a 4-bit nibble into an uppercase hexadecimal UTF-16 character.</summary>
        /// <param name="nibble">Value in range 0..15.</param>
        /// <returns>Uppercase ASCII hex digit.</returns>
        private static char HexDigit(uint nibble)
        {
            return (char)(nibble < 10u ? ('0' + nibble) : ('A' + (nibble - 10u)));
        }
    }
}
