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

        /// <summary>4 KB-aligned physical address below 4 GB holding the staged file bytes.</summary>
        internal ulong PhysicalAddress;

        /// <summary>Exact valid file byte length.</summary>
        internal nuint ByteLength;
    }

    /// <summary>Dynamically enumerates and stages Ring-3 G# SIPs and foreign guests from \EFI\BASALT\ into EfiLoaderData pages prior to ExitBootServices.</summary>
    internal static unsafe class UefiSipImageReader
    {
        /// <summary>UEFI file open mode flag for read-only access.</summary>
        private const ulong EfiFileModeRead = 0x0000000000000001UL;

        /// <summary>UEFI file open mode creating or overwriting a file for slot state persistence.</summary>
        private const ulong EfiFileModeReadWriteCreate = 0x8000000000000003UL;

        /// <summary>UEFI non-volatile attribute bit omitted for volatile boot-services-only handoff variables.</summary>
        private const uint EfiVarAttrBsOnly = 0x00000002u;

        /// <summary>UEFI EFI_FILE_INFO attribute bit indicating a directory entry.</summary>
        private const ulong EfiFileDirectory = 0x0000000000000010UL;

        /// <summary>UEFI AllocatePages mode requesting pages at or below the supplied physical address ceiling.</summary>
        private const uint AllocateMaxAddress = 1u;

        /// <summary>UEFI memory type preserved across ExitBootServices as non-conventional loader data.</summary>
        private const uint EfiLoaderData = 2u;

        /// <summary>UEFI status code indicating the caller-supplied directory entry buffer was too small.</summary>
        private const ulong EfiBufferTooSmall = 0x8000000000000005UL;

        /// <summary>Maximum byte size supported per staged binary (32 MB).</summary>
        internal const nuint MaxSipBytes = 32u * 1024u * 1024u;

        /// <summary>Physical address of the dynamically allocated <see cref="StagedBootImage"/> descriptor array.</summary>
        private static ulong _tablePhys;

        /// <summary>Number of 4 KB pages backing <see cref="_tablePhys"/>.</summary>
        private static ulong _tablePages;

        /// <summary>Current descriptor capacity of <see cref="_tablePhys"/>.</summary>
        private static uint _tableCapacity;

        /// <summary>Count of binaries currently staged in the dynamic descriptor table.</summary>
        internal static uint StagedCount;

        /// <summary>Active boot directory slot (0 for primary \EFI\BASALT, 1 for fallback \EFI\BASALT.PREV, 2 for trial/promoting \EFI\BASALT.NEXT).</summary>
        internal static byte ActiveBootSlot;

        /// <summary>Last observed durable <see cref="BootSlotLifecycleState"/> value from `\EFI\BOOT\BASALT.SLOT`.</summary>
        internal static byte SlotLifecycleState;

        /// <summary>Last computed <see cref="BootSlotAction"/> code recorded during pre-execution slot selection.</summary>
        internal static byte SlotActionCode;

        /// <summary>Last observed monotonic slot state sequence number.</summary>
        internal static ulong SlotSequence;

        /// <summary>4 KB-aligned physical address below 4 GB holding the staged kernel EFI binary for Ring-3 installer handoff.</summary>
        internal static ulong StagedKernelPhys;

        /// <summary>Exact file byte length of the staged kernel EFI binary.</summary>
        internal static nuint StagedKernelBytes;

        /// <summary>4 KB-aligned physical address below 4 GB holding the active slot's raw `BOOT.CFG` bytes.</summary>
        internal static ulong StagedBootCfgPhys;

        /// <summary>Exact byte length of the active slot's raw `BOOT.CFG` file.</summary>
        internal static nuint StagedBootCfgBytes;

        /// <summary>Number of 4 KB pages backing <see cref="StagedBootCfgPhys"/>.</summary>
        private static ulong _stagedBootCfgPages;

        /// <summary>Number of 4 KB pages backing <see cref="StagedKernelPhys"/>.</summary>
        private static ulong _stagedKernelPages;

        /// <summary>True when strict pre-execution Base OS boot-set authentication was enforced.</summary>
        internal static bool BootSetStrictAuth;

        /// <summary>Authentication result recorded for the primary `\EFI\BASALT` slot.</summary>
        internal static BootSetAuthResult PrimaryAuthError;

        /// <summary>Authentication result recorded for the recovery `\EFI\BASALT.PREV` slot when consulted.</summary>
        internal static BootSetAuthResult RecoveryAuthError;

        /// <summary>Returns a readable pointer to the staged kernel EFI binary in the active address space, or null if absent.</summary>
        /// <returns>Pointer to staged kernel EFI bytes, or null.</returns>
        internal static byte* GetKernelImagePtr()
        {
            return StagedKernelBytes > 0 ? ResolveDataPtr(StagedKernelPhys) : null;
        }

        /// <summary>Returns a readable pointer to the active slot's raw `BOOT.CFG` bytes in the active address space, or null if absent.</summary>
        /// <returns>Pointer to staged `BOOT.CFG` bytes, or null.</returns>
        internal static byte* GetBootCfgPtr()
        {
            return StagedBootCfgBytes > 0 ? ResolveDataPtr(StagedBootCfgPhys) : null;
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
        /// <param name="physAddr">Physical address below 4 GB returned by UEFI AllocatePages.</param>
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

        /// <summary>Enumerates and authenticates the complete primary `\EFI\BASALT` boot set (falling back to authenticated `\EFI\BASALT.PREV` if primary fails) before ExitBootServices.</summary>
        /// <param name="imageHandle">UEFI image handle passed to EfiMain.</param>
        /// <param name="systemTable">UEFI system table passed to EfiMain.</param>
        /// <param name="secureBootActive">True when UEFI firmware reports SecureBoot enabled.</param>
        /// <param name="resolvedConfig">Receives the effective boot configuration from the authenticated slot.</param>
        /// <returns>True when a slot passed all required checks and is staged for execution.</returns>
        internal static bool StageAndAuthenticateBootSet(
            void* imageHandle,
            EfiSystemTable* systemTable,
            bool secureBootActive,
            out BootConfig resolvedConfig)
        {
            resolvedConfig = BootOptions.CreateDefault();
            StagedCount = 0;
            ActiveBootSlot = 0;
            SlotLifecycleState = 0;
            SlotActionCode = 0;
            SlotSequence = 0UL;
            StagedKernelPhys = 0UL;
            StagedKernelBytes = 0;
            _stagedKernelPages = 0UL;
            StagedBootCfgPhys = 0UL;
            StagedBootCfgBytes = 0;
            _stagedBootCfgPages = 0UL;
            BootSetStrictAuth = false;
            PrimaryAuthError = BootSetAuthResult.MissingBootCfg;
            RecoveryAuthError = BootSetAuthResult.Ok;
            _tablePhys = 0UL;
            _tablePages = 0UL;
            _tableCapacity = 0u;
            if (imageHandle == null || systemTable == null || systemTable->BootServices == null)
            {
                return false;
            }

            EfiGuid loadedGuid = EfiGuids.LoadedImageProtocol;
            void* loadedPtr = null;
            if (systemTable->BootServices->HandleProtocol(imageHandle, &loadedGuid, &loadedPtr) != 0 || loadedPtr == null)
            {
                return false;
            }

            EfiLoadedImageProtocol* loadedImage = (EfiLoadedImageProtocol*)loadedPtr;
            if (loadedImage->DeviceHandle == null)
            {
                return false;
            }

            BootConfig loadOptsCfg = BootOptions.CreateDefault();
            bool hasLoadOptions = false;
            if (loadedImage->LoadOptions != null && loadedImage->LoadOptionsSize >= 2)
            {
                int charCount = (int)(loadedImage->LoadOptionsSize / 2u);
                hasLoadOptions = BootOptions.ParseUtf16((char*)loadedImage->LoadOptions, charCount, BootConfigSource.LoadOptions, ref loadOptsCfg);
            }

            EfiGuid sfsGuid = EfiGuids.SimpleFileSystemProtocol;
            void* sfsPtr = null;
            if (systemTable->BootServices->HandleProtocol(loadedImage->DeviceHandle, &sfsGuid, &sfsPtr) != 0 || sfsPtr == null)
            {
                return false;
            }

            EfiSimpleFileSystemProtocol* sfs = (EfiSimpleFileSystemProtocol*)sfsPtr;
            EfiFileProtocol* rootDir = null;
            if (sfs->OpenVolume(sfs, &rootDir) != 0 || rootDir == null)
            {
                return false;
            }

            BasaltSlotRecord slotRec = default;
            bool hasSlotFile = TryReadSlotStateFile(rootDir, out slotRec);
            if (hasSlotFile)
            {
                SlotLifecycleState = (byte)slotRec.State;
                SlotSequence = slotRec.Sequence;
            }

            bool hasMatchingHandoff = false;
            if (systemTable->RuntimeServices != null && systemTable->RuntimeServices->GetVariable != null)
            {
                hasMatchingHandoff = ConsumeTrialHandoffVariable(systemTable->RuntimeServices, hasSlotFile ? slotRec.Sequence : 0UL);
            }

            BasaltSlotState.EvaluateBootAction(
                hasSlotFile,
                in slotRec,
                hasMatchingHandoff,
                out BootSlotAction slotAction,
                out BasaltSlotRecord nextSlotRec);
            SlotActionCode = (byte)slotAction;

            if (slotAction == BootSlotAction.BootNextSlotDirectly)
            {
                bool nextDirectOk = TryStageAndVerifySlot(
                    rootDir,
                    "\\EFI\\BASALT.NEXT",
                    allowBootDirKernelFallback: false,
                    secureBootActive,
                    hasLoadOptions,
                    in loadOptsCfg,
                    systemTable->BootServices,
                    out BootConfig nextCfg,
                    out bool nextStrict,
                    out BootSetAuthResult nextErr);
                PrimaryAuthError = nextErr;
                if (nextDirectOk)
                {
                    ActiveBootSlot = 2;
                    SlotLifecycleState = (byte)slotRec.State;
                    SlotSequence = slotRec.Sequence;
                    BootSetStrictAuth = nextStrict;
                    resolvedConfig = nextCfg;
                    rootDir->Close(rootDir);
                    return true;
                }
                ReleaseSlotResourcesBeforeExitBootServices(systemTable->BootServices);
                BasaltSlotRecord rbRec = BasaltSlotState.CreateRolledBackRecord(in slotRec);
                _ = TryWriteSlotStateFile(rootDir, in rbRec);
                SlotLifecycleState = (byte)rbRec.State;
                SlotSequence = rbRec.Sequence;
                SlotActionCode = (byte)BootSlotAction.RollbackFailedTrial;
            }
            else if (slotAction == BootSlotAction.ChainloadNextAsTrial || slotAction == BootSlotAction.ChainloadNextForPromotion)
            {
                bool nextAuthOk = TryStageAndVerifySlot(
                    rootDir,
                    "\\EFI\\BASALT.NEXT",
                    allowBootDirKernelFallback: false,
                    secureBootActive,
                    hasLoadOptions,
                    in loadOptsCfg,
                    systemTable->BootServices,
                    out _,
                    out _,
                    out BootSetAuthResult nextErr);
                PrimaryAuthError = nextErr;
                if (nextAuthOk &&
                    TryWriteSlotStateFile(rootDir, in nextSlotRec) &&
                    TryChainloadNextKernel(
                        imageHandle,
                        loadedImage,
                        systemTable,
                        sfs,
                        ref rootDir,
                        nextSlotRec.Sequence,
                        GetKernelImagePtr(),
                        StagedKernelBytes))
                {
                    return false;
                }
                ReleaseSlotResourcesBeforeExitBootServices(systemTable->BootServices);
                if (systemTable->RuntimeServices != null && systemTable->RuntimeServices->SetVariable != null)
                {
                    DeleteTrialHandoffVariable(systemTable->RuntimeServices);
                }
                if (rootDir == null)
                {
                    EfiFileProtocol* reopened = null;
                    if (sfs->OpenVolume(sfs, &reopened) == 0 && reopened != null)
                    {
                        rootDir = reopened;
                    }
                }
                BasaltSlotRecord rbRec = BasaltSlotState.CreateRolledBackRecord(in slotRec);
                if (rootDir != null)
                {
                    _ = TryWriteSlotStateFile(rootDir, in rbRec);
                }
                SlotLifecycleState = (byte)rbRec.State;
                SlotSequence = rbRec.Sequence;
                SlotActionCode = (byte)BootSlotAction.RollbackFailedTrial;
                if (rootDir == null)
                {
                    return false;
                }
            }
            else if (slotAction == BootSlotAction.RollbackFailedTrial)
            {
                _ = TryWriteSlotStateFile(rootDir, in nextSlotRec);
                SlotLifecycleState = (byte)nextSlotRec.State;
                SlotSequence = nextSlotRec.Sequence;
            }

            bool primaryOk = TryStageAndVerifySlot(
                rootDir,
                "\\EFI\\BASALT",
                allowBootDirKernelFallback: true,
                secureBootActive,
                hasLoadOptions,
                in loadOptsCfg,
                systemTable->BootServices,
                out BootConfig primaryCfg,
                out bool primaryStrict,
                out BootSetAuthResult primaryErr);
            PrimaryAuthError = primaryErr;
            if (primaryOk)
            {
                ActiveBootSlot = 0;
                BootSetStrictAuth = primaryStrict;
                resolvedConfig = primaryCfg;
                rootDir->Close(rootDir);
                return true;
            }

            ReleaseSlotResourcesBeforeExitBootServices(systemTable->BootServices);
            bool recoveryOk = TryStageAndVerifySlot(
                rootDir,
                "\\EFI\\BASALT.PREV",
                allowBootDirKernelFallback: false,
                secureBootActive,
                hasLoadOptions,
                in loadOptsCfg,
                systemTable->BootServices,
                out BootConfig recoveryCfg,
                out bool recoveryStrict,
                out BootSetAuthResult recoveryErr);
            RecoveryAuthError = recoveryErr;
            if (recoveryOk)
            {
                ActiveBootSlot = 1;
                BootSetStrictAuth = recoveryStrict;
                resolvedConfig = recoveryCfg;
                rootDir->Close(rootDir);
                return true;
            }

            ReleaseSlotResourcesBeforeExitBootServices(systemTable->BootServices);
            BootSetStrictAuth = primaryStrict || recoveryStrict;
            rootDir->Close(rootDir);
            return false;
        }

        /// <summary>Attempts to stage one boot slot directory, read its `BOOT.CFG`, stage its kernel, and verify the complete boot set when strict authentication applies.</summary>
        /// <param name="rootDir">Open UEFI ESP root directory handle.</param>
        /// <param name="slotDirPath">Slot directory path (`\EFI\BASALT`, `\EFI\BASALT.PREV`, or `\EFI\BASALT.NEXT`).</param>
        /// <param name="allowBootDirKernelFallback">True only for primary `\EFI\BASALT` to allow loading `\EFI\BOOT\BOOT{X64,AA64}.EFI` when absent from the slot.</param>
        /// <param name="secureBootActive">True when UEFI Secure Boot is enabled.</param>
        /// <param name="hasLoadOptions">True when UEFI LoadOptions supplied recognized boot options.</param>
        /// <param name="loadOptsCfg">Parsed UEFI LoadOptions configuration.</param>
        /// <param name="bootServices">Active UEFI Boot Services dispatch table.</param>
        /// <param name="slotCfg">Receives the resolved configuration for this slot.</param>
        /// <param name="strict">Receives true when strict Base OS manifest authentication applied.</param>
        /// <param name="authErr">Receives the authentication status code.</param>
        /// <returns>True when the slot is complete and authenticated.</returns>
        private static bool TryStageAndVerifySlot(
            EfiFileProtocol* rootDir,
            string slotDirPath,
            bool allowBootDirKernelFallback,
            bool secureBootActive,
            bool hasLoadOptions,
            in BootConfig loadOptsCfg,
            EfiBootServices* bootServices,
            out BootConfig slotCfg,
            out bool strict,
            out BootSetAuthResult authErr)
        {
            slotCfg = BootOptions.CreateDefault();
            strict = false;
            authErr = BootSetAuthResult.MissingBootCfg;

            if (!StageDirectoryIntoTable(rootDir, slotDirPath, bootServices))
            {
                authErr = BootSetAuthResult.IncompleteOrExtraSips;
                return false;
            }

            TryStageSlotBootCfg(rootDir, slotDirPath, bootServices);
            StageKernelForSlot(rootDir, slotDirPath, allowBootDirKernelFallback, bootServices);

            byte* cfgPtr = GetBootCfgPtr();
            int cfgLen = (int)StagedBootCfgBytes;

            strict = secureBootActive ||
                     BootTrustAnchor.RequireStrictBootSetAuth ||
                     BootSetAuthenticator.HasManifestMarker(cfgPtr, cfgLen) ||
                     IsBaseOnlySlot();
            if (!strict)
            {
                if (cfgPtr != null && cfgLen > 0)
                {
                    BootOptions.ParseAscii(cfgPtr, cfgLen, BootConfigSource.BootCfgFile, ref slotCfg);
                }
                if (hasLoadOptions)
                {
                    MergeLoadOptions(in loadOptsCfg, ref slotCfg);
                }
                if (GetLengthByTag(RootBootHandoff.ImageTagSupervisor) == 0 && slotCfg.RootImageTag == RootBootHandoff.ImageTagSupervisor)
                {
                    authErr = BootSetAuthResult.IncompleteOrExtraSips;
                    return false;
                }
                authErr = BootSetAuthResult.Ok;
                return true;
            }

            if (cfgPtr == null || cfgLen <= 0)
            {
                authErr = BootSetAuthResult.MissingBootCfg;
                return false;
            }
            if (!BootSetAuthenticator.TryGetSignedLength(cfgPtr, cfgLen, out int signedLen))
            {
                authErr = BootSetAuthResult.InvalidManifest;
                return false;
            }
            BootOptions.ParseAscii(cfgPtr, signedLen, BootConfigSource.BootCfgFile, ref slotCfg);

            bool loadOptsForbidden = hasLoadOptions && HasForbiddenLoadOptionsOverride(in slotCfg, in loadOptsCfg);
            if (StagedCount > BootSetAuthenticator.RequiredBaseSipCount)
            {
                authErr = BootSetAuthResult.IncompleteOrExtraSips;
                return false;
            }
            ulong* tags = stackalloc ulong[BootSetAuthenticator.RequiredBaseSipCount];
            byte** ptrs = stackalloc byte*[BootSetAuthenticator.RequiredBaseSipCount];
            nuint* lens = stackalloc nuint[BootSetAuthenticator.RequiredBaseSipCount];
            for (uint i = 0; i < StagedCount; i++)
            {
                StagedBootImage* slot = GetSlot(i);
                tags[i] = slot->NameTag;
                ptrs[i] = ResolveDataPtr(slot->PhysicalAddress);
                lens[i] = slot->ByteLength;
            }

            authErr = BootSetAuthenticator.VerifyBootSet(
                cfgPtr,
                cfgLen,
                in slotCfg,
                loadOptsForbidden,
                ArchHal.ExpectedPeMachine,
                GetKernelImagePtr(),
                StagedKernelBytes,
                StagedCount,
                tags,
                ptrs,
                lens);
            if (authErr != BootSetAuthResult.Ok)
            {
                return false;
            }
            if (hasLoadOptions)
            {
                slotCfg.Seed = loadOptsCfg.Seed != BootOptions.DefaultSeed ? loadOptsCfg.Seed : slotCfg.Seed;
                if (loadOptsCfg.ForceKpti != 0)
                {
                    slotCfg.ForceKpti = loadOptsCfg.ForceKpti;
                }
            }
            return true;
        }

        /// <summary>Checks whether every staged image in the current slot is a canonical Base OS SIP tag.</summary>
        /// <returns>True when the slot contains no verification harness or non-Base binaries.</returns>
        private static bool IsBaseOnlySlot()
        {
            if (StagedCount == 0)
            {
                return true;
            }
            for (uint i = 0; i < StagedCount; i++)
            {
                StagedBootImage* slot = GetSlot(i);
                if (slot == null || !BootSetAuthenticator.IsBaseSipTag(slot->NameTag))
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Checks whether UEFI LoadOptions attempts to change any security-sensitive boot policy field.</summary>
        /// <param name="signedCfg">Configuration parsed from the slot's signed `BOOT.CFG`.</param>
        /// <param name="loadOptsCfg">Configuration parsed from UEFI LoadOptions.</param>
        /// <returns>True when LoadOptions overrides `root`, `profile`, `auto_halt`, or `hwcompat`.</returns>
        private static bool HasForbiddenLoadOptionsOverride(in BootConfig signedCfg, in BootConfig loadOptsCfg)
        {
            if (loadOptsCfg.RootImageTag != signedCfg.RootImageTag)
            {
                return true;
            }
            if (loadOptsCfg.Profile != signedCfg.Profile)
            {
                return true;
            }
            if (loadOptsCfg.AutoHaltExplicit != 0 && loadOptsCfg.AutoHalt != signedCfg.AutoHalt)
            {
                return true;
            }
            if (loadOptsCfg.HardwareCompat != signedCfg.HardwareCompat)
            {
                return true;
            }
            return false;
        }

        /// <summary>Applies non-strict UEFI LoadOptions fields on top of a verification ESP configuration.</summary>
        /// <param name="loadOptsCfg">Parsed UEFI LoadOptions.</param>
        /// <param name="target">Configuration updated in place.</param>
        private static void MergeLoadOptions(in BootConfig loadOptsCfg, ref BootConfig target)
        {
            target = loadOptsCfg;
        }

        /// <summary>Reads `\EFI\BASALT\BOOT.CFG` or `\EFI\BASALT.PREV\BOOT.CFG` into one dedicated EfiLoaderData page.</summary>
        /// <param name="rootDir">Open UEFI ESP root directory handle.</param>
        /// <param name="slotDirPath">Candidate slot directory path.</param>
        /// <param name="bootServices">Active UEFI Boot Services dispatch table.</param>
        private static void TryStageSlotBootCfg(EfiFileProtocol* rootDir, string slotDirPath, EfiBootServices* bootServices)
        {
            EfiFileProtocol* slotDir = null;
            ulong openDirSt;
            fixed (char* dirPath = slotDirPath)
            {
                openDirSt = rootDir->Open(rootDir, &slotDir, dirPath, EfiFileModeRead, 0);
            }
            if (openDirSt != 0 || slotDir == null)
            {
                return;
            }

            EfiFileProtocol* cfgFile = null;
            ulong openCfgSt;
            fixed (char* cfgName = "BOOT.CFG")
            {
                openCfgSt = slotDir->Open(slotDir, &cfgFile, cfgName, EfiFileModeRead, 0);
            }
            if (openCfgSt == 0 && cfgFile != null)
            {
                ulong bufPages = 1UL;
                ulong allocPhys = 0x0000_0000_FFFF_F000UL;
                if (bootServices->AllocatePages(AllocateMaxAddress, EfiLoaderData, (nuint)bufPages, &allocPhys) == 0 && allocPhys != 0UL)
                {
                    nuint totalRead = 0;
                    bool readOk = true;
                    while (true)
                    {
                        nuint cap = (nuint)(bufPages * PhysicalAllocator.Page4K);
                        if (totalRead == cap)
                        {
                            ulong nextPages = bufPages * 2UL;
                            if (nextPages <= bufPages || nextPages > ((ulong)MaxSipBytes >> 12))
                            {
                                readOk = false;
                                break;
                            }
                            ulong nextPhys = 0x0000_0000_FFFF_F000UL;
                            if (bootServices->AllocatePages(AllocateMaxAddress, EfiLoaderData, (nuint)nextPages, &nextPhys) != 0 || nextPhys == 0UL)
                            {
                                readOk = false;
                                break;
                            }
                            byte* oldPtr = (byte*)allocPhys;
                            byte* newPtr = (byte*)nextPhys;
                            for (nuint i = 0; i < totalRead; i++)
                            {
                                newPtr[i] = oldPtr[i];
                            }
                            bootServices->FreePages(allocPhys, (nuint)bufPages);
                            allocPhys = nextPhys;
                            bufPages = nextPages;
                            cap = (nuint)(bufPages * PhysicalAllocator.Page4K);
                        }
                        nuint chunk = cap - totalRead;
                        if (cfgFile->Read(cfgFile, &chunk, ((byte*)allocPhys) + totalRead) != 0)
                        {
                            readOk = false;
                            break;
                        }
                        if (chunk == 0)
                        {
                            break;
                        }
                        totalRead += chunk;
                    }
                    if (readOk && totalRead > 0)
                    {
                        ulong usedPages = ((ulong)totalRead + 4095UL) >> 12;
                        if (usedPages < bufPages)
                        {
                            bootServices->FreePages(allocPhys + (usedPages << 12), (nuint)(bufPages - usedPages));
                            bufPages = usedPages;
                        }
                        StagedBootCfgPhys = allocPhys;
                        StagedBootCfgBytes = totalRead;
                        _stagedBootCfgPages = bufPages;
                    }
                    else
                    {
                        bootServices->FreePages(allocPhys, (nuint)bufPages);
                    }
                }
                cfgFile->Close(cfgFile);
            }
            slotDir->Close(slotDir);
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
            nuint infoCap = 1024;
            void* infoPool = null;
            byte* stackInfoBuf = stackalloc byte[1024];
            byte* infoBuf = stackInfoBuf;
            bool infoFromPool = false;
            while (EnsureTableCapacity(bootServices))
            {
                nuint infoSize = infoCap;
                ulong readSt = basaltDir->Read(basaltDir, &infoSize, infoBuf);
                if (readSt == EfiBufferTooSmall)
                {
                    if (bootServices->AllocatePool == null || bootServices->FreePool == null)
                    {
                        break;
                    }
                    nuint nextCap = infoSize > infoCap ? infoSize : (infoCap * 2u);
                    if (nextCap <= infoCap || nextCap > (16u * 1024u * 1024u))
                    {
                        break;
                    }
                    void* nextPool = null;
                    if (bootServices->AllocatePool(EfiLoaderData, nextCap, &nextPool) != 0 || nextPool == null)
                    {
                        break;
                    }
                    if (infoFromPool && infoPool != null)
                    {
                        bootServices->FreePool(infoPool);
                    }
                    infoPool = nextPool;
                    infoBuf = (byte*)nextPool;
                    infoCap = nextCap;
                    infoFromPool = true;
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
            if (infoFromPool && infoPool != null)
            {
                bootServices->FreePool(infoPool);
            }

            SortStagedImagesByTag();
            basaltDir->Close(basaltDir);
            return StagedCount > 0;
        }

        /// <summary>Frees all UEFI-allocated staging buffers (SIPs, kernel, and `BOOT.CFG`) prior to ExitBootServices when switching A/B boot slots or rejecting a slot.</summary>
        /// <param name="bootServices">Active UEFI Boot Services dispatch table.</param>
        private static void ReleaseSlotResourcesBeforeExitBootServices(EfiBootServices* bootServices)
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
            if (StagedKernelPhys != 0UL && _stagedKernelPages > 0UL)
            {
                bootServices->FreePages(StagedKernelPhys, (nuint)_stagedKernelPages);
            }
            StagedKernelPhys = 0UL;
            StagedKernelBytes = 0;
            _stagedKernelPages = 0UL;
            if (StagedBootCfgPhys != 0UL && _stagedBootCfgPages > 0UL)
            {
                bootServices->FreePages(StagedBootCfgPhys, (nuint)_stagedBootCfgPages);
            }
            StagedBootCfgPhys = 0UL;
            StagedBootCfgBytes = 0;
            _stagedBootCfgPages = 0UL;
        }

        /// <summary>Reads and validates the 512-byte `\EFI\BOOT\BASALT.SLOT` A/B lifecycle record.</summary>
        /// <param name="rootDir">Open UEFI ESP root directory handle.</param>
        /// <param name="record">Receives the parsed and CRC-validated slot record.</param>
        /// <returns>True when the slot state file existed and passed validation.</returns>
        private static bool TryReadSlotStateFile(EfiFileProtocol* rootDir, out BasaltSlotRecord record)
        {
            record = default;
            EfiFileProtocol* slotFile = null;
            ulong openSt;
            fixed (char* pathPtr = "\\EFI\\BOOT\\BASALT.SLOT")
            {
                openSt = rootDir->Open(rootDir, &slotFile, pathPtr, EfiFileModeRead, 0);
            }
            if (openSt != 0 || slotFile == null)
            {
                return false;
            }
            byte* buf = stackalloc byte[BasaltSlotState.SlotRecordBytes];
            nuint totalRead = 0;
            while (totalRead < BasaltSlotState.SlotRecordBytes)
            {
                nuint chunk = (nuint)(BasaltSlotState.SlotRecordBytes - (int)totalRead);
                if (slotFile->Read(slotFile, &chunk, buf + totalRead) != 0)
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
            slotFile->Close(slotFile);
            return BasaltSlotState.TryParse(buf, (int)totalRead, out record);
        }

        /// <summary>Writes and flushes a 512-byte CRC-32-protected `\EFI\BOOT\BASALT.SLOT` record prior to ExitBootServices.</summary>
        /// <param name="rootDir">Open UEFI ESP root directory handle.</param>
        /// <param name="record">Slot record to persist.</param>
        /// <returns>True when the file was written and flushed cleanly.</returns>
        private static bool TryWriteSlotStateFile(EfiFileProtocol* rootDir, in BasaltSlotRecord record)
        {
            EfiFileProtocol* slotFile = null;
            ulong openSt;
            fixed (char* pathPtr = "\\EFI\\BOOT\\BASALT.SLOT")
            {
                openSt = rootDir->Open(rootDir, &slotFile, pathPtr, EfiFileModeReadWriteCreate, 0);
            }
            if (openSt != 0 || slotFile == null || slotFile->Write == null)
            {
                if (slotFile != null)
                {
                    slotFile->Close(slotFile);
                }
                return false;
            }
            byte* buf = stackalloc byte[BasaltSlotState.SlotRecordBytes];
            BasaltSlotState.Serialize(in record, buf);
            slotFile->SetPosition(slotFile, 0UL);
            nuint toWrite = (nuint)BasaltSlotState.SlotRecordBytes;
            ulong writeSt = slotFile->Write(slotFile, &toWrite, buf);
            ulong flushSt = 0UL;
            if (writeSt == 0 && slotFile->Flush != null)
            {
                flushSt = slotFile->Flush(slotFile);
            }
            slotFile->Close(slotFile);
            return writeSt == 0 && toWrite == (nuint)BasaltSlotState.SlotRecordBytes && flushSt == 0;
        }

        /// <summary>Reads and immediately deletes the volatile boot-services-only `BasaltTrialHandoff` sequence variable.</summary>
        /// <param name="rt">Active UEFI Runtime Services table.</param>
        /// <param name="expectedSequence">Sequence number from `\EFI\BOOT\BASALT.SLOT`.</param>
        /// <returns>True when the variable existed with an exact matching sequence number.</returns>
        private static bool ConsumeTrialHandoffVariable(EfiRuntimeServices* rt, ulong expectedSequence)
        {
            EfiGuid vendorGuid = EfiGuids.BasaltVendor;
            ulong value = 0UL;
            uint attr = 0u;
            nuint sz = 8;
            ulong getSt;
            fixed (char* varName = "BasaltTrialHandoff")
            {
                getSt = rt->GetVariable(varName, &vendorGuid, &attr, &sz, &value);
                if (getSt == 0)
                {
                    rt->SetVariable(varName, &vendorGuid, 0u, 0, null);
                }
            }
            return getSt == 0 && sz == 8 && expectedSequence != 0UL && value == expectedSequence;
        }

        /// <summary>Deletes the volatile boot-services-only `BasaltTrialHandoff` variable if present.</summary>
        /// <param name="rt">Active UEFI Runtime Services table.</param>
        private static void DeleteTrialHandoffVariable(EfiRuntimeServices* rt)
        {
            EfiGuid vendorGuid = EfiGuids.BasaltVendor;
            fixed (char* varName = "BasaltTrialHandoff")
            {
                rt->SetVariable(varName, &vendorGuid, 0u, 0, null);
            }
        }

        /// <summary>Sets the volatile boot-services-only `BasaltTrialHandoff` variable, loads the authenticated `\EFI\BASALT.NEXT` kernel via `LoadImage`, and transfers execution via `StartImage`.</summary>
        /// <param name="imageHandle">Parent UEFI image handle.</param>
        /// <param name="parentLoadedImage">Loaded image protocol for the parent image.</param>
        /// <param name="systemTable">UEFI system table.</param>
        /// <param name="sfs">ESP Simple File System protocol used to reopen <paramref name="rootDir"/> if `StartImage` fails.</param>
        /// <param name="rootDir">Open UEFI ESP root directory handle (closed before `StartImage`, reopened on failure).</param>
        /// <param name="sequence">Sequence number to pass in the volatile handoff variable.</param>
        /// <param name="kernelPtr">Readable pointer to the authenticated `\EFI\BASALT.NEXT` kernel binary.</param>
        /// <param name="kernelBytes">Exact byte length of the kernel binary.</param>
        /// <returns>True only if chainload succeeded and returned cleanly (normally `StartImage` does not return).</returns>
        private static bool TryChainloadNextKernel(
            void* imageHandle,
            EfiLoadedImageProtocol* parentLoadedImage,
            EfiSystemTable* systemTable,
            EfiSimpleFileSystemProtocol* sfs,
            ref EfiFileProtocol* rootDir,
            ulong sequence,
            byte* kernelPtr,
            nuint kernelBytes)
        {
            EfiBootServices* bs = systemTable->BootServices;
            EfiRuntimeServices* rt = systemTable->RuntimeServices;
            if (bs->LoadImage == null || bs->StartImage == null || kernelPtr == null || kernelBytes < 512)
            {
                return false;
            }

            if (rt == null || rt->SetVariable == null)
            {
                return false;
            }
            EfiGuid vendorGuid = EfiGuids.BasaltVendor;
            ulong seqCopy = sequence;
            ulong setSt;
            fixed (char* varName = "BasaltTrialHandoff")
            {
                setSt = rt->SetVariable(varName, &vendorGuid, EfiVarAttrBsOnly, 8, &seqCopy);
            }
            if (setSt != 0)
            {
                return false;
            }

            bool isArm64 = ArchHal.ExpectedPeMachine == 0xAA64u;
            string nextKernelPath = isArm64 ? "\\EFI\\BASALT.NEXT\\BOOTAA64.EFI" : "\\EFI\\BASALT.NEXT\\BOOTX64.EFI";
            byte* dpBuf = stackalloc byte[1024];
            if (!TryBuildChildKernelDevicePath(bs, parentLoadedImage->DeviceHandle, nextKernelPath, dpBuf, 1024))
            {
                return false;
            }

            void* childHandle = null;
            ulong loadSt = bs->LoadImage(0, imageHandle, dpBuf, kernelPtr, kernelBytes, &childHandle);
            ReleaseSlotResourcesBeforeExitBootServices(bs);
            if (loadSt != 0 || childHandle == null)
            {
                return false;
            }

            EfiGuid loadedGuid = EfiGuids.LoadedImageProtocol;
            void* childLiPtr = null;
            if (bs->HandleProtocol(childHandle, &loadedGuid, &childLiPtr) == 0 && childLiPtr != null)
            {
                EfiLoadedImageProtocol* childLi = (EfiLoadedImageProtocol*)childLiPtr;
                if (childLi->DeviceHandle == null)
                {
                    childLi->DeviceHandle = parentLoadedImage->DeviceHandle;
                }
            }

            rootDir->Close(rootDir);
            rootDir = null;
            ulong startSt = bs->StartImage(childHandle, null, null);
            if (startSt != 0)
            {
                if (bs->UnloadImage != null)
                {
                    bs->UnloadImage(childHandle);
                }
                EfiFileProtocol* reopened = null;
                if (sfs != null && sfs->OpenVolume(sfs, &reopened) == 0 && reopened != null)
                {
                    rootDir = reopened;
                }
            }
            return startSt == 0;
        }

        /// <summary>Constructs a concatenated UEFI device path combining <paramref name="deviceHandle"/> and a `MEDIA_FILEPATH_DP` node for <paramref name="filePath"/>.</summary>
        /// <param name="bs">Active UEFI Boot Services table.</param>
        /// <param name="deviceHandle">Parent ESP volume device handle.</param>
        /// <param name="filePath">Backslash-delimited UEFI file path.</param>
        /// <param name="dst">Destination byte buffer for the constructed device path.</param>
        /// <param name="dstCapacity">Capacity of <paramref name="dst"/> in bytes.</param>
        /// <returns>True when the device path fit within <paramref name="dstCapacity"/> and was constructed cleanly.</returns>
        private static bool TryBuildChildKernelDevicePath(
            EfiBootServices* bs,
            void* deviceHandle,
            string filePath,
            byte* dst,
            int dstCapacity)
        {
            EfiGuid dpGuid = EfiGuids.DevicePathProtocol;
            void* devDpPtr = null;
            if (bs->HandleProtocol(deviceHandle, &dpGuid, &devDpPtr) != 0 || devDpPtr == null)
            {
                return false;
            }
            byte* src = (byte*)devDpPtr;
            int prefixLen = 0;
            while (prefixLen + 4 <= 768)
            {
                byte dpType = src[prefixLen];
                byte dpSubType = src[prefixLen + 1];
                ushort nodeLen = (ushort)(src[prefixLen + 2] | (src[prefixLen + 3] << 8));
                if (nodeLen < 4 || (prefixLen + nodeLen) > 768)
                {
                    return false;
                }
                if (dpType == 0x7F && dpSubType == 0xFF)
                {
                    break;
                }
                prefixLen += nodeLen;
            }
            int pathChars = filePath.Length;
            int fileNodeBytes = 4 + ((pathChars + 1) * 2);
            int totalBytes = prefixLen + fileNodeBytes + 4;
            if (totalBytes > dstCapacity)
            {
                return false;
            }
            for (int i = 0; i < prefixLen; i++)
            {
                dst[i] = src[i];
            }
            dst[prefixLen + 0] = 0x04;
            dst[prefixLen + 1] = 0x04;
            dst[prefixLen + 2] = (byte)(fileNodeBytes & 0xFF);
            dst[prefixLen + 3] = (byte)((fileNodeBytes >> 8) & 0xFF);
            fixed (char* fp = filePath)
            {
                for (int i = 0; i < pathChars; i++)
                {
                    ushort ch = fp[i];
                    dst[prefixLen + 4 + (i * 2)] = (byte)(ch & 0xFF);
                    dst[prefixLen + 5 + (i * 2)] = (byte)((ch >> 8) & 0xFF);
                }
            }
            dst[prefixLen + 4 + (pathChars * 2)] = 0;
            dst[prefixLen + 5 + (pathChars * 2)] = 0;
            int endOff = prefixLen + fileNodeBytes;
            dst[endOff + 0] = 0x7F;
            dst[endOff + 1] = 0xFF;
            dst[endOff + 2] = 0x04;
            dst[endOff + 3] = 0x00;
            return true;
        }

        /// <summary>Stages the target slot's signed UEFI kernel image for pre-execution verification and Ring-3 installer handoff.</summary>
        /// <param name="rootDir">Open UEFI ESP root directory handle.</param>
        /// <param name="slotDirPath">Candidate slot directory path (`\EFI\BASALT`, `\EFI\BASALT.PREV`, or `\EFI\BASALT.NEXT`).</param>
        /// <param name="allowBootDirKernelFallback">True to fall back to `\EFI\BOOT\BOOT{X64,AA64}.EFI` when absent from the slot directory.</param>
        /// <param name="bootServices">Active UEFI Boot Services dispatch table.</param>
        private static void StageKernelForSlot(EfiFileProtocol* rootDir, string slotDirPath, bool allowBootDirKernelFallback, EfiBootServices* bootServices)
        {
            bool isArm64 = ArchHal.ExpectedPeMachine == 0xAA64u;
            string pFallbackBoot = isArm64 ? "\\EFI\\BOOT\\BOOTAA64.EFI" : "\\EFI\\BOOT\\BOOTX64.EFI";
            string slotKernelPath;
            if (EqualsExactAscii(slotDirPath, "\\EFI\\BASALT.NEXT"))
            {
                slotKernelPath = isArm64 ? "\\EFI\\BASALT.NEXT\\BOOTAA64.EFI" : "\\EFI\\BASALT.NEXT\\BOOTX64.EFI";
            }
            else if (EqualsExactAscii(slotDirPath, "\\EFI\\BASALT.PREV"))
            {
                slotKernelPath = isArm64 ? "\\EFI\\BASALT.PREV\\BOOTAA64.EFI" : "\\EFI\\BASALT.PREV\\BOOTX64.EFI";
            }
            else
            {
                slotKernelPath = isArm64 ? "\\EFI\\BASALT\\BOOTAA64.EFI" : "\\EFI\\BASALT\\BOOTX64.EFI";
            }
            if (TryStageSingleKernelPath(rootDir, slotKernelPath, bootServices))
            {
                return;
            }
            if (allowBootDirKernelFallback)
            {
                _ = TryStageSingleKernelPath(rootDir, pFallbackBoot, bootServices);
            }
        }

        /// <summary>Compares two short ASCII strings for exact equality without managed string helper dependencies.</summary>
        /// <param name="left">First string literal.</param>
        /// <param name="right">Second string literal.</param>
        /// <returns>True when lengths and characters match identically.</returns>
        private static bool EqualsExactAscii(string left, string right)
        {
            if (left.Length != right.Length)
            {
                return false;
            }
            fixed (char* lPtr = left)
            fixed (char* rPtr = right)
            {
                for (int i = 0; i < left.Length; i++)
                {
                    if (lPtr[i] != rPtr[i])
                    {
                        return false;
                    }
                }
            }
            return true;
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

            ulong pages = 512UL;
            ulong allocPhys = 0x0000_0000_FFFF_F000UL;
            if (bootServices->AllocatePages(AllocateMaxAddress, EfiLoaderData, (nuint)pages, &allocPhys) != 0 || allocPhys == 0)
            {
                file->Close(file);
                return false;
            }

            nuint totalRead = 0;
            bool readOk = true;
            while (true)
            {
                nuint cap = (nuint)(pages * PhysicalAllocator.Page4K);
                if (totalRead == cap)
                {
                    ulong nextPages = pages * 2UL;
                    if (nextPages <= pages || nextPages > ((ulong)MaxSipBytes >> 12))
                    {
                        readOk = false;
                        break;
                    }
                    ulong nextPhys = 0x0000_0000_FFFF_F000UL;
                    if (bootServices->AllocatePages(AllocateMaxAddress, EfiLoaderData, (nuint)nextPages, &nextPhys) != 0 || nextPhys == 0UL)
                    {
                        readOk = false;
                        break;
                    }
                    byte* oldPtr = (byte*)allocPhys;
                    byte* newPtr = (byte*)nextPhys;
                    for (nuint i = 0; i < totalRead; i++)
                    {
                        newPtr[i] = oldPtr[i];
                    }
                    bootServices->FreePages(allocPhys, (nuint)pages);
                    allocPhys = nextPhys;
                    pages = nextPages;
                    cap = (nuint)(pages * PhysicalAllocator.Page4K);
                }
                nuint chunk = cap - totalRead;
                if (file->Read(file, &chunk, ((byte*)allocPhys) + totalRead) != 0)
                {
                    readOk = false;
                    break;
                }
                if (chunk == 0)
                {
                    break;
                }
                totalRead += chunk;
            }
            file->Close(file);

            if (!readOk || totalRead < 512)
            {
                bootServices->FreePages(allocPhys, (nuint)pages);
                return false;
            }

            ulong usedPages = ((ulong)totalRead + 4095UL) >> 12;
            if (usedPages < pages)
            {
                bootServices->FreePages(allocPhys + (usedPages << 12), (nuint)(pages - usedPages));
                pages = usedPages;
            }
            StagedKernelPhys = allocPhys;
            StagedKernelBytes = totalRead;
            _stagedKernelPages = pages;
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
            if (StagedKernelPhys != 0UL && _stagedKernelPages > 0UL)
            {
                ulong kStart = StagedKernelPhys & ~(PhysicalAllocator.Page4K - 1UL);
                PhysicalAllocator.MarkRangeFree(kStart, kStart + (_stagedKernelPages * PhysicalAllocator.Page4K));
            }
            StagedKernelPhys = 0UL;
            StagedKernelBytes = 0;
            _stagedKernelPages = 0UL;
            if (StagedBootCfgPhys != 0UL && _stagedBootCfgPages > 0UL)
            {
                ulong cStart = StagedBootCfgPhys & ~(PhysicalAllocator.Page4K - 1UL);
                PhysicalAllocator.MarkRangeFree(cStart, cStart + (_stagedBootCfgPages * PhysicalAllocator.Page4K));
            }
            StagedBootCfgPhys = 0UL;
            StagedBootCfgBytes = 0;
            _stagedBootCfgPages = 0UL;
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
