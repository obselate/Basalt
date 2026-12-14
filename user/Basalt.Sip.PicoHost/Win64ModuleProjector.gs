package Basalt.Sip.PicoHost

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Projects 5 read-only PE32+ boundary DLLs (ntdll, kernelbase, user32, vulkan-1, ucrtbase), loads relocated user-mode PE32+ DLLs from BasaltFS v1 into PEB->Ldr, and exports Win64 APIs.
public shared class Win64ModuleProjector {
    /// Virtual base address of the projected read-only ntdll.dll PE32+ image.
    public const NtdllBase uint64 = 0x0000006FFF000000UL

    /// Virtual base address of the projected read-only kernelbase.dll (and kernel32.dll alias) PE32+ image.
    public const KernelbaseBase uint64 = 0x0000006FFF010000UL

    /// Virtual base address of the projected read-only user32.dll PE32+ image.
    public const User32Base uint64 = 0x0000006FFF020000UL

    /// Virtual base address of the projected read-only vulkan-1.dll PE32+ image.
    public const Vulkan1Base uint64 = 0x0000006FFF030000UL

    /// Virtual base address of the projected read-only ucrtbase.dll PE32+ image.
    public const UcrtbaseBase uint64 = 0x0000006FFF040000UL

    /// Virtual base address of the 4 KiB page storing PEB_LDR_DATA, LDR_DATA_TABLE_ENTRY nodes, and ASCII command line.
    public const LdrDataBase uint64 = 0x00000060000FF000UL

    /// Base virtual address aperture for dynamically loaded and relocated user-mode PE32+ DLLs (16 MiB stride per DLL).
    private const UserDllLoadBase uint64 = 0x0000000200000000UL

    /// Virtual stride in bytes reserved per dynamically loaded user-mode PE32+ DLL (16 MiB).
    private const UserDllStride uint64 = 0x01000000UL

    /// Maximum number of dynamically loaded user-mode PE32+ DLLs per Pico-process.
    private const MaxUserDlls int32 = 4

    /// Synthetic Win32 file handle base (0x100 + VFS slot).
    private const WinFileHandleBase uint64 = 0x100UL

    /// Standard Windows invalid handle sentinel ((HANDLE)-1).
    private const InvalidHandleValue uint64 = 0xFFFFFFFFFFFFFFFFUL

    /// Standard Windows stdin pseudo-handle ((HANDLE)-10).
    private const StdInputHandle uint64 = 0xFFFFFFFFFFFFFFF6UL

    /// Standard Windows stdout pseudo-handle ((HANDLE)-11).
    private const StdOutputHandle uint64 = 0xFFFFFFFFFFFFFFF5UL

    /// Standard Windows stderr pseudo-handle ((HANDLE)-12).
    private const StdErrorHandle uint64 = 0xFFFFFFFFFFFFFFF4UL

    /// Guest executable ImageBase returned by GetModuleHandleA(null).
    public var GuestImageBase uint64 = 0UL

    /// True once all five projected PE32+ boundary DLLs and PEB_LDR_DATA are mapped.
    public var IsInitialized bool = false

    /// Root VMO handles for the 5 projected read-only PE32+ boundary DLLs.
    private var _dllVmos[]uint64 = [5]uint64{}

    /// Root VMO handle for the PEB_LDR_DATA page.
    private var _ldrVmo uint64 = 0UL

    /// Current total number of LDR_DATA_TABLE_ENTRY nodes linked in PEB_LDR_DATA (4 baseline projected + ucrtbase on demand + loaded user DLLs).
    private var _ldrNodeCount int32 = 0

    /// True once ucrtbase.dll has been linked into PEB_LDR_DATA on first import or LoadLibraryA.
    private var _ucrtLinkedInLdr bool = false

    /// Mapped base virtual addresses of dynamically loaded user-mode PE32+ DLLs.
    private var _userDllBase[]uint64 = [4]uint64{}

    /// SizeOfImage values of dynamically loaded user-mode PE32+ DLLs.
    private var _userDllSize[]uint64 = [4]uint64{}

    /// Entry point addresses (DllMain) of dynamically loaded user-mode PE32+ DLLs.
    private var _userDllEntry[]uint64 = [4]uint64{}

    /// Flags recording whether DllMain(DLL_PROCESS_ATTACH) has already executed (1=done, 0=pending).
    private var _userDllAttached[]uint32 = [4]uint32{}

    /// Packed lowercase ASCII name chunk 0 for each dynamically loaded user-mode DLL.
    private var _userDllName0[]uint64 = [4]uint64{}

    /// Packed lowercase ASCII name chunk 1 for each dynamically loaded user-mode DLL.
    private var _userDllName1[]uint64 = [4]uint64{}

    /// Returns the address of PicoWinExportTable in .rdata containing all 74 Win64 export pointers.
    /// @returns Virtual base address of PicoWinExportTable.
    @DllImport("sip_abi", EntryPoint: "PicoGetWinExportTableAddr")
    public func GetWinExportTableAddr() uint64;

    /// Returns the address of PicoWinExportNameTable in .rdata containing all 74 ASCII export name pointers.
    /// @returns Virtual base address of PicoWinExportNameTable.
    @DllImport("sip_abi", EntryPoint: "PicoGetWinExportNameTableAddr")
    public func GetWinExportNameTableAddr() uint64;

    /// Returns the address of PicoWinDllNameTable in .rdata containing the 6 ASCII projected DLL name pointers.
    /// @returns Virtual base address of PicoWinDllNameTable.
    @DllImport("sip_abi", EntryPoint: "PicoGetWinDllNameTableAddr")
    public func GetWinDllNameTableAddr() uint64;

    /// Triggers a clean reflected NtTerminateProcess SYSCALL to unwind the calling Win64 guest back to PicoEnterGuest.
    /// @param exitCode Process exit code passed to NtTerminateProcess.
    @DllImport("sip_abi", EntryPoint: "PicoTriggerProcessExit")
    public func TriggerProcessExit(exitCode uint32) void;

    /// Executes a user-mode DLL DllMain(hinst, DLL_PROCESS_ATTACH, 0) in trapped guest mode before entering the main EXE.
    /// @param entryRip Relocated DllMain entry instruction pointer.
    /// @param guestRsp Temporary aligned guest stack pointer holding PicoWinThreadExitThunk.
    /// @param tfVaddr Main thread PicoTrapFrame virtual base address with GS_BASE populated at +0xC8.
    /// @param hinstDll Relocated DLL base address passed in RCX.
    /// @returns Zero once DllMain returns cleanly via PicoWinThreadExitThunk.
    @DllImport("sip_abi", EntryPoint: "PicoCallWinDllMain")
    public func CallWinDllMain(entryRip uint64, guestRsp uint64, tfVaddr uint64, hinstDll uint64) uint64;

    /// Directly invokes a user-mode DLL DllMain(hinst, DLL_PROCESS_ATTACH, 0) when already executing inside guest context (LoadLibraryA).
    /// @param entryRip Relocated DllMain entry instruction pointer.
    /// @param hinstDll Relocated DLL base address passed in RCX.
    /// @returns BOOL return value from DllMain.
    @DllImport("sip_abi", EntryPoint: "PicoInvokeWinDllMainDirect")
    public func InvokeWinDllMainDirect(entryRip uint64, hinstDll uint64) uint32;

    /// Projects all five read-only PE32+ boundary DLLs and builds the linked PEB_LDR_DATA list at LdrDataBase.
    /// @returns True when all five projected DLLs and the loader list mapped cleanly.
    public func InitializeProjectedDlls() bool {
        IsInitialized = false
        Win64CrtRuntime.Reset()
        _ldrNodeCount = 0
        _ucrtLinkedInLdr = false
        var i int32 = 0
        while i < 5 {
            _dllVmos[i] = 0UL
            i = i + 1
        }
        i = 0
        while i < MaxUserDlls {
            _userDllBase[i] = 0UL
            _userDllSize[i] = 0UL
            _userDllEntry[i] = 0UL
            _userDllAttached[i] = 0U
            _userDllName0[i] = 0UL
            _userDllName1[i] = 0UL
            i = i + 1
        }
        _ldrVmo = 0UL

        let expTable = GetWinExportTableAddr()
        let nameTable = GetWinExportNameTableAddr()
        let dllNames = GetWinDllNameTableAddr()

        if !BuildProjectedPeDll(0, NtdllBase, SipAbi.ReadU64(dllNames + 0UL), expTable, nameTable, 0, 3) {
            return false
        }
        if !BuildProjectedPeDll(1, KernelbaseBase, SipAbi.ReadU64(dllNames + 8UL), expTable, nameTable, 3, 39) {
            return false
        }
        if !BuildProjectedPeDll(2, User32Base, SipAbi.ReadU64(dllNames + 16UL), expTable, nameTable, 42, 2) {
            return false
        }
        if !BuildProjectedPeDll(3, Vulkan1Base, SipAbi.ReadU64(dllNames + 24UL), expTable, nameTable, 44, 20) {
            return false
        }
        if !BuildProjectedPeDll(4, UcrtbaseBase, SipAbi.ReadU64(dllNames + 32UL), expTable, nameTable, 64, 10) {
            return false
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out _ldrVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _ldrVmo,
            LdrDataBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            return false
        }
        SipAbi.MemZero(LdrDataBase, 4096UL)
        BuildPebLdrData()
        SipAbi.WriteU64(LdrDataBase + 0xF00UL, 0x2E6E697763707061UL)
        SipAbi.WriteU32(LdrDataBase + 0xF08UL, 0x00657865U)
        IsInitialized = true
        return true
    }

    /// Attaches the populated PEB_LDR_DATA structure to <paramref name="pebAddr"/>+0x18 and records the guest ImageBase.
    /// @param pebAddr Mapped Windows PEB virtual address.
    /// @param imageBase Loaded guest PE32+ executable ImageBase.
    public func AttachToPeb(pebAddr uint64, imageBase uint64) void {
        GuestImageBase = imageBase
        SipAbi.WriteU64(pebAddr + 0x10UL, imageBase)
        SipAbi.WriteU64(pebAddr + 0x18UL, LdrDataBase)
    }

    /// Runs pending DllMain(DLL_PROCESS_ATTACH) entry points for any user-mode DLLs loaded during EXE .idata resolution.
    /// @param mainTf Main thread PicoTrapFrame virtual base address (with TEB GS_BASE stored at +0xC8).
    /// @param mainGuestRsp Initial main thread guest stack pointer.
    public func RunPendingDllMains(mainTf uint64, mainGuestRsp uint64) void {
        var i int32 = 0
        while i < MaxUserDlls {
            if _userDllBase[i] != 0UL && _userDllEntry[i] != 0UL && _userDllAttached[i] == 0U {
                _userDllAttached[i] = 1U
                let dllRsp = ((mainGuestRsp - 256UL) & 0xFFFFFFFFFFFFFFF0UL) - 8UL
                SipAbi.WriteU64(dllRsp, PicoSyncTable.GetWinThreadExitThunkAddr())
                let _ = CallWinDllMain(_userDllEntry[i], dllRsp, mainTf, _userDllBase[i])
            }
            i = i + 1
        }
    }

    /// Unmaps and revokes all five projected read-only boundary DLL VMOs and the PEB_LDR_DATA page.
    public func Shutdown() void {
        if _ldrVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _ldrVmo, LdrDataBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_ldrVmo, 1UL)
            _ldrVmo = 0UL
        }
        let bases = [5]uint64{NtdllBase, KernelbaseBase, User32Base, Vulkan1Base, UcrtbaseBase}
        var i int32 = 0
        while i < 5 {
            if _dllVmos[i] != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _dllVmos[i], bases[i], 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(_dllVmos[i], 1UL)
                _dllVmos[i] = 0UL
            }
            i = i + 1
        }
        IsInitialized = false
    }

    /// Resolves a projected or already-loaded user-mode DLL base address by case-insensitive ASCII module name.
    /// @param dllNamePtr Null-terminated ASCII module name pointer, or 0 for the guest executable.
    /// @returns Mapped PE32+ base address of the module, or 0 if not loaded.
    public func ResolveModuleBase(dllNamePtr uint64) uint64 {
        if dllNamePtr == 0UL {
            return GuestImageBase
        }
        if dllNamePtr < 0x10000UL {
            return 0UL
        }
        let dllNames = GetWinDllNameTableAddr()
        if MatchAsciiIgnoreCasePtr(dllNamePtr, SipAbi.ReadU64(dllNames + 0UL)) {
            return NtdllBase
        }
        if MatchAsciiIgnoreCasePtr(dllNamePtr, SipAbi.ReadU64(dllNames + 8UL)) ||
            MatchAsciiIgnoreCasePtr(dllNamePtr, SipAbi.ReadU64(dllNames + 40UL)) {
            return KernelbaseBase
        }
        if MatchAsciiIgnoreCasePtr(dllNamePtr, SipAbi.ReadU64(dllNames + 16UL)) {
            return User32Base
        }
        if MatchAsciiIgnoreCasePtr(dllNamePtr, SipAbi.ReadU64(dllNames + 24UL)) {
            return Vulkan1Base
        }
        if MatchAsciiIgnoreCasePtr(dllNamePtr, SipAbi.ReadU64(dllNames + 32UL)) {
            return UcrtbaseBase
        }

        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        PackLowercaseModuleName(dllNamePtr, out n0, out n1)
        var i int32 = 0
        while i < MaxUserDlls {
            if _userDllBase[i] != 0UL && _userDllName0[i] == n0 && _userDllName1[i] == n1 {
                return _userDllBase[i]
            }
            i = i + 1
        }
        return 0UL
    }

    /// Resolves a module base or dynamically loads and relocates a user-mode PE32+ DLL from the capability-scoped BasaltFS v1 directory.
    /// @param dllNamePtr Null-terminated ASCII DLL name pointer.
    /// @param runDllMainDirect True when called from runtime LoadLibraryA to run DllMain immediately.
    /// @returns Mapped PE32+ base address, or 0 on failure.
    public func ResolveOrLoadModule(dllNamePtr uint64, runDllMainDirect bool) uint64 {
        let existing = ResolveModuleBase(dllNamePtr)
        if existing != 0UL || dllNamePtr < 0x10000UL {
            if existing == UcrtbaseBase && !_ucrtLinkedInLdr {
                _ucrtLinkedInLdr = true
                let dllNames = GetWinDllNameTableAddr()
                AppendModuleToPebLdr(UcrtbaseBase, 0x2000UL, SipAbi.ReadU64(dllNames + 32UL))
            }
            return existing
        }

        var slot int32 = -1
        var i int32 = 0
        while i < MaxUserDlls {
            if _userDllBase[i] == 0UL {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            return 0UL
        }

        var vfsSlot int32 = -1
        if PicoVfsClient.Open(dllNamePtr, 0UL, true, out vfsSlot) != 0L || vfsSlot < 0 {
            return 0UL
        }
        var rawBase uint64 = 0UL
        var rawLen uint64 = 0UL
        if !PicoVfsClient.TryGetMappedView(vfsSlot, out rawBase, out rawLen) {
            let _ = PicoVfsClient.Close(vfsSlot)
            return 0UL
        }

        let targetBase = UserDllLoadBase + (uint64(slot) * UserDllStride)
        var dllEntry uint64 = 0UL
        var actualBase uint64 = 0UL
        var imgSize uint64 = 0UL
        let loadSt = ElfPeGuestLoader.LoadPe32PlusImageCore(
            rawBase,
            rawLen,
            targetBase,
            true,
            out dllEntry,
            out actualBase,
            out imgSize
        )
        let _ = PicoVfsClient.Close(vfsSlot)
        if loadSt != 0L || actualBase != targetBase {
            return 0UL
        }

        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        PackLowercaseModuleName(dllNamePtr, out n0, out n1)
        _userDllBase[slot] = actualBase
        _userDllSize[slot] = imgSize
        _userDllEntry[slot] = dllEntry
        _userDllAttached[slot] = 0U
        _userDllName0[slot] = n0
        _userDllName1[slot] = n1
        AppendModuleToPebLdr(actualBase, imgSize, dllNamePtr)

        if runDllMainDirect && dllEntry != 0UL {
            _userDllAttached[slot] = 1U
            let _ = InvokeWinDllMainDirect(dllEntry, actualBase)
        }
        return actualBase
    }

    /// Parses the genuine IMAGE_EXPORT_DIRECTORY of any projected or user-mode loaded PE32+ DLL at <paramref name="dllBase"/>.
    /// @param dllBase Virtual base address of a projected or loaded PE32+ DLL.
    /// @param procNamePtr Null-terminated ASCII export name pointer.
    /// @returns Resolved Win64 function virtual address, or 0 if not found.
    public func ResolveExportFromProjectedPe(dllBase uint64, procNamePtr uint64) uint64 {
        if !IsKnownModuleBase(dllBase) || procNamePtr < 0x10000UL {
            return 0UL
        }
        if SipAbi.ReadU16(dllBase + 0x00UL) != 0x5A4D {
            return 0UL
        }
        let peOff = uint64(SipAbi.ReadU32(dllBase + 0x3CUL))
        let peHdr = dllBase + peOff
        if SipAbi.ReadU32(peHdr + 0x00UL) != 0x00004550U {
            return 0UL
        }
        let expRva = uint64(SipAbi.ReadU32(peHdr + 0x88UL))
        if expRva == 0UL || expRva >= UserDllStride {
            return 0UL
        }
        let expDir = dllBase + expRva
        let numNames = SipAbi.ReadU32(expDir + 0x18UL)
        let funcsRva = uint64(SipAbi.ReadU32(expDir + 0x1CUL))
        let namesRva = uint64(SipAbi.ReadU32(expDir + 0x20UL))
        let ordsRva = uint64(SipAbi.ReadU32(expDir + 0x24UL))

        var i uint32 = 0U
        while i < numNames {
            let nameRva = uint64(SipAbi.ReadU32(dllBase + namesRva + (uint64(i) * 4UL)))
            if CompareGuestAscii(dllBase + nameRva, procNamePtr) {
                let ord = uint64(SipAbi.ReadU16(dllBase + ordsRva + (uint64(i) * 2UL)))
                let fnRva = uint64(SipAbi.ReadU32(dllBase + funcsRva + (ord * 4UL)))
                return dllBase + fnRva
            }
            i = i + 1U
        }
        return 0UL
    }

    /// Resolves a Win64 import by DLL name and function name, dynamically loading user-mode PE32+ DLLs from BasaltFS v1 when needed.
    /// @param dllNamePtr Null-terminated ASCII DLL name pointer.
    /// @param fnNamePtr Null-terminated ASCII function name pointer.
    /// @returns Resolved Win64 callable function address, or 0 if unresolved.
    public func ResolveExportByDllAndName(dllNamePtr uint64, fnNamePtr uint64) uint64 {
        let dllBase = ResolveOrLoadModule(dllNamePtr, false)
        if dllBase == 0UL {
            return 0UL
        }
        return ResolveExportFromProjectedPe(dllBase, fnNamePtr)
    }

    /// Implements ntdll.dll NtClose closing a file or thread handle.
    /// @param handle Win32 or NT handle to close.
    /// @returns 0 (STATUS_SUCCESS) on success, or 0xC0000008 (STATUS_INVALID_HANDLE).
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_NtClose")
    public func WinNtClose(handle uint64) uint32 {
        if WinCloseHandle(handle) != 0U {
            return 0U
        }
        return 0xC0000008U
    }

    /// Implements ntdll.dll NtQueryPerformanceCounter reading serialized RDTSC and platform TSC frequency.
    /// @param pCounter Receives current 64-bit counter ticks.
    /// @param pFrequency Optional output receiving TSC frequency in Hz.
    /// @returns 0 (STATUS_SUCCESS), or 0xC000000D (STATUS_INVALID_PARAMETER).
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_NtQueryPerformanceCounter")
    public func WinNtQueryPerformanceCounter(pCounter uint64, pFrequency uint64) uint32 {
        if pCounter < 0x10000UL {
            return 0xC000000DU
        }
        SipAbi.WriteU64(pCounter, PicoHostProgram.ReadTsc())
        if pFrequency >= 0x10000UL {
            SipAbi.WriteU64(pFrequency, PicoLibraryOsHost.PlatformTscHz)
        }
        return 0U
    }

    /// Implements ntdll.dll RtlGetVersion populating Windows 10.0.22621 metadata in RTL_OSVERSIONINFOW.
    /// @param pVerInfo Pointer to RTL_OSVERSIONINFOW struct.
    /// @returns 0 (STATUS_SUCCESS).
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_RtlGetVersion")
    public func WinRtlGetVersion(pVerInfo uint64) uint32 {
        if pVerInfo >= 0x10000UL {
            SipAbi.WriteU32(pVerInfo + 0x04UL, 10U)
            SipAbi.WriteU32(pVerInfo + 0x08UL, 0U)
            SipAbi.WriteU32(pVerInfo + 0x0CUL, 22621U)
            SipAbi.WriteU32(pVerInfo + 0x10UL, 2U)
        }
        return 0U
    }

    /// Implements kernelbase.dll CloseHandle for VFS file handles (0x100..0x107) and thread handles (0x200..0x207).
    /// @param handle Win32 handle to close.
    /// @returns 1 (TRUE) on success, or 0 (FALSE) on invalid handle.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_CloseHandle")
    public func WinCloseHandle(handle uint64) uint32 {
        if handle >= WinFileHandleBase && handle < (WinFileHandleBase + uint64(PicoVfsClient.MaxOpenFiles)) {
            if PicoVfsClient.Close(int32(handle - WinFileHandleBase)) {
                return 1U
            }
            return 0U
        }
        if PicoSyncTable.CloseWinThreadHandle(handle) {
            return 1U
        }
        return 0U
    }

    /// Implements kernelbase.dll CreateFileA opening read-only or writable files strictly inside the capability-scoped BasaltFS v1 directory.
    /// @param lpFileName Null-terminated ASCII file path pointer.
    /// @param dwDesiredAccess Requested Win32 access mask (GENERIC_WRITE=0x40000000).
    /// @param dwShareMode Requested share mode.
    /// @param lpSecurityAttributes Optional security attributes pointer.
    /// @param dwCreationDisposition Creation disposition (1=CREATE_NEW, 2=CREATE_ALWAYS, 3=OPEN_EXISTING, 4=OPEN_ALWAYS, 5=TRUNCATE_EXISTING).
    /// @param dwFlagsAndAttributes File attributes.
    /// @param hTemplateFile Optional template file handle.
    /// @returns Synthetic Win32 file handle (0x100 + slot), or INVALID_HANDLE_VALUE on denial or error.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_CreateFileA")
    public func WinCreateFileA(
        lpFileName uint64,
        dwDesiredAccess uint32,
        dwShareMode uint32,
        lpSecurityAttributes uint64,
        dwCreationDisposition uint32,
        dwFlagsAndAttributes uint32,
        hTemplateFile uint64
    ) uint64 {
        let _ = dwShareMode
        let _ = lpSecurityAttributes
        let _ = dwFlagsAndAttributes
        let _ = hTemplateFile

        var linuxFlags uint64 = 0UL
        if (dwDesiredAccess & 0x40000000U) != 0U || dwCreationDisposition == 1U || dwCreationDisposition == 2U {
            linuxFlags = 2UL
            if dwCreationDisposition == 1U || dwCreationDisposition == 2U || dwCreationDisposition == 4U {
                linuxFlags = linuxFlags | 0x40UL
            }
            if dwCreationDisposition == 2U || dwCreationDisposition == 5U {
                linuxFlags = linuxFlags | 0x200UL
            }
        }

        var slot int32 = -1
        let st = PicoVfsClient.Open(lpFileName, linuxFlags, true, out slot)
        if st != 0L || slot < 0 {
            if st == -13L {
                Win64CrtRuntime.SetThreadLastError(5U)
            } else if st == -2L {
                Win64CrtRuntime.SetThreadLastError(2U)
            } else {
                Win64CrtRuntime.SetThreadLastError(87U)
            }
            return InvalidHandleValue
        }
        Win64CrtRuntime.SetThreadLastError(0U)
        return WinFileHandleBase + uint64(slot)
    }

    /// Implements kernelbase.dll DeleteFileA removing a regular file inside the capability-scoped BasaltFS v1 directory.
    /// @param lpFileName Null-terminated ASCII file path pointer.
    /// @returns 1 (TRUE) on success, or 0 (FALSE) on error or denial.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_DeleteFileA")
    public func WinDeleteFileA(lpFileName uint64) uint32 {
        let st = PicoVfsClient.Unlink(lpFileName, true)
        if st == 0L {
            Win64CrtRuntime.SetThreadLastError(0U)
            return 1U
        }
        if st == -13L {
            Win64CrtRuntime.SetThreadLastError(5U)
        } else {
            Win64CrtRuntime.SetThreadLastError(2U)
        }
        return 0U
    }

    /// Implements kernelbase.dll SetFilePointerEx repositioning an open Win32 file handle cursor.
    /// @param hFile Open Win32 file handle.
    /// @param liDistanceToMove Signed 64-bit byte offset.
    /// @param lpNewFilePointer Optional output pointer receiving the updated cursor.
    /// @param dwMoveMethod Origin (0=FILE_BEGIN, 1=FILE_CURRENT, 2=FILE_END).
    /// @returns 1 (TRUE) on success, or 0 (FALSE) on invalid handle or offset.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_SetFilePointerEx")
    public func WinSetFilePointerEx(
        hFile uint64,
        liDistanceToMove int64,
        lpNewFilePointer uint64,
        dwMoveMethod uint32
    ) uint32 {
        if hFile < WinFileHandleBase || hFile >= (WinFileHandleBase + uint64(PicoVfsClient.MaxOpenFiles)) {
            Win64CrtRuntime.SetThreadLastError(6U)
            return 0U
        }
        let pos = PicoVfsClient.Seek(int32(hFile - WinFileHandleBase), liDistanceToMove, uint64(dwMoveMethod))
        if pos < 0L {
            Win64CrtRuntime.SetThreadLastError(87U)
            return 0U
        }
        if lpNewFilePointer >= 0x10000UL {
            SipAbi.WriteU64(lpNewFilePointer, uint64(pos))
        }
        return 1U
    }

    /// Implements kernelbase.dll CreateThread spawning a real concurrent SMP thread via Call 7 ThreadSpawn.
    /// @param lpThreadAttributes Optional security attributes pointer.
    /// @param dwStackSize Requested stack size (64 KiB guard-paged worker stack allocated).
    /// @param lpStartAddress Guest LPTHREAD_START_ROUTINE entry point.
    /// @param lpParameter Argument passed to the thread routine in RCX.
    /// @param dwCreationFlags Creation flags.
    /// @param lpThreadId Optional output pointer receiving the allocated Win32 thread identifier.
    /// @returns Synthetic Win32 thread handle (0x200 + slot), or 0 on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_CreateThread")
    public func WinCreateThread(
        lpThreadAttributes uint64,
        dwStackSize uint64,
        lpStartAddress uint64,
        lpParameter uint64,
        dwCreationFlags uint32,
        lpThreadId uint64
    ) uint64 {
        let _ = lpThreadAttributes
        let _ = dwStackSize
        let _ = dwCreationFlags
        var tid uint32 = 0U
        let handle = PicoSyncTable.SpawnWin64Thread(lpStartAddress, lpParameter, out tid)
        if handle != 0UL && lpThreadId >= 0x10000UL {
            SipAbi.WriteU32(lpThreadId, tid)
        }
        return handle
    }

    /// Implements kernelbase.dll ExitProcess unwinding the Win64 guest via a reflected NtTerminateProcess SYSCALL.
    /// @param exitCode Process exit code.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_ExitProcess")
    public func WinExitProcess(exitCode uint32) void {
        TriggerProcessExit(exitCode)
    }

    /// Implements kernelbase.dll GetCurrentThreadId reading the calling thread TID from its slot via GS_BASE TEB.
    /// @returns Numeric Win32 thread identifier.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_GetCurrentThreadId")
    public func WinGetCurrentThreadId() uint32 -> PicoSyncTable.GetSlotTid(PicoSyncTable.SlotFromCurrentWinTeb())

    /// Implements kernelbase.dll GetFileSizeEx querying exact byte length of an open BasaltFS v1 file handle.
    /// @param hFile Open Win32 file handle returned by CreateFileA.
    /// @param lpFileSize Output pointer to 64-bit LARGE_INTEGER receiving exact file size.
    /// @returns 1 (TRUE) on success, or 0 (FALSE) on invalid handle.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_GetFileSizeEx")
    public func WinGetFileSizeEx(hFile uint64, lpFileSize uint64) uint32 {
        if lpFileSize < 0x10000UL ||
            hFile < WinFileHandleBase ||
            hFile >= (WinFileHandleBase + uint64(PicoVfsClient.MaxOpenFiles)) {
            return 0U
        }
        var sz uint64 = 0UL
        if !PicoVfsClient.TryGetFileSize(int32(hFile - WinFileHandleBase), out sz) {
            return 0U
        }
        SipAbi.WriteU64(lpFileSize, sz)
        return 1U
    }

    /// Implements kernelbase.dll GetModuleHandleA returning the base address of a projected DLL, loaded user DLL, or the guest executable.
    /// @param lpModuleName Null-terminated ASCII module name, or 0 for the guest executable.
    /// @returns Module HMODULE base address, or 0 if not found.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_GetModuleHandleA")
    public func WinGetModuleHandleA(lpModuleName uint64) uint64 -> ResolveModuleBase(lpModuleName)

    /// Implements kernelbase.dll LoadLibraryA loading a projected or user-mode PE32+ DLL from BasaltFS v1 and invoking DllMain.
    /// @param lpLibFileName Null-terminated ASCII DLL filename pointer.
    /// @returns Loaded HMODULE base address, or 0 on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_LoadLibraryA")
    public func WinLoadLibraryA(lpLibFileName uint64) uint64 -> ResolveOrLoadModule(lpLibFileName, true)

    /// Implements kernelbase.dll FreeLibrary validating an HMODULE handle.
    /// @param hLibModule Module base address.
    /// @returns 1 (TRUE) when recognized, or 0 (FALSE).
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_FreeLibrary")
    public func WinFreeLibrary(hLibModule uint64) uint32 -> if IsKnownModuleBase(hLibModule) {
        1U
    } else {
        0U
    }

    /// Implements kernelbase.dll GetProcAddress parsing the PE32+ IMAGE_EXPORT_DIRECTORY of <paramref name="hModule"/>.
    /// @param hModule Projected or loaded user-mode PE32+ DLL base address.
    /// @param lpProcName Null-terminated ASCII export name pointer.
    /// @returns Resolved function pointer, or 0 if not found.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_GetProcAddress")
    public func WinGetProcAddress(hModule uint64, lpProcName uint64) uint64 -> ResolveExportFromProjectedPe(
        hModule,
        lpProcName
    )

    /// Implements kernelbase.dll QueryPerformanceCounter reading serialized RDTSC into <paramref name="lpPerfCount"/>.
    /// @param lpPerfCount Output pointer receiving the 64-bit performance counter value.
    /// @returns 1 (TRUE) on success, or 0 (FALSE) on null pointer.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_QueryPerformanceCounter")
    public func WinQueryPerformanceCounter(lpPerfCount uint64) uint32 {
        if lpPerfCount < 0x10000UL {
            return 0U
        }
        SipAbi.WriteU64(lpPerfCount, PicoHostProgram.ReadTsc())
        return 1U
    }

    /// Implements kernelbase.dll ReadFile reading from an open BasaltFS v1 file handle or blocking ticklessly on stdin QuitGate.
    /// @param hFile Win32 file handle or STD_INPUT_HANDLE.
    /// @param lpBuffer Writable guest destination buffer.
    /// @param nNumberOfBytesToRead Maximum bytes to read.
    /// @param lpNumberOfBytesRead Optional output pointer receiving bytes read.
    /// @param lpOverlapped Optional overlapped I/O pointer (ignored).
    /// @returns 1 (TRUE) on success, or 0 (FALSE) on error.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_ReadFile")
    public func WinReadFile(
        hFile uint64,
        lpBuffer uint64,
        nNumberOfBytesToRead uint32,
        lpNumberOfBytesRead uint64,
        lpOverlapped uint64
    ) uint32 {
        let _ = lpOverlapped
        if lpBuffer < 0x10000UL {
            return 0U
        }
        if hFile == StdInputHandle || hFile == 0UL {
            let n = PicoLibraryOsHost.ReadStdinQuitGate(lpBuffer, uint64(nNumberOfBytesToRead))
            if lpNumberOfBytesRead >= 0x10000UL {
                SipAbi.WriteU32(lpNumberOfBytesRead, uint32(n))
            }
            return 1U
        }
        if hFile >= WinFileHandleBase && hFile < (WinFileHandleBase + uint64(PicoVfsClient.MaxOpenFiles)) {
            let rd = PicoVfsClient.Read(int32(hFile - WinFileHandleBase), lpBuffer, uint64(nNumberOfBytesToRead))
            if rd < 0L {
                return 0U
            }
            if lpNumberOfBytesRead >= 0x10000UL {
                SipAbi.WriteU32(lpNumberOfBytesRead, uint32(rd))
            }
            return 1U
        }
        return 0U
    }

    /// Implements kernelbase.dll VirtualAlloc allocating tracked W^X-enforced anonymous guest VMO pages.
    /// @param lpAddress Optional preferred virtual address (ignored when 0).
    /// @param dwSize Requested allocation size in bytes.
    /// @param flAllocationType Win32 allocation flags.
    /// @param flProtect Win32 page protection flags (PAGE_READWRITE or PAGE_READONLY, RWX rejected).
    /// @returns Mapped Ring-3 virtual base address, or 0 on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_VirtualAlloc")
    public func WinVirtualAlloc(lpAddress uint64, dwSize uint64, flAllocationType uint32, flProtect uint32) uint64 {
        let _ = lpAddress
        let _ = flAllocationType
        if flProtect == 0x40U || flProtect == 0x80U {
            return 0UL
        }
        let prot = if flProtect == 0x02U {
            SipAbi.ProtRead
        } else {
            SipAbi.ProtReadWrite
        }
        return PicoVmSpace.AllocAnonymous(0UL, dwSize, false, prot)
    }

    /// Implements kernelbase.dll VirtualFree unmapping and revoking a previously allocated anonymous guest VMO.
    /// @param lpAddress Base address returned by VirtualAlloc.
    /// @param dwSize Size parameter (0 for MEM_RELEASE).
    /// @param dwFreeType Win32 free flags.
    /// @returns 1 (TRUE) on success, or 0 (FALSE) if not tracked.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_VirtualFree")
    public func WinVirtualFree(lpAddress uint64, dwSize uint64, dwFreeType uint32) uint32 {
        let _ = dwFreeType
        if PicoVmSpace.UnmapRange(lpAddress, dwSize) == 0L {
            return 1U
        }
        return 0U
    }

    /// Implements kernelbase.dll WaitForSingleObject waiting ticklessly on a Win32 thread handle via Call 9 WaitSetWait.
    /// @param hHandle Synthetic Win32 thread handle returned by CreateThread.
    /// @param dwMilliseconds Timeout in milliseconds (INFINITE supported).
    /// @returns 0 (WAIT_OBJECT_0) on completion, or 0xFFFFFFFF (WAIT_FAILED).
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_WaitForSingleObject")
    public func WinWaitForSingleObject(hHandle uint64, dwMilliseconds uint32) uint32 {
        let _ = dwMilliseconds
        return PicoSyncTable.WaitForWinThreadHandle(hHandle)
    }

    /// Implements kernelbase.dll WaitOnAddress blocking ticklessly via PicoSyncTable.FutexWait while *addr == *compareAddr.
    /// @param address Guest memory address monitored for changes.
    /// @param compareAddress Pointer to expected value.
    /// @param addressSize Width in bytes (1, 2, 4, or 8).
    /// @param dwMilliseconds Timeout in milliseconds.
    /// @returns 1 (TRUE) on wakeup or immediate mismatch, or 0 (FALSE) on invalid parameters.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_WaitOnAddress")
    public func WinWaitOnAddress(
        address uint64,
        compareAddress uint64,
        addressSize uint64,
        dwMilliseconds uint32
    ) uint32 {
        let _ = dwMilliseconds
        if address < 0x10000UL || compareAddress < 0x10000UL {
            return 0U
        }
        var expected uint64 = 0UL
        if addressSize == 1UL {
            expected = uint64(SipAbi.ReadU8(compareAddress))
        } else if addressSize == 2UL {
            expected = uint64(SipAbi.ReadU16(compareAddress))
        } else if addressSize == 8UL {
            expected = SipAbi.ReadU64(compareAddress)
        } else {
            expected = uint64(SipAbi.ReadU32(compareAddress))
        }
        let slot = PicoSyncTable.SlotFromCurrentWinTeb()
        let _ = PicoSyncTable.FutexWait(slot, address, expected, addressSize)
        return 1U
    }

    /// Implements kernelbase.dll WakeByAddressAll waking all guest threads blocked in WaitOnAddress on <paramref name="address"/>.
    /// @param address Guest memory address being signaled.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_WakeByAddressAll")
    public func WinWakeByAddressAll(address uint64) void {
        let _ = PicoSyncTable.FutexWake(address, 2147483647U)
    }

    /// Implements kernelbase.dll WriteFile writing to an open BasaltFS v1 file handle or capturing stdout completion digests.
    /// @param hFile Target handle (STD_OUTPUT_HANDLE, STD_ERROR_HANDLE, 1, or VFS file handle).
    /// @param lpBuffer Readable guest source buffer.
    /// @param nNumberOfBytesToWrite Byte count to write.
    /// @param lpNumberOfBytesWritten Optional output pointer receiving bytes written.
    /// @param lpOverlapped Optional overlapped pointer (ignored).
    /// @returns 1 (TRUE) on success, or 0 (FALSE) on error.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_WriteFile")
    public func WinWriteFile(
        hFile uint64,
        lpBuffer uint64,
        nNumberOfBytesToWrite uint32,
        lpNumberOfBytesWritten uint64,
        lpOverlapped uint64
    ) uint32 {
        let _ = lpOverlapped
        if lpBuffer < 0x10000UL {
            return 0U
        }
        if hFile >= WinFileHandleBase && hFile < (WinFileHandleBase + uint64(PicoVfsClient.MaxOpenFiles)) {
            let wr = PicoVfsClient.Write(int32(hFile - WinFileHandleBase), lpBuffer, uint64(nNumberOfBytesToWrite))
            if wr < 0L {
                Win64CrtRuntime.SetThreadLastError(5U)
                return 0U
            }
            if lpNumberOfBytesWritten >= 0x10000UL {
                SipAbi.WriteU32(lpNumberOfBytesWritten, uint32(wr))
            }
            return 1U
        }
        if hFile == StdOutputHandle || hFile == StdErrorHandle || hFile == 1UL || hFile == 2UL {
            PicoLibraryOsHost.OnStdoutWrite(lpBuffer, uint64(nNumberOfBytesToWrite))
        }
        if lpNumberOfBytesWritten >= 0x10000UL {
            SipAbi.WriteU32(lpNumberOfBytesWritten, nNumberOfBytesToWrite)
        }
        return 1U
    }

    /// Checks whether <paramref name="dllBase"/> matches a projected boundary DLL or dynamically loaded user-mode DLL.
    /// @param dllBase Candidate PE32+ module base address.
    /// @returns True when recognized as a mapped module in this Pico-process.
    private func IsKnownModuleBase(dllBase uint64) bool {
        if dllBase == NtdllBase ||
            dllBase == KernelbaseBase ||
            dllBase == User32Base ||
            dllBase == Vulkan1Base ||
            dllBase == UcrtbaseBase {
            return true
        }
        var i int32 = 0
        while i < MaxUserDlls {
            if _userDllBase[i] != 0UL && _userDllBase[i] == dllBase {
                return true
            }
            i = i + 1
        }
        return false
    }

    /// Constructs one 4 KiB synthetic read-only PE32+ DLL image at <paramref name="dllBase"/> with genuine IMAGE_EXPORT_DIRECTORY RVAs (up to 128 exports).
    /// @param slotIdx Index (0..4) in _dllVmos.
    /// @param dllBase Target mapped virtual address for the projected PE32+ DLL.
    /// @param dllNamePtr Null-terminated ASCII DLL name pointer written into IMAGE_EXPORT_DIRECTORY.Name.
    /// @param expTable Address of PicoWinExportTable in .rdata.
    /// @param nameTable Address of PicoWinExportNameTable in .rdata.
    /// @param tableStart First index in PicoWinExportTable belonging to this DLL.
    /// @param count Number of exports in this DLL (1..128).
    /// @returns True when staged, RW-grant-revoked, and mapped ProtRead cleanly.
    private func BuildProjectedPeDll(
        slotIdx int32,
        dllBase uint64,
        dllNamePtr uint64,
        expTable uint64,
        nameTable uint64,
        tableStart int32,
        count int32
    ) bool {
        var vmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L {
            return false
        }
        var rwGrant uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap
        if SipAbi.VmoGrant(vmo, rwRights, out rwGrant) != 0L {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        var stage uint64 = 0UL
        if SipAbi.VmoMap(
            0UL,
            rwGrant,
            ElfPeGuestLoader.LoaderScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out stage
        ) != 0L {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        SipAbi.MemZero(stage, 4096UL)

        SipAbi.WriteU16(stage + 0x00UL, 0x5A4D)
        SipAbi.WriteU32(stage + 0x3CUL, 0x40U)

        let pe = stage + 0x40UL
        SipAbi.WriteU32(pe + 0x00UL, 0x00004550U)
        SipAbi.WriteU16(pe + 0x04UL, 0x8664)
        SipAbi.WriteU16(pe + 0x06UL, 1)
        SipAbi.WriteU16(pe + 0x14UL, 0x00F0)
        SipAbi.WriteU16(pe + 0x16UL, 0x2022)

        SipAbi.WriteU16(pe + 0x18UL, 0x020B)
        SipAbi.WriteU64(pe + 0x30UL, dllBase)
        SipAbi.WriteU32(pe + 0x38UL, 0x1000U)
        SipAbi.WriteU32(pe + 0x3CUL, 0x0200U)
        SipAbi.WriteU32(pe + 0x50UL, 0x2000U)
        SipAbi.WriteU32(pe + 0x54UL, 0x0200U)
        SipAbi.WriteU32(pe + 0x84UL, 16U)
        SipAbi.WriteU32(pe + 0x88UL, 0x0200U)
        SipAbi.WriteU32(pe + 0x8CUL, 0x0E00U)

        let exp = stage + 0x200UL
        SipAbi.WriteU32(exp + 0x0CUL, 0x0240U)
        SipAbi.WriteU32(exp + 0x10UL, 1U)
        SipAbi.WriteU32(exp + 0x14UL, uint32(count))
        SipAbi.WriteU32(exp + 0x18UL, uint32(count))
        SipAbi.WriteU32(exp + 0x1CUL, 0x0280U)
        SipAbi.WriteU32(exp + 0x20UL, 0x0480U)
        SipAbi.WriteU32(exp + 0x24UL, 0x0680U)

        let _ = CopyAsciiString(stage + 0x240UL, dllNamePtr)

        var strOff uint64 = 0x780UL
        var i int32 = 0
        while i < count {
            let fnAddr = SipAbi.ReadU64(expTable + (uint64(tableStart + i) * 8UL))
            let fnNamePtr = SipAbi.ReadU64(nameTable + (uint64(tableStart + i) * 8UL))
            let fnRva = uint32(fnAddr - dllBase)
            SipAbi.WriteU32(stage + 0x280UL + (uint64(i) * 4UL), fnRva)
            SipAbi.WriteU32(stage + 0x480UL + (uint64(i) * 4UL), uint32(strOff))
            SipAbi.WriteU16(stage + 0x680UL + (uint64(i) * 2UL), uint16(i))
            strOff = strOff + CopyAsciiString(stage + strOff, fnNamePtr)
            i = i + 1
        }

        if SipAbi.CapRevoke(vmo, 0UL) != 0L {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        var finalMapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, vmo, dllBase, 0UL, 4096UL, SipAbi.ProtRead, out finalMapped) != 0L {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        _dllVmos[slotIdx] = vmo
        return true
    }

    /// Populates PEB_LDR_DATA and circularly linked LDR_DATA_TABLE_ENTRY nodes for the four baseline projected boundary DLLs.
    private func BuildPebLdrData() void {
        let bases = [4]uint64{NtdllBase, KernelbaseBase, User32Base, Vulkan1Base}
        let dllNames = GetWinDllNameTableAddr()

        SipAbi.WriteU32(LdrDataBase + 0x00UL, 0x58U)
        SipAbi.WriteU32(LdrDataBase + 0x04UL, 1U)
        let loadHead = LdrDataBase + 0x10UL
        let memHead = LdrDataBase + 0x20UL
        SipAbi.WriteU64(loadHead + 0x00UL, loadHead)
        SipAbi.WriteU64(loadHead + 0x08UL, loadHead)
        SipAbi.WriteU64(memHead + 0x00UL, memHead)
        SipAbi.WriteU64(memHead + 0x08UL, memHead)
        _ldrNodeCount = 0

        var i int32 = 0
        while i < 4 {
            AppendModuleToPebLdr(bases[i], 0x2000UL, SipAbi.ReadU64(dllNames + (uint64(i) * 8UL)))
            i = i + 1
        }
    }

    /// Appends one LDR_DATA_TABLE_ENTRY node into PEB_LDR_DATA InLoadOrderModuleList and InMemoryOrderModuleList.
    /// @param modBase Mapped PE32+ base address.
    /// @param modSize Image virtual size in bytes.
    /// @param asciiNamePtr Null-terminated ASCII module filename pointer.
    private func AppendModuleToPebLdr(modBase uint64, modSize uint64, asciiNamePtr uint64) void {
        if _ldrNodeCount >= 9 {
            return
        }
        let idx = _ldrNodeCount
        _ldrNodeCount = _ldrNodeCount + 1

        let loadHead = LdrDataBase + 0x10UL
        let memHead = LdrDataBase + 0x20UL
        let node = LdrDataBase + 0x100UL + (uint64(idx) * 0x100UL)
        let prevLoad = SipAbi.ReadU64(loadHead + 0x08UL)
        SipAbi.WriteU64(node + 0x00UL, loadHead)
        SipAbi.WriteU64(node + 0x08UL, prevLoad)
        SipAbi.WriteU64(prevLoad + 0x00UL, node)
        SipAbi.WriteU64(loadHead + 0x08UL, node)

        let memNode = node + 0x10UL
        let prevMem = SipAbi.ReadU64(memHead + 0x08UL)
        SipAbi.WriteU64(memNode + 0x00UL, memHead)
        SipAbi.WriteU64(memNode + 0x08UL, prevMem)
        SipAbi.WriteU64(prevMem + 0x00UL, memNode)
        SipAbi.WriteU64(memHead + 0x08UL, memNode)

        SipAbi.WriteU64(node + 0x30UL, modBase)
        SipAbi.WriteU32(node + 0x40UL, uint32(modSize))

        let strBuf = LdrDataBase + 0xA00UL + (uint64(idx) * 64UL)
        var c uint64 = 0UL
        while c < 30UL {
            let ch = SipAbi.ReadU8(asciiNamePtr + c)
            SipAbi.WriteU16(strBuf + (c * 2UL), uint16(ch))
            if ch == 0U {
                break
            }
            c = c + 1UL
        }
        let byteLen = uint16(c * 2UL)
        SipAbi.WriteU16(node + 0x58UL, byteLen)
        SipAbi.WriteU16(node + 0x5AUL, uint16((c + 1UL) * 2UL))
        SipAbi.WriteU64(node + 0x60UL, strBuf)
    }

    /// Packs a case-normalized lowercase module filename (up to 16 chars) into two 8-byte words.
    /// @param namePtr Null-terminated ASCII module name pointer.
    /// @param out0 Receives lowercase chunk 0.
    /// @param out1 Receives lowercase chunk 1.
    private func PackLowercaseModuleName(namePtr uint64, out out0 uint64, out out1 uint64) void {
        out0 = 0UL
        out1 = 0UL
        var i uint64 = 0UL
        while i < 16UL {
            var ch = SipAbi.ReadU8(namePtr + i)
            if ch == 0U {
                break
            }
            if ch >= 0x41U && ch <= 0x5AU {
                ch = uint8(ch + 0x20U)
            }
            if i < 8UL {
                out0 = out0 | (uint64(ch) << (int32(i) * 8))
            } else {
                out1 = out1 | (uint64(ch) << (int32(i - 8UL) * 8))
            }
            i = i + 1UL
        }
    }

    /// Copies a null-terminated ASCII string into Ring-3 memory and returns bytes written including the terminator.
    /// @param dst Target writable virtual address.
    /// @param src Source null-terminated ASCII string pointer.
    /// @returns Total bytes written including the null byte.
    private func CopyAsciiString(dst uint64, src uint64) uint64 {
        var i uint64 = 0UL
        while i < 64UL {
            let ch = SipAbi.ReadU8(src + i)
            SipAbi.WriteU8(dst + i, ch)
            i = i + 1UL
            if ch == 0 {
                return i
            }
        }
        SipAbi.WriteU8(dst + 63UL, 0)
        return 64UL
    }

    /// Compares two null-terminated ASCII strings in Ring-3 memory for exact equality.
    /// @param a First null-terminated ASCII string pointer.
    /// @param b Second null-terminated ASCII string pointer.
    /// @returns True when both strings are identical.
    public func CompareGuestAscii(a uint64, b uint64) bool {
        var i uint64 = 0UL
        while i < 128UL {
            let ca = SipAbi.ReadU8(a + i)
            let cb = SipAbi.ReadU8(b + i)
            if ca != cb {
                return false
            }
            if ca == 0 {
                return true
            }
            i = i + 1UL
        }
        return false
    }

    /// Compares a null-terminated ASCII guest string against a lowercase ASCII string pointer case-insensitively.
    /// @param guestPtr Guest virtual address of null-terminated ASCII string.
    /// @param expectedLowerPtr Null-terminated lowercase ASCII string pointer.
    /// @returns True when the strings match ignoring ASCII letter case and optional ".dll" suffix omission.
    private func MatchAsciiIgnoreCasePtr(guestPtr uint64, expectedLowerPtr uint64) bool {
        var i uint64 = 0UL
        while i < 64UL {
            var gb = SipAbi.ReadU8(guestPtr + i)
            let eb = SipAbi.ReadU8(expectedLowerPtr + i)
            if gb >= 0x41 && gb <= 0x5A {
                gb = byte(gb + 0x20)
            }
            if gb == 0 && eb == 0x2E {
                return true
            }
            if gb != eb {
                return false
            }
            if gb == 0 {
                return true
            }
            i = i + 1UL
        }
        return false
    }
}
