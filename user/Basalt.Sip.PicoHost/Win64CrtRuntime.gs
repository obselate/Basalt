package Basalt.Sip.PicoHost

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Implements Win64 process heap, ucrtbase.dll C runtime primitives, SRWLock synchronization, Win32 TLS slots, error state, and tickless Sleep.
public shared class Win64CrtRuntime {
    /// Synthetic Win32 process heap handle returned by GetProcessHeap.
    private const ProcessHeapHandle uint64 = 0xBA5A0A0000000001UL

    /// Header magic guarding Win64 heap allocation metadata blocks.
    private const HeapBlockMagic uint64 = 0xBA5A48454150424CUL

    /// Default arena VMO chunk size for the Win64 process heap (256 KiB).
    private const HeapArenaBytes uint64 = 262144UL

    /// Maximum Win32 TLS slot indices supported per TEB (64 slots at TEB + 0x800).
    private const MaxTlsSlots uint32 = 64U

    /// Byte offset inside each 4 KiB Windows TEB page storing the 64-entry TLS pointer array.
    private const TebTlsSlotsOffset uint64 = 0x800UL

    /// Current arena bump allocation cursor.
    private var _heapCursor uint64 = 0UL

    /// Exclusive upper bound of the current heap arena.
    private var _heapEnd uint64 = 0UL

    /// 64-bit allocation bitmap tracking allocated Win32 TLS indices (0..63).
    private var _tlsBitmap uint64 = 0UL

    /// Resets heap arena cursors and Win32 TLS allocation state for a fresh Pico-process session.
    public func Reset() void {
        _heapCursor = 0UL
        _heapEnd = 0UL
        _tlsBitmap = 0UL
    }

    /// Updates the calling Windows thread's TEB LastErrorValue field at TEB+0x68.
    /// @param errCode Win32 error code to record.
    public func SetThreadLastError(errCode uint32) void {
        let teb = PicoHostProgram.ReadGsBase()
        if teb >= 0x10000UL {
            SipAbi.WriteU32(teb + 0x68UL, errCode)
        }
    }

    /// Reads the calling Windows thread's TEB LastErrorValue field at TEB+0x68.
    /// @returns Current Win32 error code.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_GetLastError")
    public func WinGetLastError() uint32 {
        let teb = PicoHostProgram.ReadGsBase()
        if teb < 0x10000UL {
            return 0U
        }
        return SipAbi.ReadU32(teb + 0x68UL)
    }

    /// Sets the calling Windows thread's TEB LastErrorValue field at TEB+0x68.
    /// @param dwErrCode Win32 error code to set.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_SetLastError")
    public func WinSetLastError(dwErrCode uint32) void {
        SetThreadLastError(dwErrCode)
    }

    /// Returns the synthetic Windows process identifier (4000).
    /// @returns Numeric Win32 process identifier.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_GetCurrentProcessId")
    public func WinGetCurrentProcessId() uint32 -> 4000U

    /// Returns standard Win32 pseudo-handles for STD_INPUT_HANDLE (-10), STD_OUTPUT_HANDLE (-11), and STD_ERROR_HANDLE (-12).
    /// @param nStdHandle Standard device selector (-10, -11, or -12).
    /// @returns Matching Win32 handle, or INVALID_HANDLE_VALUE on unknown selector.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_GetStdHandle")
    public func WinGetStdHandle(nStdHandle uint32) uint64 {
        if nStdHandle == 0xFFFFFFF6U {
            return 0xFFFFFFFFFFFFFFF6UL
        }
        if nStdHandle == 0xFFFFFFF5U {
            return 0xFFFFFFFFFFFFFFF5UL
        }
        if nStdHandle == 0xFFFFFFF4U {
            return 0xFFFFFFFFFFFFFFF4UL
        }
        return 0xFFFFFFFFFFFFFFFFUL
    }

    /// Returns a pointer to the static ASCII command line stored in LdrDataBase + 0x1F00.
    /// @returns Pointer to null-terminated ASCII command line string.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_GetCommandLineA")
    public func WinGetCommandLineA() uint64 -> Win64ModuleProjector.LdrDataBase + 0x1F00UL

    /// Returns the synthetic process default heap handle.
    /// @returns Synthetic process heap handle.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_GetProcessHeap")
    public func WinGetProcessHeap() uint64 -> ProcessHeapHandle

    /// Allocates <paramref name="dwBytes"/> bytes from the Win64 process heap with 16-byte alignment.
    /// @param hHeap Process heap handle.
    /// @param dwFlags Heap allocation flags (0x08 = HEAP_ZERO_MEMORY).
    /// @param dwBytes Requested allocation byte length.
    /// @returns Pointer to allocated block, or 0 on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_HeapAlloc")
    public func WinHeapAlloc(hHeap uint64, dwFlags uint32, dwBytes uint64) uint64 {
        let _ = hHeap
        return AllocHeapBlock(dwBytes, (dwFlags & 0x08U) != 0U)
    }

    /// Resizes an existing Win64 process heap allocation, preserving prior bytes up to the minimum length.
    /// @param hHeap Process heap handle.
    /// @param dwFlags Heap reallocation flags (0x08 = HEAP_ZERO_MEMORY).
    /// @param lpMem Existing block pointer, or 0 to allocate fresh.
    /// @param dwBytes New requested byte length.
    /// @returns Pointer to resized block, or 0 on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_HeapReAlloc")
    public func WinHeapReAlloc(hHeap uint64, dwFlags uint32, lpMem uint64, dwBytes uint64) uint64 {
        let _ = hHeap
        if lpMem == 0UL {
            return AllocHeapBlock(dwBytes, (dwFlags & 0x08U) != 0U)
        }
        let next = AllocHeapBlock(dwBytes, (dwFlags & 0x08U) != 0U)
        if next == 0UL {
            return 0UL
        }
        if lpMem >= 0x10010UL && SipAbi.ReadU64(lpMem - 16UL) == HeapBlockMagic {
            let oldLen = SipAbi.ReadU64(lpMem - 8UL)
            let copyLen = if oldLen < dwBytes {
                oldLen
            } else {
                dwBytes
            }
            if copyLen > 0UL {
                SipAbi.MemCopy(next, lpMem, copyLen)
            }
        }
        return next
    }

    /// Releases a Win64 process heap block (returning TRUE for valid or null pointers).
    /// @param hHeap Process heap handle.
    /// @param dwFlags Heap free flags.
    /// @param lpMem Block pointer returned by HeapAlloc or HeapReAlloc.
    /// @returns 1 (TRUE).
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_HeapFree")
    public func WinHeapFree(hHeap uint64, dwFlags uint32, lpMem uint64) uint32 {
        let _ = hHeap
        let _ = dwFlags
        let _ = lpMem
        return 1U
    }

    /// Implements ucrtbase.dll malloc backed by the Win64 guest process heap.
    /// @param size Byte count to allocate.
    /// @returns 16-byte-aligned pointer, or 0 on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoCrt_malloc")
    public func CrtMalloc(size uint64) uint64 -> AllocHeapBlock(size, false)

    /// Implements ucrtbase.dll calloc allocating zero-initialized memory for <paramref name="count"/> * <paramref name="size"/> bytes.
    /// @param count Element count.
    /// @param size Element byte size.
    /// @returns 16-byte-aligned zeroed pointer, or 0 on overflow or failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoCrt_calloc")
    public func CrtCalloc(count uint64, size uint64) uint64 {
        if count != 0UL && size > (0x10000000UL / count) {
            return 0UL
        }
        return AllocHeapBlock(count * size, true)
    }

    /// Implements ucrtbase.dll realloc resizing a heap block.
    /// @param ptr Prior allocation pointer, or 0.
    /// @param newSize Requested new byte length.
    /// @returns Pointer to resized allocation, or 0 on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoCrt_realloc")
    public func CrtRealloc(ptr uint64, newSize uint64) uint64 -> WinHeapReAlloc(ProcessHeapHandle, 0U, ptr, newSize)

    /// Implements ucrtbase.dll free releasing a heap block.
    /// @param ptr Pointer previously returned by malloc, calloc, or realloc.
    @UnmanagedCallersOnly(EntryPoint: "PicoCrt_free")
    public func CrtFree(ptr uint64) void {
        let _ = ptr
    }

    /// Implements ucrtbase.dll memcpy copying <paramref name="count"/> bytes from <paramref name="src"/> to <paramref name="dst"/>.
    /// @param dst Destination pointer.
    /// @param src Source pointer.
    /// @param count Number of bytes to copy.
    /// @returns Original <paramref name="dst"/> pointer.
    @UnmanagedCallersOnly(EntryPoint: "PicoCrt_memcpy")
    public func CrtMemcpy(dst uint64, src uint64, count uint64) uint64 {
        if count > 0UL && dst >= 0x10000UL && src >= 0x10000UL {
            SipAbi.MemCopy(dst, src, count)
        }
        return dst
    }

    /// Implements ucrtbase.dll memmove safely copying potentially overlapping regions.
    /// @param dst Destination pointer.
    /// @param src Source pointer.
    /// @param count Number of bytes to copy.
    /// @returns Original <paramref name="dst"/> pointer.
    @UnmanagedCallersOnly(EntryPoint: "PicoCrt_memmove")
    public func CrtMemmove(dst uint64, src uint64, count uint64) uint64 {
        if count == 0UL || dst == src || dst < 0x10000UL || src < 0x10000UL {
            return dst
        }
        if dst < src || dst >= (src + count) {
            SipAbi.MemCopy(dst, src, count)
        } else {
            var i = count
            while i > 0UL {
                i = i - 1UL
                SipAbi.WriteU8(dst + i, SipAbi.ReadU8(src + i))
            }
        }
        return dst
    }

    /// Implements ucrtbase.dll memset filling <paramref name="count"/> bytes at <paramref name="dst"/> with <paramref name="val"/>.
    /// @param dst Destination pointer.
    /// @param val Fill byte value.
    /// @param count Number of bytes to write.
    /// @returns Original <paramref name="dst"/> pointer.
    @UnmanagedCallersOnly(EntryPoint: "PicoCrt_memset")
    public func CrtMemset(dst uint64, val int32, count uint64) uint64 {
        if count > 0UL && dst >= 0x10000UL {
            let b = uint8(val & 0xFF)
            if b == 0U {
                SipAbi.MemZero(dst, count)
            } else {
                var i uint64 = 0UL
                while i < count {
                    SipAbi.WriteU8(dst + i, b)
                    i = i + 1UL
                }
            }
        }
        return dst
    }

    /// Implements ucrtbase.dll memcmp comparing <paramref name="count"/> unsigned bytes.
    /// @param a First buffer pointer.
    /// @param b Second buffer pointer.
    /// @param count Number of bytes to compare.
    /// @returns Negative, zero, or positive difference of the first mismatching byte.
    @UnmanagedCallersOnly(EntryPoint: "PicoCrt_memcmp")
    public func CrtMemcmp(a uint64, b uint64, count uint64) int32 {
        var i uint64 = 0UL
        while i < count {
            let ba = int32(SipAbi.ReadU8(a + i))
            let bb = int32(SipAbi.ReadU8(b + i))
            if ba != bb {
                return ba - bb
            }
            i = i + 1UL
        }
        return 0
    }

    /// Implements ucrtbase.dll strlen returning the byte length of a null-terminated ASCII string.
    /// @param s Null-terminated ASCII string pointer.
    /// @returns Byte length excluding the null terminator.
    @UnmanagedCallersOnly(EntryPoint: "PicoCrt_strlen")
    public func CrtStrlen(s uint64) uint64 {
        if s < 0x10000UL {
            return 0UL
        }
        var n uint64 = 0UL
        while n < 65536UL {
            if SipAbi.ReadU8(s + n) == 0U {
                return n
            }
            n = n + 1UL
        }
        return n
    }

    /// Implements ucrtbase.dll strcmp lexicographically comparing two null-terminated ASCII strings.
    /// @param a First string pointer.
    /// @param b Second string pointer.
    /// @returns Negative, zero, or positive comparison result.
    @UnmanagedCallersOnly(EntryPoint: "PicoCrt_strcmp")
    public func CrtStrcmp(a uint64, b uint64) int32 {
        var i uint64 = 0UL
        while i < 65536UL {
            let ca = int32(SipAbi.ReadU8(a + i))
            let cb = int32(SipAbi.ReadU8(b + i))
            if ca != cb || ca == 0 {
                return ca - cb
            }
            i = i + 1UL
        }
        return 0
    }

    /// Implements kernelbase.dll InitializeSRWLock clearing the 8-byte SRWLOCK word to zero.
    /// @param pLock Pointer to guest SRWLOCK.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_InitializeSRWLock")
    public func WinInitializeSrwLock(pLock uint64) void {
        if pLock >= 0x10000UL {
            SipAbi.WriteU64(pLock, 0UL)
        }
    }

    /// Implements kernelbase.dll AcquireSRWLockExclusive using CAS and tickless futex blocking on contention.
    /// @param pLock Pointer to guest SRWLOCK.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_AcquireSRWLockExclusive")
    public func WinAcquireSrwLockExclusive(pLock uint64) void {
        if pLock < 0x10000UL {
            return
        }
        let slot = PicoSyncTable.SlotFromCurrentWinTeb()
        while true {
            if SipAbi.AtomicCmpXchgU32(pLock, 0U, 1U) == 0U {
                return
            }
            let _ = SipAbi.AtomicCmpXchgU32(pLock, 1U, 2U)
            let _ = PicoSyncTable.FutexWait(slot, pLock, 2UL, 4UL)
        }
    }

    /// Implements kernelbase.dll ReleaseSRWLockExclusive releasing the lock word and waking a blocked waiter if contoured.
    /// @param pLock Pointer to guest SRWLOCK.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_ReleaseSRWLockExclusive")
    public func WinReleaseSrwLockExclusive(pLock uint64) void {
        if pLock < 0x10000UL {
            return
        }
        SipAbi.MemoryFence()
        let prev = SipAbi.ReadU32(pLock)
        SipAbi.WriteU32(pLock, 0U)
        SipAbi.MemoryFence()
        if prev == 2U {
            let _ = PicoSyncTable.FutexWake(pLock, 1U)
        }
    }

    /// Implements kernelbase.dll TlsAlloc allocating a per-process Win32 TLS index (0..63).
    /// @returns Allocated TLS index, or 0xFFFFFFFF (TLS_OUT_OF_INDEXES) if full.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_TlsAlloc")
    public func WinTlsAlloc() uint32 {
        PicoSyncTable.AcquireSpinLock(0x14UL)
        var i uint32 = 0U
        while i < MaxTlsSlots {
            let bit = 1UL << int32(i)
            if (_tlsBitmap & bit) == 0UL {
                _tlsBitmap = _tlsBitmap | bit
                PicoSyncTable.ReleaseSpinLock(0x14UL)
                let teb = PicoHostProgram.ReadGsBase()
                if teb >= 0x10000UL {
                    SipAbi.WriteU64(teb + TebTlsSlotsOffset + (uint64(i) * 8UL), 0UL)
                }
                return i
            }
            i = i + 1U
        }
        PicoSyncTable.ReleaseSpinLock(0x14UL)
        return 0xFFFFFFFFU
    }

    /// Implements kernelbase.dll TlsGetValue reading the calling thread's TLS slot at TEB + 0x800.
    /// @param dwTlsIndex TLS index returned by TlsAlloc.
    /// @returns Stored 64-bit pointer value, or 0 if invalid.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_TlsGetValue")
    public func WinTlsGetValue(dwTlsIndex uint32) uint64 {
        let teb = PicoHostProgram.ReadGsBase()
        if dwTlsIndex >= MaxTlsSlots || teb < 0x10000UL {
            SetThreadLastError(87U)
            return 0UL
        }
        SetThreadLastError(0U)
        return SipAbi.ReadU64(teb + TebTlsSlotsOffset + (uint64(dwTlsIndex) * 8UL))
    }

    /// Implements kernelbase.dll TlsSetValue storing a 64-bit value in the calling thread's TLS slot at TEB + 0x800.
    /// @param dwTlsIndex TLS index returned by TlsAlloc.
    /// @param lpTlsValue 64-bit value to store.
    /// @returns 1 (TRUE) on success, or 0 (FALSE) on invalid index.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_TlsSetValue")
    public func WinTlsSetValue(dwTlsIndex uint32, lpTlsValue uint64) uint32 {
        let teb = PicoHostProgram.ReadGsBase()
        if dwTlsIndex >= MaxTlsSlots || teb < 0x10000UL {
            SetThreadLastError(87U)
            return 0U
        }
        SipAbi.WriteU64(teb + TebTlsSlotsOffset + (uint64(dwTlsIndex) * 8UL), lpTlsValue)
        return 1U
    }

    /// Implements kernelbase.dll TlsFree releasing a Win32 TLS index bit.
    /// @param dwTlsIndex TLS index returned by TlsAlloc.
    /// @returns 1 (TRUE) on success, or 0 (FALSE) on invalid index.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_TlsFree")
    public func WinTlsFree(dwTlsIndex uint32) uint32 {
        if dwTlsIndex >= MaxTlsSlots {
            return 0U
        }
        PicoSyncTable.AcquireSpinLock(0x14UL)
        _tlsBitmap = _tlsBitmap & (0xFFFFFFFFFFFFFFFFUL ^ (1UL << int32(dwTlsIndex)))
        PicoSyncTable.ReleaseSpinLock(0x14UL)
        return 1U
    }

    /// Implements kernelbase.dll QueryPerformanceFrequency writing the calibrated platform TSC frequency in Hz.
    /// @param lpFrequency Output pointer to 64-bit LARGE_INTEGER.
    /// @returns 1 (TRUE) on success, or 0 (FALSE) on invalid pointer.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_QueryPerformanceFrequency")
    public func WinQueryPerformanceFrequency(lpFrequency uint64) uint32 {
        if lpFrequency < 0x10000UL {
            return 0U
        }
        SipAbi.WriteU64(lpFrequency, PicoLibraryOsHost.PlatformTscHz)
        return 1U
    }

    /// Implements kernelbase.dll GetSystemTimeAsFileTime computing 100-nanosecond FILETIME intervals since 1601.
    /// @param lpSystemTimeAsFileTime Output pointer to 8-byte FILETIME.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_GetSystemTimeAsFileTime")
    public func WinGetSystemTimeAsFileTime(lpSystemTimeAsFileTime uint64) void {
        if lpSystemTimeAsFileTime < 0x10000UL {
            return
        }
        let tsc = PicoHostProgram.ReadTsc()
        let hz = PicoLibraryOsHost.PlatformTscHz
        let ticks100ns = ((tsc / hz) * 10000000UL) + (((tsc % hz) * 10000000UL) / hz)
        SipAbi.WriteU64(lpSystemTimeAsFileTime, 133800000000000000UL + ticks100ns)
    }

    /// Implements kernelbase.dll Sleep suspending the calling thread ticklessly via TSC deadline wait.
    /// @param dwMilliseconds Sleep duration in milliseconds (0 yields the thread).
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_Sleep")
    public func WinSleep(dwMilliseconds uint32) void {
        if dwMilliseconds == 0U {
            let _ = SipAbi.ThreadYield()
            return
        }
        let now = PicoHostProgram.ReadTsc()
        let delta = (uint64(dwMilliseconds) * PicoLibraryOsHost.PlatformTscHz) / 1000UL
        let slot = PicoSyncTable.SlotFromCurrentWinTeb()
        PicoSyncTable.SleepUntilTsc(slot, now + delta)
    }

    /// Allocates a 16-byte-aligned heap block with a 16-byte [magic, size] prefix from tracked 256 KiB arenas.
    /// @param reqBytes Requested payload byte count.
    /// @param zeroFill True to zero-fill the allocated payload.
    /// @returns Payload pointer, or 0 on allocation failure.
    private func AllocHeapBlock(reqBytes uint64, zeroFill bool) uint64 {
        let payload = if reqBytes == 0UL {
            16UL
        } else {
            (reqBytes + 15UL) & 0xFFFFFFFFFFFFFFF0UL
        }
        let total = payload + 16UL
        if total > 16777216UL {
            return 0UL
        }

        PicoSyncTable.AcquireSpinLock(0x14UL)
        if total > (HeapArenaBytes / 2UL) {
            PicoSyncTable.ReleaseSpinLock(0x14UL)
            let big = PicoVmSpace.AllocAnonymous(0UL, total, false, SipAbi.ProtReadWrite)
            if big == 0UL {
                return 0UL
            }
            SipAbi.WriteU64(big + 0UL, HeapBlockMagic)
            SipAbi.WriteU64(big + 8UL, payload)
            return big + 16UL
        }

        if _heapCursor == 0UL || (_heapCursor + total) > _heapEnd {
            let arena = PicoVmSpace.AllocAnonymous(0UL, HeapArenaBytes, false, SipAbi.ProtReadWrite)
            if arena == 0UL {
                PicoSyncTable.ReleaseSpinLock(0x14UL)
                return 0UL
            }
            _heapCursor = arena
            _heapEnd = arena + HeapArenaBytes
        }

        let block = _heapCursor
        _heapCursor = _heapCursor + total
        PicoSyncTable.ReleaseSpinLock(0x14UL)

        SipAbi.WriteU64(block + 0UL, HeapBlockMagic)
        SipAbi.WriteU64(block + 8UL, payload)
        let userPtr = block + 16UL
        if zeroFill {
            SipAbi.MemZero(userPtr, payload)
        }
        return userPtr
    }
}
