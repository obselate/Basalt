package Basalt.Sip.PicoHost

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Multi-thread Pico-process thread registry and tickless futex / WaitOnAddress synchronization table.
public shared class PicoSyncTable {
    /// Maximum concurrent guest threads supported inside one Pico-process.
    public const MaxThreads int32 = 8

    /// Virtual base address for per-thread 4 KB PicoTrapFrame VMOs (slot 0 matches PicoHostProgram.TrapFrameVaddr).
    public const TrapFrameArrayBase uint64 = 0x0000007001100000UL

    /// Virtual base address for per-thread 64 KB guard-paged handler stack regions (16 KB mapped at +0x1000).
    public const HandlerStackArrayBase uint64 = 0x0000007001200000UL

    /// Virtual base address for per-thread 4 KB Windows TEB VMOs (slot 0 matches ElfPeGuestLoader.GuestTebBase).
    public const GuestTebArrayBase uint64 = 0x0000006000100000UL

    /// Virtual base address for per-thread 128 KB guard-paged Windows worker stack regions (64 KB mapped at +0x1000).
    public const WinWorkerStackArrayBase uint64 = 0x0000006000200000UL

    /// Byte stride between adjacent guard-paged handler stack regions (64 KB).
    private const StackSlotStride uint64 = 0x10000UL

    /// Byte stride between adjacent guard-paged Windows worker stack regions (128 KB).
    private const WinStackSlotStride uint64 = 0x20000UL

    /// Byte size of each mapped handler stack VMO (16 KB).
    private const StackBytes uint64 = 16384UL

    /// Byte size of each mapped Windows worker stack VMO (64 KB).
    private const WinWorkerStackBytes uint64 = 65536UL

    /// Cumulative count of worker threads spawned via Linux clone or Windows CreateThread.
    public var SpawnedWorkerCount uint64 = 0UL

    /// Shared Windows PEB virtual address stored in TEB+0x60 for spawned Win64 threads.
    public var SharedPebAddr uint64 = 0UL

    /// Spinlock VMO virtual base for CAS atomic locks guarding PicoHost tables.
    private var _lockWordBase uint64 = 0UL

    /// Root VMO backing PicoHost atomic lock words.
    private var _lockVmo uint64 = 0UL

    /// Virtual base address for PicoHost atomic spinlock words.
    private const LockVmoBase uint64 = 0x0000007001080000UL

    /// Per-slot active flags (0=free, 1=active, 2=exited awaiting cleanup).
    private var _slotState[]uint32 = [8]uint32{}

    /// Per-slot guest thread kind (1=Linux clone, 2=Win64 CreateThread).
    private var _slotKind[]uint32 = [8]uint32{}

    /// Per-slot numeric guest thread identifier (TID).
    private var _slotTid[]uint32 = [8]uint32{}

    /// Per-slot kernel Thread capability handles returned by Call 7 ThreadSpawn.
    private var _slotKernelThread[]uint64 = [8]uint64{}

    /// Per-slot PicoTrapFrame 4 KB VMO handles.
    private var _slotTfVmo[]uint64 = [8]uint64{}

    /// Per-slot 16 KB handler stack VMO handles.
    private var _slotHandlerStackVmo[]uint64 = [8]uint64{}

    /// Per-slot 4 KB Windows TEB VMO handles.
    private var _slotTebVmo[]uint64 = [8]uint64{}

    /// Per-slot 16 KB Windows guest worker stack VMO handles.
    private var _slotWinStackVmo[]uint64 = [8]uint64{}

    /// Per-slot 4 KB tickless wait channel ring VMOs.
    private var _waitRingVmo[]uint64 = [8]uint64{}

    /// Per-slot tickless wait channel receive endpoints.
    private var _waitRecvEp[]uint64 = [8]uint64{}

    /// Per-slot tickless wait channel send endpoints.
    private var _waitSendEp[]uint64 = [8]uint64{}

    /// Per-slot active wait address for futex and WaitOnAddress, or 0 when not waiting.
    private var _waitAddr[]uint64 = [8]uint64{}

    /// Per-slot active futex bitset mask for FUTEX_WAIT_BITSET and FUTEX_WAKE_BITSET.
    private var _waitMask[]uint32 = [8]uint32{}

    /// Per-slot Linux sigaltstack ss_sp base pointers.
    private var _altStackSp[]uint64 = [8]uint64{}

    /// Per-slot Linux sigaltstack ss_flags values (SS_DISABLE=2 initially).
    private var _altStackFlags[]uint32 = [8]uint32{}

    /// Per-slot Linux sigaltstack ss_size byte lengths.
    private var _altStackSize[]uint64 = [8]uint64{}

    /// Per-slot Linux CLONE_CHILD_CLEARTID address cleared and woken on thread exit.
    private var _clearTidAddr[]uint64 = [8]uint64{}

    /// Per-slot Win64 worker entry point address.
    private var _winStartAddr[]uint64 = [8]uint64{}

    /// Per-slot Win64 worker initial guest RSP.
    private var _winStartRsp[]uint64 = [8]uint64{}

    /// Per-slot Win64 worker lpParameter passed in RCX.
    private var _winStartParam[]uint64 = [8]uint64{}

    /// Per-slot kernel thread handle closed-by-guest flag (1 when Win64 CloseHandle already closed it).
    private var _slotHandleClosed[]uint32 = [8]uint32{}

    /// Maximum concurrently open synthetic Win32 event handles (0x300..0x30F).
    public const MaxWinEvents int32 = 16

    /// Synthetic Win32 event handle base (0x300 + event slot).
    public const WinEventHandleBase uint64 = 0x300UL

    /// Per-event active flags (0=free, 1=active).
    private var _winEventActive[]uint32 = [16]uint32{}

    /// Per-event manual-reset flags (1=manual reset, 0=auto reset).
    private var _winEventManual[]uint32 = [16]uint32{}

    /// Monotonic guest thread identifier generator.
    private var _nextTid uint32 = 1002U

    /// Returns the Ring-3 executable entry address of PicoWorkerThreadStart.
    /// @returns User-executable instruction pointer of PicoWorkerThreadStart.
    @DllImport("sip_abi", EntryPoint: "PicoGetWorkerThreadStartAddr")
    public func GetWorkerThreadStartAddr() uint64;

    /// Returns the Ring-3 executable address of PicoWinThreadExitThunk.
    /// @returns User-executable instruction pointer of PicoWinThreadExitThunk.
    @DllImport("sip_abi", EntryPoint: "PicoGetWinThreadExitThunkAddr")
    public func GetWinThreadExitThunkAddr() uint64;

    /// Resumes a cloned Linux child thread from its pre-populated PicoTrapFrame with RAX=0.
    /// @param childTfVaddr Mapped virtual base address of the child PicoTrapFrame.
    /// @returns Zero once the child thread exits via sys_exit.
    @DllImport("sip_abi", EntryPoint: "PicoEnterLinuxCloneChild")
    public func EnterLinuxCloneChild(childTfVaddr uint64) uint64;

    /// Enters a spawned Win64 thread routine at entryRip with guestRsp, TEB GS_BASE, and lpParameter in RCX.
    /// @param entryRip Guest thread routine instruction pointer.
    /// @param guestRsp Initial guest RSP pointing at PicoWinThreadExitThunk.
    /// @param tfVaddr Mapped virtual base address of the worker PicoTrapFrame.
    /// @param paramRcx Guest lpParameter value loaded into RCX.
    /// @returns Zero once the worker returns or calls NtTerminateThread.
    @DllImport("sip_abi", EntryPoint: "PicoEnterWinThread")
    public func EnterWinThread(entryRip uint64, guestRsp uint64, tfVaddr uint64, paramRcx uint64) uint64;

    /// Acquires one of the 4 KB-backed 32-bit atomic CAS spinlocks by byte offset (0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18).
    /// @param lockByteOffset 4-byte-aligned offset inside LockVmoBase.
    public func AcquireSpinLock(lockByteOffset uint64) void {
        if _lockWordBase == 0UL {
            return
        }
        let addr = _lockWordBase + lockByteOffset
        while SipAbi.AtomicCmpXchgU32(addr, 0U, 1U) != 0U {
            SipAbi.SpinPause()
        }
    }

    /// Releases an atomic CAS spinlock acquired via AcquireSpinLock.
    /// @param lockByteOffset 4-byte-aligned offset inside LockVmoBase.
    public func ReleaseSpinLock(lockByteOffset uint64) void {
        if _lockWordBase == 0UL {
            return
        }
        SipAbi.MemoryFence()
        SipAbi.WriteU32(_lockWordBase + lockByteOffset, 0U)
    }

    /// Initializes the atomic lock VMO and main thread slot 0 resources (trap frame, handler stack, and tickless wait channel).
    /// @param guestKind Active personality (1=Linux ELF64, 2=Win64 PE32+).
    /// @param mainTid Initial guest thread identifier for slot 0.
    /// @returns True when all slot 0 resources initialized cleanly.
    public func InitializeMainThread(guestKind uint64, mainTid uint32) bool {
        SpawnedWorkerCount = 0UL
        SharedPebAddr = 0UL
        _nextTid = mainTid + 1U

        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out _lockVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _lockVmo,
            LockVmoBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            return false
        }
        SipAbi.MemZero(LockVmoBase, 4096UL)
        _lockWordBase = LockVmoBase

        var i int32 = 0
        while i < MaxThreads {
            _slotState[i] = 0U
            _slotKind[i] = 0U
            _slotTid[i] = 0U
            _slotKernelThread[i] = 0UL
            _slotTfVmo[i] = 0UL
            _slotHandlerStackVmo[i] = 0UL
            _slotTebVmo[i] = 0UL
            _slotWinStackVmo[i] = 0UL
            _waitRingVmo[i] = 0UL
            _waitRecvEp[i] = 0UL
            _waitSendEp[i] = 0UL
            _waitAddr[i] = 0UL
            _waitMask[i] = 0xFFFFFFFFU
            _altStackSp[i] = 0UL
            _altStackFlags[i] = 2U
            _altStackSize[i] = 0UL
            _clearTidAddr[i] = 0UL
            _winStartAddr[i] = 0UL
            _winStartRsp[i] = 0UL
            _winStartParam[i] = 0UL
            _slotHandleClosed[i] = 0U
            i = i + 1
        }

        var evIdx int32 = 0
        while evIdx < MaxWinEvents {
            _winEventActive[evIdx] = 0U
            _winEventManual[evIdx] = 0U
            evIdx = evIdx + 1
        }

        if !AllocateSlotCoreResources(0) {
            return false
        }
        _slotState[0] = 1U
        _slotKind[0] = uint32(guestKind)
        _slotTid[0] = mainTid
        return true
    }

    /// Computes the Pico thread slot index (0..7) corresponding to a PicoTrapFrame virtual address.
    /// @param tfAddr Active PicoTrapFrame virtual base address.
    /// @returns Zero-based slot index (0..7).
    public func SlotFromTrapFrame(tfAddr uint64) int32 {
        if tfAddr < TrapFrameArrayBase {
            return 0
        }
        let idx = int32((tfAddr - TrapFrameArrayBase) >> 12)
        if idx < 0 || idx >= MaxThreads {
            return 0
        }
        return idx
    }

    /// Computes the Pico thread slot index (0..7) for the calling Win64 thread via GS_BASE TEB lookup.
    /// @returns Zero-based slot index (0..7).
    public func SlotFromCurrentWinTeb() int32 {
        let teb = PicoHostProgram.ReadGsBase()
        if teb < GuestTebArrayBase {
            return 0
        }
        let idx = int32((teb - GuestTebArrayBase) >> 12)
        if idx < 0 || idx >= MaxThreads {
            return 0
        }
        return idx
    }

    /// Returns the guest TID associated with <paramref name="slot"/>.
    /// @param slot Zero-based Pico thread slot index.
    /// @returns Numeric guest thread identifier.
    public func GetSlotTid(slot int32) uint32 {
        if slot < 0 || slot >= MaxThreads {
            return 1001U
        }
        return _slotTid[slot]
    }

    /// Updates the Linux clear-child-TID pointer for <paramref name="slot"/> (sys_set_tid_address) and returns the thread TID.
    /// @param slot Zero-based calling Pico thread slot index.
    /// @param tidPtr Guest address cleared and futex-woken on thread exit.
    /// @returns Calling thread numeric TID.
    public func SetSlotClearTid(slot int32, tidPtr uint64) uint32 {
        if slot < 0 || slot >= MaxThreads {
            return 1001U
        }
        _clearTidAddr[slot] = tidPtr
        return _slotTid[slot]
    }

    /// Implements per-thread Linux sigaltstack (syscall 131) state queries and updates.
    /// @param slot Zero-based calling Pico thread slot index.
    /// @param ssPtr Optional new stack_t pointer (24 bytes), or 0.
    /// @param oldSsPtr Optional previous stack_t output pointer (24 bytes), or 0.
    /// @returns 0 on success, or -22 (-EINVAL) on invalid slot.
    public func HandleSigAltStack(slot int32, ssPtr uint64, oldSsPtr uint64) int64 {
        if slot < 0 || slot >= MaxThreads {
            return -22L
        }
        if oldSsPtr >= 0x10000UL {
            SipAbi.WriteU64(oldSsPtr + 0x00UL, _altStackSp[slot])
            SipAbi.WriteU32(oldSsPtr + 0x08UL, _altStackFlags[slot])
            SipAbi.WriteU32(oldSsPtr + 0x0CUL, 0U)
            SipAbi.WriteU64(oldSsPtr + 0x10UL, _altStackSize[slot])
        }
        if ssPtr >= 0x10000UL {
            let fl = SipAbi.ReadU32(ssPtr + 0x08UL)
            if (fl & 2U) != 0U {
                _altStackSp[slot] = 0UL
                _altStackFlags[slot] = 2U
                _altStackSize[slot] = 0UL
            } else {
                _altStackSp[slot] = SipAbi.ReadU64(ssPtr + 0x00UL)
                _altStackFlags[slot] = 0U
                _altStackSize[slot] = SipAbi.ReadU64(ssPtr + 0x10UL)
            }
        }
        return 0L
    }

    /// Spawns a concurrent Linux ELF64 worker thread via Call 7 ThreadSpawn cloning parent GPRs with RAX=0.
    /// @param parentTfAddr Parent thread PicoTrapFrame virtual address.
    /// @param childStack Guest child stack pointer passed to sys_clone.
    /// @param parentTidPtr Optional parent TID output pointer (when CLONE_PARENT_SETTID set).
    /// @param childTidPtr Optional child clear-TID pointer (when CLONE_CHILD_CLEARTID set).
    /// @param childTls Optional child FS_BASE TLS pointer (when CLONE_SETTLS set).
    /// @param cloneFlags Linux clone flags bitmask.
    /// @returns Positive child TID on success, or negative Linux errno on failure.
    public func SpawnLinuxCloneThread(
        parentTfAddr uint64,
        childStack uint64,
        parentTidPtr uint64,
        childTidPtr uint64,
        childTls uint64,
        cloneFlags uint64
    ) uint64 {
        if childStack < 0x10000UL || childStack >= 0x00007FFFFFFF0000UL {
            return 0xFFFFFFFFFFFFFFEAUL
        }

        AcquireSpinLock(0x00UL)
        let slot = FindFreeSlotLocked()
        if slot < 0 {
            ReleaseSpinLock(0x00UL)
            return 0xFFFFFFFFFFFFFFF5UL
        }
        let tid = _nextTid
        _nextTid = _nextTid + 1U
        _slotState[slot] = 1U
        _slotKind[slot] = 1U
        _slotTid[slot] = tid
        _slotHandleClosed[slot] = 0U
        ReleaseSpinLock(0x00UL)

        if !AllocateSlotCoreResources(slot) {
            AcquireSpinLock(0x00UL)
            _slotState[slot] = 0U
            ReleaseSpinLock(0x00UL)
            return 0xFFFFFFFFFFFFFFF4UL
        }

        let childTf = TrapFrameArrayBase + (uint64(slot) * 4096UL)
        SipAbi.MemCopy(childTf, parentTfAddr, 0x90UL)
        SipAbi.WriteU64(childTf + 0x00UL, 0UL)
        SipAbi.WriteU64(childTf + 0x80UL, childStack)
        let hsTop = HandlerStackArrayBase + (uint64(slot) * StackSlotStride) + 4096UL + StackBytes
        SipAbi.WriteU64(childTf + 0x90UL, hsTop)
        SipAbi.WriteU32(childTf + 0x98UL, 0U)
        SipAbi.WriteU32(childTf + 0x9CUL, 0U)
        if (cloneFlags & 0x00080000UL) != 0UL {
            SipAbi.WriteU64(childTf + 0xC0UL, childTls)
        } else {
            SipAbi.WriteU64(childTf + 0xC0UL, PicoHostProgram.ReadFsBase())
        }
        SipAbi.WriteU64(childTf + 0xC8UL, 0UL)

        if (cloneFlags & 0x00100000UL) != 0UL && parentTidPtr != 0UL {
            SipAbi.WriteU32(parentTidPtr, tid)
        }
        if (cloneFlags & 0x01200000UL) != 0UL && childTidPtr != 0UL {
            SipAbi.WriteU32(childTidPtr, tid)
        }
        if (cloneFlags & 0x00200000UL) != 0UL && childTidPtr != 0UL {
            _clearTidAddr[slot] = childTidPtr
        } else {
            _clearTidAddr[slot] = 0UL
        }
        SipAbi.MemoryFence()

        var kernelTh uint64 = 0UL
        let st = SipAbi.ThreadSpawn(0UL, GetWorkerThreadStartAddr(), 0UL, uint64(slot), out kernelTh)
        if st != 0L || kernelTh == 0UL {
            AcquireSpinLock(0x00UL)
            _slotState[slot] = 0U
            ReleaseSpinLock(0x00UL)
            return 0xFFFFFFFFFFFFFFF4UL
        }

        _slotKernelThread[slot] = kernelTh
        let _ = SipAbi.AtomicAddU64(_lockWordBase + 0x40UL, 1UL)
        SpawnedWorkerCount = SipAbi.ReadU64(_lockWordBase + 0x40UL)
        return uint64(tid)
    }

    /// Spawns a concurrent Windows 64-bit guest thread via Call 7 ThreadSpawn with dedicated guard-paged stack and TEB.
    /// @param startAddr Guest LPTHREAD_START_ROUTINE instruction pointer.
    /// @param param Guest lpParameter value passed in RCX.
    /// @param outTid Receives the allocated numeric Win64 thread identifier.
    /// @returns Synthetic Win32 thread handle (0x200 + slot), or 0 on failure.
    public func SpawnWin64Thread(startAddr uint64, param uint64, out outTid uint32) uint64 {
        outTid = 0U
        if startAddr < 0x10000UL || startAddr >= 0x00007FFFFFFF0000UL {
            return 0UL
        }

        AcquireSpinLock(0x00UL)
        let slot = FindFreeSlotLocked()
        if slot < 0 {
            ReleaseSpinLock(0x00UL)
            return 0UL
        }
        let tid = _nextTid
        _nextTid = _nextTid + 1U
        _slotState[slot] = 1U
        _slotKind[slot] = 2U
        _slotTid[slot] = tid
        _slotHandleClosed[slot] = 0U
        ReleaseSpinLock(0x00UL)

        if !AllocateSlotCoreResources(slot) {
            AcquireSpinLock(0x00UL)
            _slotState[slot] = 0U
            ReleaseSpinLock(0x00UL)
            return 0UL
        }

        let tebAddr = GuestTebArrayBase + (uint64(slot) * 4096UL)
        let stackBase = WinWorkerStackArrayBase + (uint64(slot) * WinStackSlotStride) + 4096UL
        var mapped uint64 = 0UL
        var tebVmo uint64 = 0UL
        var stkVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out tebVmo) != 0L || SipAbi.VmoMap(
            0UL,
            tebVmo,
            tebAddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(WinWorkerStackBytes, out stkVmo) != 0L || SipAbi.VmoMap(
            0UL,
            stkVmo,
            stackBase,
            0UL,
            WinWorkerStackBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if tebVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, tebVmo, tebAddr, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(tebVmo, 1UL)
            }
            if stkVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, stkVmo, stackBase, 0UL, WinWorkerStackBytes)
                let _ = SipAbi.CapRevoke(stkVmo, 1UL)
            }
            AcquireSpinLock(0x00UL)
            _slotState[slot] = 0U
            ReleaseSpinLock(0x00UL)
            return 0UL
        }

        _slotTebVmo[slot] = tebVmo
        _slotWinStackVmo[slot] = stkVmo

        let stackTop = stackBase + WinWorkerStackBytes
        SipAbi.WriteU64(tebAddr + 0x08UL, stackTop)
        SipAbi.WriteU64(tebAddr + 0x10UL, stackBase)
        SipAbi.WriteU64(tebAddr + 0x30UL, tebAddr)
        SipAbi.WriteU64(tebAddr + 0x40UL, 4000UL)
        SipAbi.WriteU64(tebAddr + 0x48UL, uint64(tid))
        SipAbi.WriteU64(tebAddr + 0x60UL, SharedPebAddr)

        let initRsp = stackTop - 40UL
        SipAbi.WriteU64(initRsp, GetWinThreadExitThunkAddr())

        let childTf = TrapFrameArrayBase + (uint64(slot) * 4096UL)
        let hsTop = HandlerStackArrayBase + (uint64(slot) * StackSlotStride) + 4096UL + StackBytes
        SipAbi.WriteU64(childTf + 0x90UL, hsTop)
        SipAbi.WriteU32(childTf + 0x98UL, 0U)
        SipAbi.WriteU32(childTf + 0x9CUL, 0U)
        SipAbi.WriteU64(childTf + 0xC0UL, 0UL)
        SipAbi.WriteU64(childTf + 0xC8UL, tebAddr)

        _winStartAddr[slot] = startAddr
        _winStartRsp[slot] = initRsp
        _winStartParam[slot] = param
        SipAbi.MemoryFence()

        var kernelTh uint64 = 0UL
        let st = SipAbi.ThreadSpawn(0UL, GetWorkerThreadStartAddr(), 0UL, uint64(slot), out kernelTh)
        if st != 0L || kernelTh == 0UL {
            AcquireSpinLock(0x00UL)
            _slotState[slot] = 0U
            ReleaseSpinLock(0x00UL)
            return 0UL
        }

        _slotKernelThread[slot] = kernelTh
        let _ = SipAbi.AtomicAddU64(_lockWordBase + 0x40UL, 1UL)
        SpawnedWorkerCount = SipAbi.ReadU64(_lockWordBase + 0x40UL)
        outTid = tid
        return 0x200UL + uint64(slot)
    }

    /// Waits ticklessly on a Win32 thread handle (0x200 + slot) via Call 9 WaitSetWait on its kernel Thread capability.
    /// @param winThreadHandle Synthetic Win32 thread handle returned by SpawnWin64Thread.
    /// @returns 0 (WAIT_OBJECT_0) on success, or 0xFFFFFFFF (WAIT_FAILED) on invalid handle.
    public func WaitForWinThreadHandle(winThreadHandle uint64) uint32 {
        if winThreadHandle < 0x200UL || winThreadHandle >= (0x200UL + uint64(MaxThreads)) {
            return 0xFFFFFFFFU
        }
        let slot = int32(winThreadHandle - 0x200UL)
        let kth = _slotKernelThread[slot]
        if kth == 0UL || _slotHandleClosed[slot] != 0U {
            return 0xFFFFFFFFU
        }
        var waitIdx uint64 = 0UL
        let st = SipAbi.WaitSetWait(0UL, kth, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
        if st != 0L {
            return 0xFFFFFFFFU
        }
        return 0U
    }

    /// Allocates a synthetic Win32 event handle (0x300..0x30F) backed by an atomic word in LockVmoBase for tickless waits.
    /// @param manualReset True for manual-reset event, false for auto-reset event.
    /// @param initialState True to create the event in the signaled state.
    /// @returns Synthetic Win32 event handle, or 0 when the event table is full.
    public func CreateWinEvent(manualReset bool, initialState bool) uint64 {
        AcquireSpinLock(0x00UL)
        var slot int32 = -1
        var i int32 = 0
        while i < MaxWinEvents {
            if _winEventActive[i] == 0U {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            ReleaseSpinLock(0x00UL)
            return 0UL
        }
        _winEventActive[slot] = 1U
        _winEventManual[slot] = if manualReset {
            1U
        } else {
            0U
        }
        let wordAddr = _lockWordBase + 0x100UL + (uint64(slot) * 4UL)
        SipAbi.WriteU32(
            wordAddr,
            if initialState {
                1U
            } else {
                0U
            }
        )
        SipAbi.MemoryFence()
        ReleaseSpinLock(0x00UL)
        return WinEventHandleBase + uint64(slot)
    }

    /// Signals a synthetic Win32 event handle and wakes all blocked waiters ticklessly.
    /// @param eventHandle Synthetic Win32 event handle (0x300..0x30F).
    /// @returns True when the event handle was valid and signaled.
    public func SetWinEvent(eventHandle uint64) bool {
        if eventHandle < WinEventHandleBase || eventHandle >= (WinEventHandleBase + uint64(MaxWinEvents)) {
            return false
        }
        let slot = int32(eventHandle - WinEventHandleBase)
        if _winEventActive[slot] == 0U {
            return false
        }
        let wordAddr = _lockWordBase + 0x100UL + (uint64(slot) * 4UL)
        SipAbi.WriteU32(wordAddr, 1U)
        SipAbi.MemoryFence()
        let _ = FutexWake(wordAddr, 2147483647U)
        return true
    }

    /// Waits ticklessly on a synthetic Win32 event handle until signaled.
    /// @param eventHandle Synthetic Win32 event handle (0x300..0x30F).
    /// @returns 0 (WAIT_OBJECT_0) when signaled, or 0xFFFFFFFF (WAIT_FAILED) on invalid handle.
    public func WaitForWinEventHandle(eventHandle uint64) uint32 {
        if eventHandle < WinEventHandleBase || eventHandle >= (WinEventHandleBase + uint64(MaxWinEvents)) {
            return 0xFFFFFFFFU
        }
        let slot = int32(eventHandle - WinEventHandleBase)
        if _winEventActive[slot] == 0U {
            return 0xFFFFFFFFU
        }
        let wordAddr = _lockWordBase + 0x100UL + (uint64(slot) * 4UL)
        let threadSlot = SlotFromCurrentWinTeb()
        while SipAbi.ReadU32(wordAddr) == 0U {
            let _ = FutexWait(threadSlot, wordAddr, 0UL, 4UL)
        }
        if _winEventManual[slot] == 0U {
            let _ = SipAbi.AtomicCmpXchgU32(wordAddr, 1U, 0U)
        }
        return 0U
    }

    /// Closes a synthetic Win32 event handle (0x300..0x30F) and releases its slot.
    /// @param eventHandle Synthetic Win32 event handle.
    /// @returns True when the handle was valid and closed.
    public func CloseWinEventHandle(eventHandle uint64) bool {
        if eventHandle < WinEventHandleBase || eventHandle >= (WinEventHandleBase + uint64(MaxWinEvents)) {
            return false
        }
        let slot = int32(eventHandle - WinEventHandleBase)
        AcquireSpinLock(0x00UL)
        if _winEventActive[slot] == 0U {
            ReleaseSpinLock(0x00UL)
            return false
        }
        _winEventActive[slot] = 0U
        _winEventManual[slot] = 0U
        SipAbi.WriteU32(_lockWordBase + 0x100UL + (uint64(slot) * 4UL), 0U)
        ReleaseSpinLock(0x00UL)
        return true
    }

    /// Closes a Win32 thread handle (0x200 + slot) by revoking its underlying kernel Thread capability.
    /// @param winThreadHandle Synthetic Win32 thread handle.
    /// @returns True when the handle was valid and closed cleanly.
    public func CloseWinThreadHandle(winThreadHandle uint64) bool {
        if winThreadHandle < 0x200UL || winThreadHandle >= (0x200UL + uint64(MaxThreads)) {
            return false
        }
        let slot = int32(winThreadHandle - 0x200UL)
        let kth = _slotKernelThread[slot]
        if kth == 0UL || _slotHandleClosed[slot] != 0U {
            return false
        }
        let _ = SipAbi.CapRevoke(kth, 0UL)
        _slotKernelThread[slot] = 0UL
        _slotHandleClosed[slot] = 1U
        return true
    }

    /// Worker thread Ring-3 entry point invoked by PicoWorkerThreadStart on a newly spawned SMP core.
    /// @param slotIdx Zero-based Pico thread slot index (1..7).
    @UnmanagedCallersOnly(EntryPoint: "PicoWorkerMain")
    public func WorkerMain(slotIdx uint64) void {
        let slot = int32(slotIdx)
        if slot <= 0 || slot >= MaxThreads {
            return
        }
        let tfVaddr = TrapFrameArrayBase + (uint64(slot) * 4096UL)
        let stubRip = PicoHostProgram.GetTrapEntryStubAddr()
        if SipAbi.PicoTrapRegister(stubRip, tfVaddr) != 0L {
            _slotState[slot] = 2U
            return
        }

        if _slotKind[slot] == 1U {
            let _ = EnterLinuxCloneChild(tfVaddr)
            let clearAddr = _clearTidAddr[slot]
            if clearAddr != 0UL {
                SipAbi.WriteU32(clearAddr, 0U)
                SipAbi.MemoryFence()
                let _ = FutexWake(clearAddr, 2147483647U)
            }
        } else if _slotKind[slot] == 2U {
            let _ = EnterWinThread(_winStartAddr[slot], _winStartRsp[slot], tfVaddr, _winStartParam[slot])
        }

        _slotState[slot] = 2U
        SipAbi.MemoryFence()
    }

    /// Blocks <paramref name="slot"/> ticklessly on Call 9 WaitSetWait while memory at <paramref name="uaddr"/> equals <paramref name="expectedVal"/>.
    /// @param slot Zero-based calling Pico thread slot index.
    /// @param uaddr Guest virtual address monitored for changes.
    /// @param expectedVal Expected value compared atomically under lock before blocking.
    /// @param valSize Comparison byte width (1, 2, 4, or 8).
    /// @returns 0 when woken or after wait, or -11 (-EAGAIN) if value already differed.
    public func FutexWait(slot int32, uaddr uint64, expectedVal uint64, valSize uint64) int64 -> FutexWaitEx(
        slot,
        uaddr,
        expectedVal,
        valSize,
        0xFFFFFFFFU,
        SipAbi.NoDeadline
    )

    /// Blocks <paramref name="slot"/> ticklessly on Call 9 WaitSetWait with bitset matching and an optional absolute TSC deadline.
    /// @param slot Zero-based calling Pico thread slot index.
    /// @param uaddr Guest virtual address monitored for changes.
    /// @param expectedVal Expected value compared atomically under lock before blocking.
    /// @param valSize Comparison byte width (1, 2, 4, or 8).
    /// @param bitset Bitmask matched against FutexWakeBitset masks.
    /// @param deadlineTsc Absolute TSC timeout deadline, or SipAbi.NoDeadline for infinite wait.
    /// @returns 0 when woken, -11 (-EAGAIN) if value differed, or -110 (-ETIMEDOUT) on timeout.
    public func FutexWaitEx(
        slot int32,
        uaddr uint64,
        expectedVal uint64,
        valSize uint64,
        bitset uint32,
        deadlineTsc uint64
    ) int64 {
        if slot < 0 || slot >= MaxThreads || uaddr < 0x10000UL || bitset == 0U {
            return -22L
        }
        AcquireSpinLock(0x04UL)
        let cur = ReadWaitValue(uaddr, valSize)
        if cur != expectedVal {
            ReleaseSpinLock(0x04UL)
            return -11L
        }
        var pollIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, _waitRecvEp[slot], 1UL, SipAbi.WaitAny, 0UL, out pollIdx)
        _waitAddr[slot] = uaddr
        _waitMask[slot] = bitset
        ReleaseSpinLock(0x04UL)

        var waitIdx uint64 = 0UL
        let waitDelta = ComputeRelativeTimeout(deadlineTsc)
        let wSt = SipAbi.WaitSetWait(0UL, _waitRecvEp[slot], 1UL, SipAbi.WaitAny, waitDelta, out waitIdx)

        AcquireSpinLock(0x04UL)
        _waitAddr[slot] = 0UL
        _waitMask[slot] = 0xFFFFFFFFU
        ReleaseSpinLock(0x04UL)
        if wSt == -11L {
            return -110L
        }
        return 0L
    }

    /// Wakes up to <paramref name="maxWake"/> threads currently blocked on <paramref name="uaddr"/> matching all bits.
    /// @param uaddr Guest virtual address being signaled.
    /// @param maxWake Maximum number of waiters to wake.
    /// @returns Number of woken waiter threads.
    public func FutexWake(uaddr uint64, maxWake uint32) uint64 -> FutexWakeBitset(uaddr, maxWake, 0xFFFFFFFFU)

    /// Wakes up to <paramref name="maxWake"/> threads blocked on <paramref name="uaddr"/> whose wait bitset overlaps <paramref name="bitset"/>.
    /// @param uaddr Guest virtual address being signaled.
    /// @param maxWake Maximum number of waiters to wake.
    /// @param bitset Bitmask compared against waiter masks.
    /// @returns Number of woken waiter threads.
    public func FutexWakeBitset(uaddr uint64, maxWake uint32, bitset uint32) uint64 {
        if uaddr < 0x10000UL || maxWake == 0U || bitset == 0U {
            return 0UL
        }
        var woken uint64 = 0UL
        AcquireSpinLock(0x04UL)
        var i int32 = 0
        while i < MaxThreads && woken < uint64(maxWake) {
            if _waitAddr[i] == uaddr && (_waitMask[i] & bitset) != 0U && _waitSendEp[i] != 0UL {
                _waitAddr[i] = 0UL
                _waitMask[i] = 0xFFFFFFFFU
                let _ = SipAbi.RingSignal(_waitSendEp[i])
                woken = woken + 1UL
            }
            i = i + 1
        }
        ReleaseSpinLock(0x04UL)
        return woken
    }

    /// Suspends the calling thread ticklessly until <paramref name="deadlineTsc"/> via Call 9 WaitSetWait.
    /// @param slot Zero-based calling Pico thread slot index.
    /// @param deadlineTsc Absolute hardware TSC deadline.
    public func SleepUntilTsc(slot int32, deadlineTsc uint64) void {
        if slot < 0 || slot >= MaxThreads || _waitRecvEp[slot] == 0UL {
            return
        }
        var pollIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, _waitRecvEp[slot], 1UL, SipAbi.WaitAny, 0UL, out pollIdx)
        let waitDelta = ComputeRelativeTimeout(deadlineTsc)
        let _ = SipAbi.WaitSetWait(0UL, _waitRecvEp[slot], 1UL, SipAbi.WaitAny, waitDelta, out pollIdx)
    }

    /// Converts an absolute hardware TSC deadline into a relative Call 9 WaitSetWait timeout delta.
    /// @param deadlineTsc Absolute TSC deadline, or SipAbi.NoDeadline for infinite wait.
    /// @returns Remaining relative TSC tick delta, 0 when already expired, or SipAbi.NoDeadline.
    private func ComputeRelativeTimeout(deadlineTsc uint64) uint64 {
        if deadlineTsc == SipAbi.NoDeadline {
            return SipAbi.NoDeadline
        }
        let now = PicoHostProgram.ReadTsc()
        if deadlineTsc <= now {
            return 0UL
        }
        return deadlineTsc - now
    }

    /// Sums reflected SYSCALL trap counts recorded across all active and completed Pico thread slots.
    /// @returns Total reflected SYSCALL traps observed in this Pico-process.
    public func CollectTotalTrapCount() uint64 {
        var total uint64 = 0UL
        var i int32 = 0
        while i < MaxThreads {
            if _slotTfVmo[i] != 0UL {
                let tf = TrapFrameArrayBase + (uint64(i) * 4096UL)
                total = total + uint64(SipAbi.ReadU32(tf + 0x9CUL))
            }
            i = i + 1
        }
        return total
    }

    /// Waits for any live worker threads to exit and releases all per-slot trap frames, stacks, TEBs, wait channels, and locks.
    public func ShutdownAllSlots() void {
        var i int32 = 1
        while i < MaxThreads {
            if _slotKernelThread[i] != 0UL {
                var idx uint64 = 0UL
                let _ = SipAbi.WaitSetWait(0UL, _slotKernelThread[i], 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)
                let _ = SipAbi.CapRevoke(_slotKernelThread[i], 0UL)
                _slotKernelThread[i] = 0UL
            }
            i = i + 1
        }

        i = 0
        while i < MaxThreads {
            if _waitRecvEp[i] != 0UL {
                let _ = SipAbi.CapRevoke(_waitRecvEp[i], 0UL)
                _waitRecvEp[i] = 0UL
            }
            if _waitSendEp[i] != 0UL {
                let _ = SipAbi.CapRevoke(_waitSendEp[i], 0UL)
                _waitSendEp[i] = 0UL
            }
            if _waitRingVmo[i] != 0UL {
                let _ = SipAbi.CapRevoke(_waitRingVmo[i], 1UL)
                _waitRingVmo[i] = 0UL
            }
            if _slotWinStackVmo[i] != 0UL {
                let stackBase = WinWorkerStackArrayBase + (uint64(i) * WinStackSlotStride) + 4096UL
                let _ = SipAbi.VmoUnmap(0UL, _slotWinStackVmo[i], stackBase, 0UL, WinWorkerStackBytes)
                let _ = SipAbi.CapRevoke(_slotWinStackVmo[i], 1UL)
                _slotWinStackVmo[i] = 0UL
            }
            if _slotTebVmo[i] != 0UL {
                let tebAddr = GuestTebArrayBase + (uint64(i) * 4096UL)
                let _ = SipAbi.VmoUnmap(0UL, _slotTebVmo[i], tebAddr, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(_slotTebVmo[i], 1UL)
                _slotTebVmo[i] = 0UL
            }
            if _slotHandlerStackVmo[i] != 0UL {
                let hsBase = HandlerStackArrayBase + (uint64(i) * StackSlotStride) + 4096UL
                let _ = SipAbi.VmoUnmap(0UL, _slotHandlerStackVmo[i], hsBase, 0UL, StackBytes)
                let _ = SipAbi.CapRevoke(_slotHandlerStackVmo[i], 1UL)
                _slotHandlerStackVmo[i] = 0UL
            }
            if _slotTfVmo[i] != 0UL {
                let tfAddr = TrapFrameArrayBase + (uint64(i) * 4096UL)
                let _ = SipAbi.VmoUnmap(0UL, _slotTfVmo[i], tfAddr, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(_slotTfVmo[i], 1UL)
                _slotTfVmo[i] = 0UL
            }
            _slotState[i] = 0U
            i = i + 1
        }

        if _lockVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _lockVmo, LockVmoBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_lockVmo, 1UL)
            _lockVmo = 0UL
            _lockWordBase = 0UL
        }
    }

    /// Allocates and maps the trap frame, guard-paged handler stack, and tickless wait channel for <paramref name="slot"/>.
    /// @param slot Zero-based Pico thread slot index (0..7).
    /// @returns True when all core resources for the slot initialized cleanly.
    private func AllocateSlotCoreResources(slot int32) bool {
        let tfAddr = TrapFrameArrayBase + (uint64(slot) * 4096UL)
        let hsBase = HandlerStackArrayBase + (uint64(slot) * StackSlotStride) + 4096UL
        var mapped uint64 = 0UL
        var tfVmo uint64 = 0UL
        var hsVmo uint64 = 0UL
        var ringVmo uint64 = 0UL
        var recvEp uint64 = 0UL
        var sendEp uint64 = 0UL

        var ok bool = SipAbi.VmoCreate(4096UL, out tfVmo) == 0L
        if ok {
            ok = SipAbi.VmoMap(0UL, tfVmo, tfAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if ok {
            ok = SipAbi.VmoCreate(StackBytes, out hsVmo) == 0L
        }
        if ok {
            ok = SipAbi.VmoMap(0UL, hsVmo, hsBase, 0UL, StackBytes, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if ok {
            ok = SipAbi.VmoCreate(4096UL, out ringVmo) == 0L
        }
        if ok {
            ok = SipAbi.ChannelCreate(ringVmo, 16UL, out recvEp, out sendEp) == 0L
        }
        if !ok {
            if recvEp != 0UL {
                let _ = SipAbi.CapRevoke(recvEp, 0UL)
            }
            if sendEp != 0UL {
                let _ = SipAbi.CapRevoke(sendEp, 0UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            if hsVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, hsVmo, hsBase, 0UL, StackBytes)
                let _ = SipAbi.CapRevoke(hsVmo, 1UL)
            }
            if tfVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, tfVmo, tfAddr, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(tfVmo, 1UL)
            }
            return false
        }

        SipAbi.WriteU64(tfAddr + 0x90UL, hsBase + StackBytes)
        SipAbi.WriteU32(tfAddr + 0x98UL, 0U)
        SipAbi.WriteU32(tfAddr + 0x9CUL, 0U)
        SipAbi.WriteU64(tfAddr + 0xC0UL, 0UL)
        SipAbi.WriteU64(tfAddr + 0xC8UL, 0UL)

        _slotTfVmo[slot] = tfVmo
        _slotHandlerStackVmo[slot] = hsVmo
        _waitRingVmo[slot] = ringVmo
        _waitRecvEp[slot] = recvEp
        _waitSendEp[slot] = sendEp
        return true
    }

    /// Finds the first unused worker slot in 1..7 while holding the slot table lock.
    /// @returns Free slot index (1..7), or -1 when full.
    private func FindFreeSlotLocked() int32 {
        var i int32 = 1
        while i < MaxThreads {
            if _slotState[i] == 0U {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Reads 1, 2, 4, or 8 bytes from guest memory for atomic futex or WaitOnAddress comparison.
    /// @param uaddr Guest virtual address.
    /// @param valSize Width in bytes (1, 2, 4, or 8).
    /// @returns Zero-extended 64-bit value read from guest memory.
    private func ReadWaitValue(uaddr uint64, valSize uint64) uint64 {
        SipAbi.MemoryFence()
        if valSize == 1UL {
            return uint64(SipAbi.ReadU8(uaddr))
        }
        if valSize == 2UL {
            return uint64(SipAbi.ReadU16(uaddr))
        }
        if valSize == 8UL {
            return SipAbi.ReadU64(uaddr)
        }
        return uint64(SipAbi.ReadU32(uaddr))
    }
}
