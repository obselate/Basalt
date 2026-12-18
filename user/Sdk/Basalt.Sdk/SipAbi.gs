package Basalt.Sip.Common

import System.Runtime.InteropServices

/// Capability syscall bindings and volatile shared-VMO primitives for Ring-3 G# SIPs.
public shared class SipAbi {
    /// Infinite wait timeout sentinel matching TicklessPolicy.NoDeadline.
    public const NoDeadline uint64 = 0xFFFFFFFFFFFFFFFFUL

    /// WaitMode value waking as soon as any single handle signals.
    public const WaitAny uint64 = 0UL

    /// WaitMode value waking only when every handle is simultaneously signaled.
    public const WaitAll uint64 = 1UL

    /// MapProt bitmask for read-only non-executable user mappings.
    public const ProtRead uint64 = 1UL

    /// MapProt value selectively unmapping an existing VMO view.
    public const ProtNone uint64 = 0UL

    /// MapProt bitmask for read-write non-executable user mappings.
    public const ProtReadWrite uint64 = 3UL

    /// MapProt bitmask for read-execute non-writable user mappings.
    public const ProtReadExec uint64 = 5UL

    /// MapProt flag replacing protections in-place on an existing matching VMO mapping.
    public const ProtReplace uint64 = 8UL

    /// Capability right bit permitting read access.
    public const RightsRead uint64 = 1UL

    /// Capability right bit permitting write access.
    public const RightsWrite uint64 = 2UL

    /// Capability right bit permitting execute access.
    public const RightsExecute uint64 = 4UL

    /// Capability right bit permitting virtual mapping.
    public const RightsMap uint64 = 8UL

    /// Capability right bit permitting attenuated grant derivation.
    public const RightsGrant uint64 = 16UL

    /// Capability right bit permitting linear IPC handle transfer.
    public const RightsTransfer uint64 = 32UL

    /// Capability right bit permitting authoritative revocation and administration.
    public const RightsManage uint64 = 64UL

    /// TaskFlags bit suspending a task on fault for inspection.
    public const TaskFlagFreezeOnFault uint64 = 1UL

    /// TaskFlags bit creating a Stage 4 Pico-process container.
    public const TaskFlagPicoProcess uint64 = 2UL

    /// TaskFlags bit atomically moving a bootstrap channel endpoint into slot 0 of the new child task.
    public const TaskFlagBootstrapChannel uint64 = 4UL

    /// TaskFlags bit binding a caller-supplied 64-bit launch correlation tag to child FaultRecords.
    public const TaskFlagFaultTag uint64 = 8UL

    /// TaskFlags bit applying inescapable hierarchical subtree frame, handle, and thread quotas encoded in Arg4 and Arg5.
    public const TaskFlagResourceQuota uint64 = 32UL

    /// DmaRights value selectively unbinding a single VMO IOVA mapping via Call 12.
    public const DmaNone uint64 = 0UL

    /// DmaRights bitmask permitting hardware DMA reads from bound VMO pages.
    public const DmaRead uint64 = 1UL

    /// DmaRights bitmask permitting hardware DMA writes into bound VMO pages.
    public const DmaWrite uint64 = 2UL

    /// DmaRights bitmask permitting bidirectional hardware DMA access to bound VMO pages.
    public const DmaReadWrite uint64 = 3UL

    /// KernelStatus code returned when hardware IOMMU synchronous completion times out or fails.
    public const StatusHardwareError int64 = -12L

    /// Magic signature identifying the read-only Basalt Boot Info v1 handoff VMO.
    public const BootInfoMagic uint64 = 0xBA5A17B0071F0001UL

    /// Explicit Call 8 sentinel terminating the calling thread cleanly.
    public const ThreadExitMagic uint64 = 0xBA5A1708E8170001UL

    /// Call 14 IrqBindEvent sentinel selecting kernel-mediated IOMMU-remapped PCI MSI instead of MSI-X on dual-capability devices.
    public const IrqVectorLegacyMsi uint64 = 0x80000000UL

    /// Invokes a Ring-0 capability syscall through the sealed trampoline page.
    /// @param callId Capability syscall identifier (0 to 14).
    /// @param arg0 First syscall argument in RDI.
    /// @param arg1 Second syscall argument in RSI.
    /// @param arg2 Third syscall argument in RDX.
    /// @param arg3 Fourth syscall argument in R10.
    /// @param arg4 Fifth syscall argument in R8.
    /// @param arg5 Sixth syscall argument in R9.
    /// @param out0 Receives primary output value from RDX.
    /// @param out1 Receives secondary output value from R8.
    /// @returns Signed KernelStatus code returned in RAX.
    @DllImport("sip_abi", EntryPoint: "SipSyscall6")
    @SuppressGCTransition
    public func Syscall6(
        callId uint64,
        arg0 uint64,
        arg1 uint64,
        arg2 uint64,
        arg3 uint64,
        arg4 uint64,
        arg5 uint64,
        out out0 uint64,
        out out1 uint64
    ) int64;

    /// Invokes Call 5 RingSignal directly through the sealed trampoline without multi-argument stack marshaling.
    /// @param endpointHandle Sender channel endpoint handle.
    /// @returns Signed KernelStatus code returned in RAX.
    @DllImport("sip_abi", EntryPoint: "SipFastRingSignal")
    @SuppressGCTransition
    public func FastRingSignal(endpointHandle uint64) int64;

    /// Invokes Call 9 non-blocking inline single-channel WaitSetWait directly through the sealed trampoline.
    /// @param endpointHandle Channel endpoint handle to poll.
    /// @returns Signed KernelStatus code returned in RAX.
    @DllImport("sip_abi", EntryPoint: "SipFastChannelPoll")
    @SuppressGCTransition
    public func FastChannelPoll(endpointHandle uint64) int64;

    /// Performs a volatile 64-bit load from a mapped VMO virtual address.
    /// @param addr 8-byte-aligned Ring-3 virtual address.
    /// @returns The 64-bit value loaded from memory.
    @DllImport("sip_abi", EntryPoint: "SipVolatileReadU64")
    @SuppressGCTransition
    public func ReadU64(addr uint64) uint64;

    /// Performs a volatile 64-bit store to a mapped VMO virtual address.
    /// @param addr 8-byte-aligned Ring-3 virtual address.
    /// @param value The 64-bit value to store.
    @DllImport("sip_abi", EntryPoint: "SipVolatileWriteU64")
    @SuppressGCTransition
    public func WriteU64(addr uint64, value uint64) void;

    /// Performs a volatile 32-bit load from a mapped VMO virtual address.
    /// @param addr 4-byte-aligned Ring-3 virtual address.
    /// @returns The 32-bit value loaded from memory.
    @DllImport("sip_abi", EntryPoint: "SipVolatileReadU32")
    @SuppressGCTransition
    public func ReadU32(addr uint64) uint32;

    /// Performs a volatile 32-bit store to a mapped VMO virtual address.
    /// @param addr 4-byte-aligned Ring-3 virtual address.
    /// @param value The 32-bit value to store.
    @DllImport("sip_abi", EntryPoint: "SipVolatileWriteU32")
    @SuppressGCTransition
    public func WriteU32(addr uint64, value uint32) void;

    /// Performs a volatile 16-bit load from a mapped VMO virtual address.
    /// @param addr 2-byte-aligned Ring-3 virtual address.
    /// @returns The 16-bit value loaded from memory.
    @DllImport("sip_abi", EntryPoint: "SipVolatileReadU16")
    @SuppressGCTransition
    public func ReadU16(addr uint64) uint16;

    /// Performs a volatile 16-bit store to a mapped VMO virtual address.
    /// @param addr 2-byte-aligned Ring-3 virtual address.
    /// @param value The 16-bit value to store.
    @DllImport("sip_abi", EntryPoint: "SipVolatileWriteU16")
    @SuppressGCTransition
    public func WriteU16(addr uint64, value uint16) void;

    /// Performs a volatile 8-bit load from a mapped VMO virtual address.
    /// @param addr Ring-3 virtual address.
    /// @returns The byte loaded from memory.
    @DllImport("sip_abi", EntryPoint: "SipVolatileReadU8")
    @SuppressGCTransition
    public func ReadU8(addr uint64) uint8;

    /// Performs a volatile 8-bit store to a mapped VMO virtual address.
    /// @param addr Ring-3 virtual address.
    /// @param value The byte value to store.
    @DllImport("sip_abi", EntryPoint: "SipVolatileWriteU8")
    @SuppressGCTransition
    public func WriteU8(addr uint64, value uint8) void;

    /// Atomically adds a 64-bit integer at <paramref name="addr"/> and returns the prior value.
    /// @param addr 8-byte-aligned Ring-3 virtual address.
    /// @param delta Signed-compatible unsigned addend.
    /// @returns The previous 64-bit value before addition.
    @DllImport("sip_abi", EntryPoint: "SipAtomicAddU64")
    @SuppressGCTransition
    public func AtomicAddU64(addr uint64, delta uint64) uint64;

    /// Atomically compares and exchanges a 32-bit integer at <paramref name="addr"/>.
    /// @param addr 4-byte-aligned Ring-3 virtual address.
    /// @param expected Expected prior 32-bit value.
    /// @param desired Replacement 32-bit value.
    /// @returns Prior 32-bit value observed at <paramref name="addr"/>.
    @DllImport("sip_abi", EntryPoint: "SipAtomicCmpXchgU32")
    @SuppressGCTransition
    public func AtomicCmpXchgU32(addr uint64, expected uint32, desired uint32) uint32;

    /// Copies <paramref name="byteLen"/> bytes from <paramref name="src"/> to <paramref name="dst"/> using REP MOVSB.
    /// @param dst Destination Ring-3 virtual address.
    /// @param src Source Ring-3 virtual address.
    /// @param byteLen Number of bytes to copy.
    @DllImport("sip_abi", EntryPoint: "SipMemCopy")
    @SuppressGCTransition
    public func MemCopy(dst uint64, src uint64, byteLen uint64) void;

    /// Zeroes <paramref name="byteLen"/> bytes starting at <paramref name="dst"/> using REP STOSB.
    /// @param dst Destination Ring-3 virtual address.
    /// @param byteLen Number of bytes to zero.
    @DllImport("sip_abi", EntryPoint: "SipMemZero")
    @SuppressGCTransition
    public func MemZero(dst uint64, byteLen uint64) void;

    /// Fills <paramref name="byteLen"/> bytes starting at <paramref name="dst"/> with <paramref name="value"/>.
    /// @param dst Destination Ring-3 virtual address.
    /// @param value Byte value to write.
    /// @param byteLen Number of bytes to fill.
    @DllImport("sip_abi", EntryPoint: "SipMemSet")
    @SuppressGCTransition
    public func MemSet(dst uint64, value uint8, byteLen uint64) void;

    /// Fills <paramref name="count"/> 32-bit pixels starting at <paramref name="dst"/> with <paramref name="value"/> using 64-bit REP STOSQ stores.
    /// @param dst 4-byte-aligned destination Ring-3 virtual address.
    /// @param value 32-bit pixel value to replicate.
    /// @param count Number of 32-bit words to fill.
    @DllImport("sip_abi", EntryPoint: "SipFillU32")
    @SuppressGCTransition
    public func FillU32(dst uint64, value uint32, count uint64) void;

    /// Compares <paramref name="byteLen"/> bytes between <paramref name="a"/> and <paramref name="b"/>.
    /// @param a First Ring-3 virtual address.
    /// @param b Second Ring-3 virtual address.
    /// @param byteLen Number of bytes to compare.
    /// @returns Zero when equal, negative when a is less than b, or positive when a is greater than b.
    @DllImport("sip_abi", EntryPoint: "SipMemCompare")
    @SuppressGCTransition
    public func MemCompare(a uint64, b uint64, byteLen uint64) int64;

    /// Recycles a heap allocation given its raw virtual address back to its segregated free list.
    /// @param addr Raw object header address returned by the per-SIP heap.
    @DllImport("sip_abi", EntryPoint: "SipHeapReleaseRaw")
    @SuppressGCTransition
    public func HeapReleaseRaw(addr uint64) void;

    /// Returns the current live byte count allocated across the per-SIP local heap.
    /// @returns Active live heap bytes.
    @DllImport("sip_abi", EntryPoint: "SipHeapGetLiveBytes")
    @SuppressGCTransition
    public func HeapGetLiveBytes() uint64;

    /// Returns the number of 256 KB VMO segments mapped by the per-SIP local heap.
    /// @returns Mapped 256 KB heap segment count.
    @DllImport("sip_abi", EntryPoint: "SipHeapGetSegmentCount")
    @SuppressGCTransition
    public func HeapGetSegmentCount() uint64;

    /// Emits a CPU PAUSE hint inside brief spin-wait loops.
    @DllImport("sip_abi", EntryPoint: "SipSpinPause")
    @SuppressGCTransition
    public func SpinPause() void;

    /// Executes a full hardware memory fence ordering shared-ring loads and stores.
    @DllImport("sip_abi", EntryPoint: "SipMemoryFence")
    @SuppressGCTransition
    public func MemoryFence() void;

    /// Reads the serialized 64-bit hardware Time Stamp Counter via LFENCE and RDTSC.
    /// @returns Current 64-bit TSC tick count.
    @DllImport("sip_abi", EntryPoint: "SipRdtsc")
    @SuppressGCTransition
    public func ReadTsc() uint64;

    /// Attempts to sample one 64-bit hardware random word via CPU RDSEED/RDRAND (x64) or FEAT_RNG RNDR (ARM64) gated by <paramref name="allowFlags"/>.
    /// @param allowFlags Entropy source flags published in BasaltBootPlatformExt (bit 1 = CPU RNG, bit 2 = RDSEED).
    /// @param value Receives the sampled 64-bit hardware random word on success.
    /// @returns Non-zero when hardware entropy was produced, or 0 when unavailable or exhausted.
    @DllImport("sip_abi", EntryPoint: "SipTryCpuRandom64")
    @SuppressGCTransition
    public func TryCpuRandom64(allowFlags uint64, out value uint64) uint32;

    /// Encrypts one 16-byte AES-128 block using read-only RX-branched AES-NI (x64) or FEAT_AES (ARM64) and immediately zeroes vector registers.
    /// @param cpuFeatureFlags Read-only CPU crypto feature flags from BasaltBootPlatformExt.
    /// @param rk0 Reference to byte 0 of the 176-byte expanded AES-128 round-key buffer.
    /// @param in0 Reference to byte 0 of the 16-byte input block.
    /// @param out0 Reference to byte 0 of the 16-byte output block.
    /// @returns 1 when hardware AES encrypted the block, or 0 when software constant-time fallback must be used.
    @DllImport("sip_abi", EntryPoint: "SipAes128EncryptBlockHw")
    @SuppressGCTransition
    public func Aes128EncryptBlockHw(cpuFeatureFlags uint64, ref rk0 uint8, ref in0 uint8, ref out0 uint8) uint32;

    /// Immediately zeroes volatile Ring-3 SIMD vector registers (XMM0..XMM5 plus VZEROUPPER on AVX2, or V0..V7 on ARM64).
    /// @param cpuFeatureFlags Read-only CPU crypto feature flags from BasaltBootPlatformExt.
    @DllImport("sip_abi", EntryPoint: "SipZeroVectorRegs")
    @SuppressGCTransition
    public func ZeroVectorRegs(cpuFeatureFlags uint64) void;

    /// Allocates a zero-filled Virtual Memory Object (Call 0).
    /// @param byteLength Requested size in bytes rounded up to 4 KB pages.
    /// @param vmoHandle Receives the created 64-bit capability handle.
    /// @returns Signed KernelStatus code.
    public func VmoCreate(byteLength uint64, out vmoHandle uint64) int64 {
        var ignored uint64 = 0UL
        return Syscall6(0UL, byteLength, 0UL, 0UL, 0UL, 0UL, 0UL, out vmoHandle, out ignored)
    }

    /// Maps a Virtual Memory Object slice into a task address space (Call 1).
    /// @param taskHandle Target task handle, or 0 for the calling task.
    /// @param vmoHandle Capability handle to the VMO.
    /// @param vaddrHint Target 4 KB-aligned Ring-3 virtual address.
    /// @param offset Page-aligned byte offset into the VMO.
    /// @param length Page-aligned byte length to map.
    /// @param prot Page protection mask enforcing W^X.
    /// @param mappedVaddr Receives the mapped virtual address.
    /// @returns Signed KernelStatus code.
    public func VmoMap(
        taskHandle uint64,
        vmoHandle uint64,
        vaddrHint uint64,
        offset uint64,
        length uint64,
        prot uint64,
        out mappedVaddr uint64
    ) int64 {
        var ignored uint64 = 0UL
        return Syscall6(1UL, taskHandle, vmoHandle, vaddrHint, offset, length, prot, out mappedVaddr, out ignored)
    }

    /// Derives a monotonically attenuated VMO or exclusive revocable DeviceCap handle (Call 2).
    /// @param sourceHandle Source VMO or root DeviceCap capability handle with Grant rights.
    /// @param restrictedRights Subset of source rights to encode in the derived handle.
    /// @param derivedHandle Receives the attenuated handle on success.
    /// @returns Signed KernelStatus code.
    public func CapGrant(sourceHandle uint64, restrictedRights uint64, out derivedHandle uint64) int64 {
        var ignored uint64 = 0UL
        return Syscall6(2UL, sourceHandle, restrictedRights, 0UL, 0UL, 0UL, 0UL, out derivedHandle, out ignored)
    }

    /// Derives a monotonically attenuated VMO capability handle (Call 2).
    /// @param vmoHandle Source VMO capability handle with Grant rights.
    /// @param restrictedRights Subset of source rights to encode in the derived handle.
    /// @param derivedHandle Receives the attenuated VMO handle on success.
    /// @returns Signed KernelStatus code.
    public func VmoGrant(vmoHandle uint64, restrictedRights uint64, out derivedHandle uint64) int64 ->
    CapGrant(vmoHandle, restrictedRights, out derivedHandle)

    /// Selectively unmaps an exact or subrange virtual mapping of a VMO (Call 1 with MapProt.None).
    /// @param taskHandle Target task handle, or 0 for the calling task.
    /// @param vmoHandle Capability handle to the VMO.
    /// @param vaddr 4 KB-aligned Ring-3 virtual start address.
    /// @param offset 4 KB-aligned VMO byte offset.
    /// @param length 4 KB-aligned byte length to unmap.
    /// @returns Signed KernelStatus code.
    public func VmoUnmap(taskHandle uint64, vmoHandle uint64, vaddr uint64, offset uint64, length uint64) int64 {
        var ignored uint64 = 0UL
        return VmoMap(taskHandle, vmoHandle, vaddr, offset, length, ProtNone, out ignored)
    }

    /// Updates W^X page protections in-place on an existing matching VMO mapping (Call 1 with MapProt.Replace).
    /// @param taskHandle Target task handle, or 0 for the calling task.
    /// @param vmoHandle Capability handle to the VMO.
    /// @param vaddr 4 KB-aligned Ring-3 virtual start address.
    /// @param offset 4 KB-aligned VMO byte offset.
    /// @param length 4 KB-aligned byte length to reprotect.
    /// @param prot Target W^X protection mask (ProtRead, ProtReadWrite, or ProtReadExec).
    /// @returns Signed KernelStatus code.
    public func VmoProtect(
        taskHandle uint64,
        vmoHandle uint64,
        vaddr uint64,
        offset uint64,
        length uint64,
        prot uint64
    ) int64 {
        var ignored uint64 = 0UL
        return VmoMap(taskHandle, vmoHandle, vaddr, offset, length, prot | ProtReplace, out ignored)
    }

    /// Revokes derived VMO or DeviceCap leases or closes a capability handle (Call 3).
    /// @param handle Capability handle to revoke or close.
    /// @param flags 0 to revoke derived grants or close channel/thread/task handles, 1 to close a VMO or root DeviceCap handle.
    /// @returns Signed KernelStatus code.
    public func CapRevoke(handle uint64, flags uint64) int64 {
        var o0 uint64 = 0UL
        var o1 uint64 = 0UL
        return Syscall6(3UL, handle, flags, 0UL, 0UL, 0UL, 0UL, out o0, out o1)
    }

    /// Creates an isolated Ring-3 SIP or Pico-process task optionally bound to a supervisor fault channel (Call 10).
    /// @param taskFlags TaskFlags bitmask (FreezeOnFault, PicoProcess).
    /// @param faultEndpointHandle Optional supervisor fault channel endpoint handle, or 0.
    /// @param taskHandle Receives the newly created Task capability handle.
    /// @returns Signed KernelStatus code.
    public func TaskCreate(taskFlags uint64, faultEndpointHandle uint64, out taskHandle uint64) int64 {
        var ignored uint64 = 0UL
        return Syscall6(10UL, taskFlags, faultEndpointHandle, 0UL, 0UL, 0UL, 0UL, out taskHandle, out ignored)
    }

    /// Creates an isolated child task bound to a hierarchical subtree frame, handle, and thread quota (Call 10).
    /// @param taskFlags TaskFlags bitmask combined with TaskFlagResourceQuota.
    /// @param faultEndpointHandle Optional validated supervisor fault channel endpoint handle, or 0.
    /// @param maxFrames Maximum 4 KB physical frames permitted across the child and all its descendants.
    /// @param maxHandles Maximum simultaneous live capability handles across the subtree (0 for unlimited).
    /// @param maxThreads Maximum simultaneous live threads across the subtree (0 for unlimited).
    /// @param taskHandle Receives the newly created Task capability handle.
    /// @returns Signed KernelStatus code.
    public func TaskCreateWithQuota(
        taskFlags uint64,
        faultEndpointHandle uint64,
        maxFrames uint64,
        maxHandles uint64,
        maxThreads uint64,
        out taskHandle uint64
    ) int64 {
        var ignored uint64 = 0UL
        let packed = (maxThreads << 32) | (maxHandles & 0xFFFFFFFFUL)
        return Syscall6(
            10UL,
            taskFlags | TaskFlagResourceQuota,
            faultEndpointHandle,
            0UL,
            0UL,
            maxFrames,
            packed,
            out taskHandle,
            out ignored
        )
    }

    /// Creates an isolated child task with optional atomic bootstrap channel handoff and launch correlation tag (Call 10).
    /// @param taskFlags TaskFlags bitmask including TaskFlagBootstrapChannel and or TaskFlagFaultTag.
    /// @param faultEndpointHandle Optional validated supervisor fault channel endpoint handle, or 0.
    /// @param bootstrapEndpointHandle Channel endpoint moved atomically into child slot 0 when TaskFlagBootstrapChannel is set.
    /// @param faultTag Non-zero 64-bit launch correlation tag when TaskFlagFaultTag is set.
    /// @param taskHandle Receives the parent's packed Task capability handle.
    /// @param childBootstrapHandle Receives the child-local packed Channel handle at slot 0.
    /// @returns Signed KernelStatus code.
    public func TaskCreateWithBootstrap(
        taskFlags uint64,
        faultEndpointHandle uint64,
        bootstrapEndpointHandle uint64,
        faultTag uint64,
        out taskHandle uint64,
        out childBootstrapHandle uint64
    ) int64 -> Syscall6(
        10UL,
        taskFlags,
        faultEndpointHandle,
        bootstrapEndpointHandle,
        faultTag,
        0UL,
        0UL,
        out taskHandle,
        out childBootstrapHandle
    )

    /// Creates an isolated child task combining atomic bootstrap channel handoff, fault correlation tag, and hierarchical subtree resource quotas (Call 10).
    /// @param taskFlags TaskFlags bitmask combined with BootstrapChannel, FaultTag, and ResourceQuota.
    /// @param faultEndpointHandle Optional validated supervisor fault channel endpoint handle, or 0.
    /// @param bootstrapEndpointHandle Channel endpoint moved atomically into child slot 0.
    /// @param faultTag Non-zero 64-bit launch correlation tag.
    /// @param maxFrames Maximum 4 KB physical frames permitted across the child subtree.
    /// @param maxHandles Maximum simultaneous live capability handles across the child subtree.
    /// @param maxThreads Maximum simultaneous live threads across the child subtree.
    /// @param taskHandle Receives the parent's packed Task capability handle.
    /// @param childBootstrapHandle Receives the child-local packed Channel handle at slot 0.
    /// @returns Signed KernelStatus code.
    public func TaskCreateWithBootstrapAndQuota(
        taskFlags uint64,
        faultEndpointHandle uint64,
        bootstrapEndpointHandle uint64,
        faultTag uint64,
        maxFrames uint64,
        maxHandles uint64,
        maxThreads uint64,
        out taskHandle uint64,
        out childBootstrapHandle uint64
    ) int64 {
        let allFlags = taskFlags | TaskFlagBootstrapChannel | TaskFlagFaultTag | TaskFlagResourceQuota
        let packed = (maxThreads << 32) | (maxHandles & 0xFFFFFFFFUL)
        return Syscall6(
            10UL,
            allFlags,
            faultEndpointHandle,
            bootstrapEndpointHandle,
            faultTag,
            maxFrames,
            packed,
            out taskHandle,
            out childBootstrapHandle
        )
    }

    /// Registers a per-thread Ring-3 Pico-process syscall trap handler and VMO trap-frame address (Call 11).
    /// @param trapHandlerRip User-executable Ring-3 trap handler instruction pointer.
    /// @param trapFrameVaddr Single-page user-writable PicoTrapFrame virtual address.
    /// @returns Signed KernelStatus code.
    public func PicoTrapRegister(trapHandlerRip uint64, trapFrameVaddr uint64) int64 {
        var o0 uint64 = 0UL
        var o1 uint64 = 0UL
        return Syscall6(11UL, trapHandlerRip, trapFrameVaddr, 0UL, 0UL, 0UL, 0UL, out o0, out o1)
    }

    /// Creates a bidirectional zero-copy IPC channel bound to a ring VMO (Call 4).
    /// @param ringVmoHandle VMO handle backing the shared memory ring.
    /// @param capacityPow2 Power-of-two ring slot count.
    /// @param endpointA Receives endpoint A capability handle.
    /// @param endpointB Receives endpoint B capability handle.
    /// @returns Signed KernelStatus code.
    public func ChannelCreate(
        ringVmoHandle uint64,
        capacityPow2 uint64,
        out endpointA uint64,
        out endpointB uint64
    ) int64 -> Syscall6(4UL, ringVmoHandle, capacityPow2, 0UL, 0UL, 0UL, 0UL, out endpointA, out endpointB)

    /// Signals the peer endpoint of an IPC channel and wakes blocked waiters (Call 5).
    /// @param endpointHandle Sender channel endpoint handle.
    /// @returns Signed KernelStatus code.
    public func RingSignal(endpointHandle uint64) int64 -> FastRingSignal(endpointHandle)

    /// Linearly moves a capability handle to the peer task over a channel (Call 6 send).
    /// @param endpointHandle Sender channel endpoint handle.
    /// @param handleToMove Capability handle to transfer linearly.
    /// @param slotToken Receives the destination slot index.
    /// @returns Signed KernelStatus code.
    public func HandleTransferSend(endpointHandle uint64, handleToMove uint64, out slotToken uint64) int64 {
        var ignored uint64 = 0UL
        return Syscall6(6UL, endpointHandle, handleToMove, 0UL, 0UL, 0UL, 0UL, out slotToken, out ignored)
    }

    /// Dequeues the oldest linearly transferred capability handle on an endpoint (Call 6 receive).
    /// @param endpointHandle Receiver channel endpoint handle.
    /// @param receivedHandle Receives the packed 64-bit capability handle.
    /// @returns Signed KernelStatus code.
    public func HandleTransferRecv(endpointHandle uint64, out receivedHandle uint64) int64 {
        var ignored uint64 = 0UL
        return Syscall6(6UL, endpointHandle, 0UL, 0UL, 0UL, 0UL, 0UL, out receivedHandle, out ignored)
    }

    /// Spawns a preemptive Ring-3 thread in a target task (Call 7).
    /// @param taskHandle Target task capability handle, or 0 for the calling task.
    /// @param entryRip User-executable entry instruction pointer.
    /// @param stackRsp Optional explicit stack pointer, or 0 for a kernel guard-paged 16 KB stack.
    /// @param arg0 Initial RDI argument delivered to the spawned thread.
    /// @param threadHandle Receives the created thread capability handle.
    /// @returns Signed KernelStatus code.
    public func ThreadSpawn(
        taskHandle uint64,
        entryRip uint64,
        stackRsp uint64,
        arg0 uint64,
        out threadHandle uint64
    ) int64 {
        var ignored uint64 = 0UL
        return Syscall6(7UL, taskHandle, entryRip, stackRsp, arg0, 0UL, 0UL, out threadHandle, out ignored)
    }

    /// Yields the current processor voluntarily (Call 8).
    /// @returns Signed KernelStatus code.
    public func ThreadYield() int64 {
        var o0 uint64 = 0UL
        var o1 uint64 = 0UL
        return Syscall6(8UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1)
    }

    /// Waits on an inline single handle, a VMO handle array, or a pure deadline timer (Call 9).
    /// @param waitVmoHandle VMO handle containing handle array, or 0 for inline single-handle mode.
    /// @param offsetOrInlineHandle Byte offset in VMO, or the single handle when waitVmoHandle is 0.
    /// @param count Number of handles in the wait set (0 to 16).
    /// @param mode WaitAny (0) or WaitAll (1).
    /// @param timeoutTscDelta Relative TSC tick timeout, 0 for poll, or NoDeadline for infinite wait.
    /// @param signaledIndex Receives the zero-based satisfied handle index on Ok, or 0 on negative status.
    /// @returns Signed KernelStatus code.
    public func WaitSetWait(
        waitVmoHandle uint64,
        offsetOrInlineHandle uint64,
        count uint64,
        mode uint64,
        timeoutTscDelta uint64,
        out signaledIndex uint64
    ) int64 {
        if waitVmoHandle == 0UL && count == 1UL && mode == 0UL && timeoutTscDelta == 0UL {
            signaledIndex = 0UL
            return FastChannelPoll(offsetOrInlineHandle)
        }
        var ignored uint64 = 0UL
        return Syscall6(
            9UL,
            waitVmoHandle,
            offsetOrInlineHandle,
            count,
            mode,
            timeoutTscDelta,
            0UL,
            out signaledIndex,
            out ignored
        )
    }

    /// Maps a VMO into a PCIe device's hardware IOMMU Second-Level Page Table at <paramref name="iova"/> (Call 12).
    /// @param deviceCapHandle Exclusive DeviceCap capability handle with Map rights.
    /// @param vmoHandle VMO capability handle with Map and matching Read/Write rights.
    /// @param iova 4 KB-aligned non-zero target I/O virtual address.
    /// @param dmaRights Hardware DMA read/write permission mask.
    /// @returns Signed KernelStatus code.
    public func IommuBindVmo(deviceCapHandle uint64, vmoHandle uint64, iova uint64, dmaRights uint64) int64 {
        var o0 uint64 = 0UL
        var o1 uint64 = 0UL
        return Syscall6(12UL, deviceCapHandle, vmoHandle, iova, dmaRights, 0UL, 0UL, out o0, out o1)
    }

    /// Selectively unbinds one active VMO-to-IOVA DMA mapping while preserving other device bindings (Call 12 with DmaNone).
    /// @param deviceCapHandle Exclusive DeviceCap capability handle with Map rights.
    /// @param vmoHandle VMO capability handle bound at <paramref name="iova"/>.
    /// @param iova 4 KB-aligned I/O virtual base address to unbind.
    /// @returns Signed KernelStatus code.
    public func IommuUnbindVmo(deviceCapHandle uint64, vmoHandle uint64, iova uint64) int64 ->
    IommuBindVmo(deviceCapHandle, vmoHandle, iova, DmaNone)

    /// Maps non-MSI-X pages of PCIe <paramref name="barIndex"/> into the calling task as uncacheable RW+NX (Call 13).
    /// @param deviceCapHandle Exclusive DeviceCap capability handle with Map rights.
    /// @param barIndex PCI BAR index (0 to 5).
    /// @param targetVaddr 4 KB-aligned Ring-3 virtual destination base address.
    /// @param mappedVaddr Receives the mapped Ring-3 virtual base address.
    /// @returns Signed KernelStatus code.
    public func MmioMapBar(deviceCapHandle uint64, barIndex uint64, targetVaddr uint64, out mappedVaddr uint64) int64 {
        var ignored uint64 = 0UL
        return Syscall6(13UL, deviceCapHandle, barIndex, targetVaddr, 0UL, 0UL, 0UL, out mappedVaddr, out ignored)
    }

    /// Allocates an IOMMU IRTE slot, programs the kernel-mediated MSI-X table entry, and returns an IrqEvent handle (Call 14).
    /// @param deviceCapHandle Exclusive DeviceCap capability handle with Manage rights.
    /// @param vectorIndex Zero-based PCIe MSI-X vector index.
    /// @param irqEventHandle Receives the packed 64-bit IrqEvent capability handle.
    /// @returns Signed KernelStatus code.
    public func IrqBindEvent(deviceCapHandle uint64, vectorIndex uint64, out irqEventHandle uint64) int64 {
        var ignored uint64 = 0UL
        return Syscall6(14UL, deviceCapHandle, vectorIndex, 0UL, 0UL, 0UL, 0UL, out irqEventHandle, out ignored)
    }
}
