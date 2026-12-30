using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Basalt.Sdk.Abi
{
    /// <summary>Authoritative Layer-0 C# bindings to the frozen 15-call Basalt Ring-0 capability ABI and per-arch `sip_abi` entry stubs.</summary>
    public static unsafe class BasaltAbi
    {
        /// <summary>Infinite wait timeout sentinel matching Ring-0 TicklessPolicy.NoDeadline.</summary>
        public const ulong NoDeadline = 0xFFFFFFFFFFFFFFFFUL;

        /// <summary>Magic signature identifying the read-only Basalt Boot Info v1 handoff VMO.</summary>
        public const ulong BootInfoMagic = 0xBA5A17B0071F0001UL;

        /// <summary>Explicit Call 8 sentinel terminating the calling thread cleanly.</summary>
        public const ulong ThreadExitMagic = 0xBA5A1708E8170001UL;

        /// <summary>Call 14 IrqBindEvent sentinel selecting kernel-mediated IOMMU-remapped PCI MSI instead of MSI-X on dual-capability devices.</summary>
        public const ulong IrqVectorLegacyMsi = 0x80000000UL;

        /// <summary>Call 13 MmioMapBar sentinel mapping a device's 4 KB PCIe ECAM config space page read-only, uncacheable, and non-executable.</summary>
        public const ulong BarEcamConfig = 0x80000000UL;

        /// <summary>Invokes a Ring-0 capability syscall through the kernel-mapped sealed trampoline page.</summary>
        /// <param name="callId">Capability syscall identifier (0 to 14).</param>
        /// <param name="arg0">First syscall argument.</param>
        /// <param name="arg1">Second syscall argument.</param>
        /// <param name="arg2">Third syscall argument.</param>
        /// <param name="arg3">Fourth syscall argument.</param>
        /// <param name="arg4">Fifth syscall argument.</param>
        /// <param name="arg5">Sixth syscall argument.</param>
        /// <param name="out0">Receives the primary 64-bit output value.</param>
        /// <param name="out1">Receives the secondary 64-bit output value.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value returned by Ring 0.</returns>
        [DllImport("sip_abi", EntryPoint = "SipSyscall6")]
        [SuppressGCTransition]
        public static extern long Syscall6(
            ulong callId,
            ulong arg0,
            ulong arg1,
            ulong arg2,
            ulong arg3,
            ulong arg4,
            ulong arg5,
            out ulong out0,
            out ulong out1);

        /// <summary>Invokes Call 5 RingSignal directly through the sealed trampoline without multi-argument stack marshaling.</summary>
        /// <param name="endpointHandle">Sender channel endpoint handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [DllImport("sip_abi", EntryPoint = "SipFastRingSignal")]
        [SuppressGCTransition]
        public static extern long FastRingSignal(ulong endpointHandle);

        /// <summary>Invokes Call 9 non-blocking inline single-channel WaitSetWait directly through the sealed trampoline.</summary>
        /// <param name="endpointHandle">Channel endpoint handle to poll.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [DllImport("sip_abi", EntryPoint = "SipFastChannelPoll")]
        [SuppressGCTransition]
        public static extern long FastChannelPoll(ulong endpointHandle);

        /// <summary>Performs a volatile 64-bit load from a mapped virtual address.</summary>
        /// <param name="addr">8-byte-aligned Ring-3 virtual address.</param>
        /// <returns>The 64-bit value loaded from memory.</returns>
        [DllImport("sip_abi", EntryPoint = "SipVolatileReadU64")]
        [SuppressGCTransition]
        public static extern ulong ReadU64(ulong addr);

        /// <summary>Performs a volatile 64-bit store to a mapped virtual address.</summary>
        /// <param name="addr">8-byte-aligned Ring-3 virtual address.</param>
        /// <param name="value">64-bit value to store.</param>
        [DllImport("sip_abi", EntryPoint = "SipVolatileWriteU64")]
        [SuppressGCTransition]
        public static extern void WriteU64(ulong addr, ulong value);

        /// <summary>Performs a volatile 32-bit load from a mapped virtual address.</summary>
        /// <param name="addr">4-byte-aligned Ring-3 virtual address.</param>
        /// <returns>The 32-bit value loaded from memory.</returns>
        [DllImport("sip_abi", EntryPoint = "SipVolatileReadU32")]
        [SuppressGCTransition]
        public static extern uint ReadU32(ulong addr);

        /// <summary>Performs a volatile 32-bit store to a mapped virtual address.</summary>
        /// <param name="addr">4-byte-aligned Ring-3 virtual address.</param>
        /// <param name="value">32-bit value to store.</param>
        [DllImport("sip_abi", EntryPoint = "SipVolatileWriteU32")]
        [SuppressGCTransition]
        public static extern void WriteU32(ulong addr, uint value);

        /// <summary>Performs a volatile 16-bit load from a mapped virtual address.</summary>
        /// <param name="addr">2-byte-aligned Ring-3 virtual address.</param>
        /// <returns>The 16-bit value loaded from memory.</returns>
        [DllImport("sip_abi", EntryPoint = "SipVolatileReadU16")]
        [SuppressGCTransition]
        public static extern ushort ReadU16(ulong addr);

        /// <summary>Performs a volatile 16-bit store to a mapped virtual address.</summary>
        /// <param name="addr">2-byte-aligned Ring-3 virtual address.</param>
        /// <param name="value">16-bit value to store.</param>
        [DllImport("sip_abi", EntryPoint = "SipVolatileWriteU16")]
        [SuppressGCTransition]
        public static extern void WriteU16(ulong addr, ushort value);

        /// <summary>Performs a volatile 8-bit load from a mapped virtual address.</summary>
        /// <param name="addr">Ring-3 virtual address.</param>
        /// <returns>The byte loaded from memory.</returns>
        [DllImport("sip_abi", EntryPoint = "SipVolatileReadU8")]
        [SuppressGCTransition]
        public static extern byte ReadU8(ulong addr);

        /// <summary>Performs a volatile 8-bit store to a mapped virtual address.</summary>
        /// <param name="addr">Ring-3 virtual address.</param>
        /// <param name="value">Byte value to store.</param>
        [DllImport("sip_abi", EntryPoint = "SipVolatileWriteU8")]
        [SuppressGCTransition]
        public static extern void WriteU8(ulong addr, byte value);

        /// <summary>Atomically adds a 64-bit integer at <paramref name="addr"/> and returns the prior value.</summary>
        /// <param name="addr">8-byte-aligned Ring-3 virtual address.</param>
        /// <param name="delta">Signed-compatible unsigned addend.</param>
        /// <returns>The previous 64-bit value before addition.</returns>
        [DllImport("sip_abi", EntryPoint = "SipAtomicAddU64")]
        [SuppressGCTransition]
        public static extern ulong AtomicAddU64(ulong addr, ulong delta);

        /// <summary>Atomically compares and exchanges a 32-bit integer at <paramref name="addr"/>.</summary>
        /// <param name="addr">4-byte-aligned Ring-3 virtual address.</param>
        /// <param name="expected">Expected prior 32-bit value.</param>
        /// <param name="desired">Replacement 32-bit value.</param>
        /// <returns>Prior 32-bit value observed at <paramref name="addr"/>.</returns>
        [DllImport("sip_abi", EntryPoint = "SipAtomicCmpXchgU32")]
        [SuppressGCTransition]
        public static extern uint AtomicCmpXchgU32(ulong addr, uint expected, uint desired);

        /// <summary>Copies <paramref name="byteLen"/> bytes from <paramref name="src"/> to <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination Ring-3 virtual address.</param>
        /// <param name="src">Source Ring-3 virtual address.</param>
        /// <param name="byteLen">Number of bytes to copy.</param>
        [DllImport("sip_abi", EntryPoint = "SipMemCopy")]
        [SuppressGCTransition]
        public static extern void MemCopy(ulong dst, ulong src, ulong byteLen);

        /// <summary>Zeroes <paramref name="byteLen"/> bytes starting at <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination Ring-3 virtual address.</param>
        /// <param name="byteLen">Number of bytes to zero.</param>
        [DllImport("sip_abi", EntryPoint = "SipMemZero")]
        [SuppressGCTransition]
        public static extern void MemZero(ulong dst, ulong byteLen);

        /// <summary>Fills <paramref name="byteLen"/> bytes starting at <paramref name="dst"/> with <paramref name="value"/>.</summary>
        /// <param name="dst">Destination Ring-3 virtual address.</param>
        /// <param name="value">Byte value to write.</param>
        /// <param name="byteLen">Number of bytes to fill.</param>
        [DllImport("sip_abi", EntryPoint = "SipMemSet")]
        [SuppressGCTransition]
        public static extern void MemSet(ulong dst, byte value, ulong byteLen);

        /// <summary>Fills <paramref name="count"/> 32-bit pixels starting at <paramref name="dst"/> with <paramref name="value"/>.</summary>
        /// <param name="dst">4-byte-aligned destination Ring-3 virtual address.</param>
        /// <param name="value">32-bit pixel value to replicate.</param>
        /// <param name="count">Number of 32-bit words to fill.</param>
        [DllImport("sip_abi", EntryPoint = "SipFillU32")]
        [SuppressGCTransition]
        public static extern void FillU32(ulong dst, uint value, ulong count);

        /// <summary>Compares <paramref name="byteLen"/> bytes between <paramref name="a"/> and <paramref name="b"/>.</summary>
        /// <param name="a">First Ring-3 virtual address.</param>
        /// <param name="b">Second Ring-3 virtual address.</param>
        /// <param name="byteLen">Number of bytes to compare.</param>
        /// <returns>Zero when equal, negative when a is less than b, or positive when a is greater than b.</returns>
        [DllImport("sip_abi", EntryPoint = "SipMemCompare")]
        [SuppressGCTransition]
        public static extern long MemCompare(ulong a, ulong b, ulong byteLen);

        /// <summary>Recycles a heap allocation given its raw virtual address back to its segregated free list.</summary>
        /// <param name="addr">Raw object header address returned by the per-SIP heap.</param>
        [DllImport("sip_abi", EntryPoint = "SipHeapReleaseRaw")]
        [SuppressGCTransition]
        public static extern void HeapReleaseRaw(ulong addr);

        /// <summary>Returns the current live byte count allocated across the per-SIP local heap.</summary>
        /// <returns>Active live heap bytes.</returns>
        [DllImport("sip_abi", EntryPoint = "SipHeapGetLiveBytes")]
        [SuppressGCTransition]
        public static extern ulong HeapGetLiveBytes();

        /// <summary>Returns the number of 256 KB VMO segments mapped by the per-SIP local heap.</summary>
        /// <returns>Mapped 256 KB heap segment count.</returns>
        [DllImport("sip_abi", EntryPoint = "SipHeapGetSegmentCount")]
        [SuppressGCTransition]
        public static extern ulong HeapGetSegmentCount();

        /// <summary>Emits a CPU PAUSE or YIELD hint inside brief spin-wait loops.</summary>
        [DllImport("sip_abi", EntryPoint = "SipSpinPause")]
        [SuppressGCTransition]
        public static extern void SpinPause();

        /// <summary>Executes a full hardware memory fence ordering shared-ring loads and stores.</summary>
        [DllImport("sip_abi", EntryPoint = "SipMemoryFence")]
        [SuppressGCTransition]
        public static extern void MemoryFence();

        /// <summary>Reads the serialized 64-bit hardware Time Stamp Counter.</summary>
        /// <returns>Current 64-bit monotonic tick count.</returns>
        [DllImport("sip_abi", EntryPoint = "SipRdtsc")]
        [SuppressGCTransition]
        public static extern ulong ReadTsc();

        /// <summary>Attempts to sample one 64-bit hardware random word via CPU RDSEED/RDRAND or ARM64 RNDR gated by <paramref name="allowFlags"/>.</summary>
        /// <param name="allowFlags">Entropy source flags published in BasaltBootPlatformExt.</param>
        /// <param name="value">Receives the sampled 64-bit hardware random word on success.</param>
        /// <returns>Non-zero when hardware entropy was produced, or 0 when unavailable or exhausted.</returns>
        [DllImport("sip_abi", EntryPoint = "SipTryCpuRandom64")]
        [SuppressGCTransition]
        public static extern uint TryCpuRandom64(ulong allowFlags, out ulong value);

        /// <summary>Encrypts one 16-byte AES-128 block using read-only RX-branched AES-NI or FEAT_AES and zeroes vector registers.</summary>
        /// <param name="cpuFeatureFlags">Read-only CPU crypto feature flags from BasaltBootPlatformExt.</param>
        /// <param name="rk0">Reference to byte 0 of the 176-byte expanded AES-128 round-key buffer.</param>
        /// <param name="in0">Reference to byte 0 of the 16-byte input block.</param>
        /// <param name="out0">Reference to byte 0 of the 16-byte output block.</param>
        /// <returns>1 when hardware AES encrypted the block, or 0 when software constant-time fallback must be used.</returns>
        [DllImport("sip_abi", EntryPoint = "SipAes128EncryptBlockHw")]
        [SuppressGCTransition]
        public static extern uint Aes128EncryptBlockHw(ulong cpuFeatureFlags, ref byte rk0, ref byte in0, ref byte out0);

        /// <summary>Immediately zeroes volatile Ring-3 SIMD vector registers.</summary>
        /// <param name="cpuFeatureFlags">Read-only CPU crypto feature flags from BasaltBootPlatformExt.</param>
        [DllImport("sip_abi", EntryPoint = "SipZeroVectorRegs")]
        [SuppressGCTransition]
        public static extern void ZeroVectorRegs(ulong cpuFeatureFlags);

        /// <summary>Returns the initial bootstrap channel endpoint handle delivered to the task entry point.</summary>
        /// <returns>Bootstrap capability handle in slot 0, or 0 if unavailable.</returns>
        [DllImport("sip_abi", EntryPoint = "SipGetBootstrapEndpoint")]
        [SuppressGCTransition]
        public static extern ulong GetBootstrapEndpoint();

        /// <summary>Registers the mapped `KindAppStdio` VMO virtual address with the active Ring-3 PAL so standard console output streams into it.</summary>
        /// <param name="stdioVaddr">Mapped 8 KB `KindAppStdio` virtual address, or 0 on teardown.</param>
        [DllImport("sip_abi", EntryPoint = "SipSetStdioAddress")]
        [SuppressGCTransition]
        public static extern void SetStdioAddress(ulong stdioVaddr);

        /// <summary>Allocates a zero-filled Virtual Memory Object (Call 0).</summary>
        /// <param name="byteLength">Requested size in bytes rounded up to 4 KB pages.</param>
        /// <param name="vmoHandle">Receives the created 64-bit capability handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus VmoCreate(ulong byteLength, out ulong vmoHandle)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.VmoCreate, byteLength, 0UL, 0UL, 0UL, 0UL, 0UL, out vmoHandle, out _);
        }

        /// <summary>Maps a Virtual Memory Object slice into a task address space (Call 1).</summary>
        /// <param name="taskHandle">Target task handle, or 0 for the calling task.</param>
        /// <param name="vmoHandle">Capability handle to the VMO.</param>
        /// <param name="vaddrHint">Target 4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="offset">Page-aligned byte offset into the VMO.</param>
        /// <param name="length">Page-aligned byte length to map.</param>
        /// <param name="prot">Page protection flags enforcing W^X.</param>
        /// <param name="mappedVaddr">Receives the mapped virtual address.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus VmoMap(
            ulong taskHandle,
            ulong vmoHandle,
            ulong vaddrHint,
            ulong offset,
            ulong length,
            MapProt prot,
            out ulong mappedVaddr)
        {
            return (BasaltStatus)Syscall6(
                (ulong)SyscallId.VmoMap,
                taskHandle,
                vmoHandle,
                vaddrHint,
                offset,
                length,
                (ulong)prot,
                out mappedVaddr,
                out _);
        }

        /// <summary>Selectively unmaps an exact or subrange virtual mapping of a VMO (Call 1 with MapProt.None).</summary>
        /// <param name="taskHandle">Target task handle, or 0 for the calling task.</param>
        /// <param name="vmoHandle">Capability handle to the VMO.</param>
        /// <param name="vaddr">4 KB-aligned Ring-3 virtual start address.</param>
        /// <param name="offset">4 KB-aligned VMO byte offset.</param>
        /// <param name="length">4 KB-aligned byte length to unmap.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus VmoUnmap(ulong taskHandle, ulong vmoHandle, ulong vaddr, ulong offset, ulong length)
        {
            return VmoMap(taskHandle, vmoHandle, vaddr, offset, length, MapProt.None, out _);
        }

        /// <summary>Updates W^X page protections in-place on an existing matching VMO mapping (Call 1 with MapProt.Replace).</summary>
        /// <param name="taskHandle">Target task handle, or 0 for the calling task.</param>
        /// <param name="vmoHandle">Capability handle to the VMO.</param>
        /// <param name="vaddr">4 KB-aligned Ring-3 virtual start address.</param>
        /// <param name="offset">4 KB-aligned VMO byte offset.</param>
        /// <param name="length">4 KB-aligned byte length to reprotect.</param>
        /// <param name="prot">Target W^X protection mask.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus VmoProtect(ulong taskHandle, ulong vmoHandle, ulong vaddr, ulong offset, ulong length, MapProt prot)
        {
            return VmoMap(taskHandle, vmoHandle, vaddr, offset, length, prot | MapProt.Replace, out _);
        }

        /// <summary>Derives a monotonically attenuated VMO or exclusive revocable DeviceCap handle (Call 2).</summary>
        /// <param name="sourceHandle">Source VMO or root DeviceCap capability handle with Grant rights.</param>
        /// <param name="restrictedRights">Subset of source rights to encode in the derived handle.</param>
        /// <param name="derivedHandle">Receives the attenuated handle on success.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus CapGrant(ulong sourceHandle, CapRights restrictedRights, out ulong derivedHandle)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.CapGrant, sourceHandle, (ulong)restrictedRights, 0UL, 0UL, 0UL, 0UL, out derivedHandle, out _);
        }

        /// <summary>Revokes derived VMO or DeviceCap leases or closes a capability handle (Call 3).</summary>
        /// <param name="handle">Capability handle to revoke or close.</param>
        /// <param name="flags">0 to revoke derived grants or close channel/thread/task handles, 1 to close a VMO or root DeviceCap handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus CapRevoke(ulong handle, ulong flags)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.CapRevoke, handle, flags, 0UL, 0UL, 0UL, 0UL, out _, out _);
        }

        /// <summary>Creates a bidirectional zero-copy IPC channel bound to a ring VMO (Call 4).</summary>
        /// <param name="ringVmoHandle">VMO handle backing the shared memory ring.</param>
        /// <param name="capacityPow2">Power-of-two ring slot count.</param>
        /// <param name="endpointA">Receives endpoint A capability handle.</param>
        /// <param name="endpointB">Receives endpoint B capability handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus ChannelCreate(ulong ringVmoHandle, ulong capacityPow2, out ulong endpointA, out ulong endpointB)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.ChannelCreate, ringVmoHandle, capacityPow2, 0UL, 0UL, 0UL, 0UL, out endpointA, out endpointB);
        }

        /// <summary>Signals the peer endpoint of an IPC channel and wakes blocked waiters (Call 5).</summary>
        /// <param name="endpointHandle">Sender channel endpoint handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus RingSignal(ulong endpointHandle)
        {
            return (BasaltStatus)FastRingSignal(endpointHandle);
        }

        /// <summary>Linearly moves a capability handle to the peer task over a channel (Call 6 send).</summary>
        /// <param name="endpointHandle">Sender channel endpoint handle.</param>
        /// <param name="handleToMove">Capability handle to transfer linearly.</param>
        /// <param name="slotToken">Receives the destination slot index.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus HandleTransferSend(ulong endpointHandle, ulong handleToMove, out ulong slotToken)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.HandleTransfer, endpointHandle, handleToMove, 0UL, 0UL, 0UL, 0UL, out slotToken, out _);
        }

        /// <summary>Dequeues the oldest linearly transferred capability handle on an endpoint (Call 6 receive).</summary>
        /// <param name="endpointHandle">Receiver channel endpoint handle.</param>
        /// <param name="receivedHandle">Receives the packed 64-bit capability handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus HandleTransferRecv(ulong endpointHandle, out ulong receivedHandle)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.HandleTransfer, endpointHandle, 0UL, 0UL, 0UL, 0UL, 0UL, out receivedHandle, out _);
        }

        /// <summary>Spawns a preemptive Ring-3 thread in a target task (Call 7).</summary>
        /// <param name="taskHandle">Target task capability handle, or 0 for the calling task.</param>
        /// <param name="entryRip">User-executable entry instruction pointer.</param>
        /// <param name="stackRsp">Optional explicit stack pointer, or 0 for a kernel guard-paged 16 KB stack.</param>
        /// <param name="arg0">Initial argument delivered to the spawned thread.</param>
        /// <param name="threadHandle">Receives the created thread capability handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus ThreadSpawn(ulong taskHandle, ulong entryRip, ulong stackRsp, ulong arg0, out ulong threadHandle)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.ThreadSpawn, taskHandle, entryRip, stackRsp, arg0, 0UL, 0UL, out threadHandle, out _);
        }

        /// <summary>Yields the current processor voluntarily (Call 8).</summary>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus ThreadYield()
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.ThreadYield, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, out _, out _);
        }

        /// <summary>Waits on an inline single handle, a VMO handle array, or a pure deadline timer (Call 9).</summary>
        /// <param name="waitVmoHandle">VMO handle containing handle array, or 0 for inline single-handle mode.</param>
        /// <param name="offsetOrInlineHandle">Byte offset in VMO, or the single handle when waitVmoHandle is 0.</param>
        /// <param name="count">Number of handles in the wait set (0 to 16).</param>
        /// <param name="mode">WaitAny or WaitAll mode.</param>
        /// <param name="timeoutTscDelta">Relative tick timeout, 0 for poll, or NoDeadline for infinite wait.</param>
        /// <param name="signaledIndex">Receives the zero-based satisfied handle index on Ok.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus WaitSetWait(
            ulong waitVmoHandle,
            ulong offsetOrInlineHandle,
            ulong count,
            WaitMode mode,
            ulong timeoutTscDelta,
            out ulong signaledIndex)
        {
            if (waitVmoHandle == 0UL && count == 1UL && mode == WaitMode.Any && timeoutTscDelta == 0UL)
            {
                signaledIndex = 0UL;
                return (BasaltStatus)FastChannelPoll(offsetOrInlineHandle);
            }
            return (BasaltStatus)Syscall6(
                (ulong)SyscallId.WaitSetWait,
                waitVmoHandle,
                offsetOrInlineHandle,
                count,
                (ulong)mode,
                timeoutTscDelta,
                0UL,
                out signaledIndex,
                out _);
        }

        /// <summary>Binds or updates <paramref name="watchedHandle"/> on a Channel-backed Event Port via Call 9.</summary>
        /// <param name="portEndpoint">Channel endpoint handle acting as the destination Event Port.</param>
        /// <param name="watchedHandle">Channel, IrqEvent, or Thread handle to observe.</param>
        /// <param name="eventMask">Requested event bitmask, or <see cref="PortEvents.None"/> for default kind events.</param>
        /// <param name="userKey">Caller-supplied 64-bit correlation key echoed in emitted packets.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus PortBind(ulong portEndpoint, ulong watchedHandle, PortEvents eventMask, ulong userKey)
        {
            return (BasaltStatus)Syscall6(
                (ulong)SyscallId.WaitSetWait,
                portEndpoint,
                watchedHandle,
                (ulong)eventMask,
                (ulong)WaitMode.PortBind,
                userKey,
                0UL,
                out _,
                out _);
        }

        /// <summary>Unbinds <paramref name="watchedHandle"/> (or all watched handles when 0) from an Event Port via Call 9.</summary>
        /// <param name="portEndpoint">Channel endpoint handle acting as the destination Event Port.</param>
        /// <param name="watchedHandle">Previously bound handle to unbind, or 0 to unbind all handles on the port.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus PortUnbind(ulong portEndpoint, ulong watchedHandle)
        {
            return (BasaltStatus)Syscall6(
                (ulong)SyscallId.WaitSetWait,
                portEndpoint,
                watchedHandle,
                0UL,
                (ulong)WaitMode.PortUnbind,
                0UL,
                0UL,
                out _,
                out _);
        }

        /// <summary>Blocks via Call 9 while the 32-bit word at <paramref name="userAddr"/> equals <paramref name="expectedValue"/>.</summary>
        /// <param name="userAddr">4-byte-aligned mapped user virtual address.</param>
        /// <param name="expectedValue">Expected 32-bit word value observed before sleeping.</param>
        /// <param name="timeoutTscDelta">Relative tick timeout, 0 for non-blocking check, or NoDeadline for infinite wait.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus FutexWait(ulong userAddr, uint expectedValue, ulong timeoutTscDelta)
        {
            return (BasaltStatus)Syscall6(
                (ulong)SyscallId.WaitSetWait,
                userAddr,
                expectedValue,
                0UL,
                (ulong)WaitMode.FutexWait,
                timeoutTscDelta,
                0UL,
                out _,
                out _);
        }

        /// <summary>Wakes up to <paramref name="maxWakeCount"/> threads waiting on the physical word backing <paramref name="userAddr"/> via Call 9.</summary>
        /// <param name="userAddr">4-byte-aligned mapped user virtual address.</param>
        /// <param name="maxWakeCount">Maximum number of waiting threads to wake.</param>
        /// <param name="wokenCount">Receives the number of threads woken.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus FutexWake(ulong userAddr, uint maxWakeCount, out ulong wokenCount)
        {
            return (BasaltStatus)Syscall6(
                (ulong)SyscallId.WaitSetWait,
                userAddr,
                maxWakeCount,
                0UL,
                (ulong)WaitMode.FutexWake,
                0UL,
                0UL,
                out wokenCount,
                out _);
        }

        /// <summary>Creates an isolated Ring-3 SIP or Pico-process task optionally bound to a supervisor fault channel (Call 10).</summary>
        /// <param name="taskFlags">TaskFlags bitmask.</param>
        /// <param name="faultEndpointHandle">Optional supervisor fault channel endpoint handle, or 0.</param>
        /// <param name="taskHandle">Receives the newly created Task capability handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus TaskCreate(TaskFlags taskFlags, ulong faultEndpointHandle, out ulong taskHandle)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.TaskCreate, (ulong)taskFlags, faultEndpointHandle, 0UL, 0UL, 0UL, 0UL, out taskHandle, out _);
        }

        /// <summary>Registers a per-thread Ring-3 Pico-process syscall trap handler and VMO trap-frame address (Call 11).</summary>
        /// <param name="trapHandlerRip">User-executable Ring-3 trap handler instruction pointer.</param>
        /// <param name="trapFrameVaddr">Single-page user-writable PicoTrapFrame virtual address.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus PicoTrapRegister(ulong trapHandlerRip, ulong trapFrameVaddr)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.PicoTrapRegister, trapHandlerRip, trapFrameVaddr, 0UL, 0UL, 0UL, 0UL, out _, out _);
        }

        /// <summary>Registers per-thread Pico-process syscall and synchronous exception reflection handlers (Call 11).</summary>
        /// <param name="trapHandlerRip">User-executable Ring-3 syscall trap handler instruction pointer.</param>
        /// <param name="trapFrameVaddr">Single-page user-writable PicoTrapFrame virtual address.</param>
        /// <param name="faultHandlerRip">Optional user-executable Ring-3 synchronous fault handler RIP, or 0 to disable.</param>
        /// <param name="faultFrameVaddr">Optional single-page user-writable PicoFaultFrame virtual address, or 0 to disable.</param>
        /// <param name="faultMask">Bitmask of synchronous exceptions to reflect, or <see cref="PicoFaultMask.None"/>.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus PicoTrapRegisterEx(
            ulong trapHandlerRip,
            ulong trapFrameVaddr,
            ulong faultHandlerRip,
            ulong faultFrameVaddr,
            PicoFaultMask faultMask)
        {
            return (BasaltStatus)Syscall6(
                (ulong)SyscallId.PicoTrapRegister,
                trapHandlerRip,
                trapFrameVaddr,
                faultHandlerRip,
                faultFrameVaddr,
                (ulong)faultMask,
                0UL,
                out _,
                out _);
        }

        /// <summary>Maps or unbinds a VMO in a PCIe device hardware IOMMU Second-Level Page Table at <paramref name="iova"/> (Call 12).</summary>
        /// <param name="deviceCapHandle">Exclusive DeviceCap capability handle with Map rights.</param>
        /// <param name="vmoHandle">VMO capability handle with Map and matching Read/Write rights.</param>
        /// <param name="iova">4 KB-aligned non-zero target I/O virtual address.</param>
        /// <param name="dmaRights">Hardware DMA permission mask or None to unbind.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus IommuBindVmo(ulong deviceCapHandle, ulong vmoHandle, ulong iova, DmaRights dmaRights)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.IommuBindVmo, deviceCapHandle, vmoHandle, iova, (ulong)dmaRights, 0UL, 0UL, out _, out _);
        }

        /// <summary>Maps non-MSI-X pages of PCIe <paramref name="barIndex"/> into the calling task as uncacheable RW+NX (Call 13).</summary>
        /// <param name="deviceCapHandle">Exclusive DeviceCap capability handle with Map rights.</param>
        /// <param name="barIndex">PCI BAR index (0 to 5) or <see cref="BarEcamConfig"/>.</param>
        /// <param name="targetVaddr">4 KB-aligned Ring-3 virtual destination base address.</param>
        /// <param name="mappedVaddr">Receives the mapped Ring-3 virtual base address.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus MmioMapBar(ulong deviceCapHandle, ulong barIndex, ulong targetVaddr, out ulong mappedVaddr)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.MmioMapBar, deviceCapHandle, barIndex, targetVaddr, 0UL, 0UL, 0UL, out mappedVaddr, out _);
        }

        /// <summary>Maps a PCIe device's 4 KB ECAM configuration space read-only, uncacheable, and non-executable (Call 13).</summary>
        /// <param name="deviceCapHandle">Exclusive DeviceCap capability handle with Read and Map rights.</param>
        /// <param name="targetVaddr">4 KB-aligned Ring-3 virtual destination address.</param>
        /// <param name="mappedVaddr">Receives the mapped Ring-3 virtual address.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus MmioMapEcamConfig(ulong deviceCapHandle, ulong targetVaddr, out ulong mappedVaddr)
        {
            return MmioMapBar(deviceCapHandle, BarEcamConfig, targetVaddr, out mappedVaddr);
        }

        /// <summary>Allocates an IOMMU IRTE slot, programs the kernel-mediated MSI-X or MSI entry, and returns an IrqEvent handle (Call 14).</summary>
        /// <param name="deviceCapHandle">Exclusive DeviceCap capability handle with Manage rights.</param>
        /// <param name="vectorIndex">Zero-based PCIe MSI-X vector index or <see cref="IrqVectorLegacyMsi"/>.</param>
        /// <param name="irqEventHandle">Receives the packed 64-bit IrqEvent capability handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static BasaltStatus IrqBindEvent(ulong deviceCapHandle, ulong vectorIndex, out ulong irqEventHandle)
        {
            return (BasaltStatus)Syscall6((ulong)SyscallId.IrqBindEvent, deviceCapHandle, vectorIndex, 0UL, 0UL, 0UL, 0UL, out irqEventHandle, out _);
        }
    }
}
