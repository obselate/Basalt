using System.Runtime.CompilerServices;
using Basalt.Sdk.Abi;

namespace Basalt.Sip.Common
{
    /// <summary>Inlined compatibility facade exposing <see cref="BasaltAbi"/> constants and syscalls to existing Ring-3 G# SIPs.</summary>
    public static class SipAbi
    {
        /// <summary>Infinite wait timeout sentinel matching TicklessPolicy.NoDeadline.</summary>
        public const ulong NoDeadline = BasaltAbi.NoDeadline;

        /// <summary>WaitMode value waking as soon as any single handle signals.</summary>
        public const ulong WaitAny = (ulong)WaitMode.Any;

        /// <summary>WaitMode value waking only when every handle is simultaneously signaled.</summary>
        public const ulong WaitAll = (ulong)WaitMode.All;

        /// <summary>WaitMode value binding or updating a watched handle on a Channel-backed Event Port.</summary>
        public const ulong WaitPortBind = (ulong)WaitMode.PortBind;

        /// <summary>WaitMode value unbinding a watched handle (or all handles when 0) from an Event Port.</summary>
        public const ulong WaitPortUnbind = (ulong)WaitMode.PortUnbind;

        /// <summary>Event Port flag indicating a channel received a signal, handle transfer, or fault record.</summary>
        public const uint PortEventReadable = (uint)PortEvents.Readable;

        /// <summary>Event Port flag indicating a watched channel peer closed or IRQ event disabled.</summary>
        public const uint PortEventPeerClosed = (uint)PortEvents.PeerClosed;

        /// <summary>Event Port flag indicating a watched IrqEvent fired.</summary>
        public const uint PortEventIrq = (uint)PortEvents.Irq;

        /// <summary>Event Port flag indicating a watched Thread exited or froze.</summary>
        public const uint PortEventThreadExited = (uint)PortEvents.ThreadExited;

        /// <summary>Event Port flag indicating a watched handle was linearly moved away.</summary>
        public const uint PortEventHandleMoved = (uint)PortEvents.HandleMoved;

        /// <summary>Event Port flag indicating a watched handle was closed or revoked.</summary>
        public const uint PortEventRevoked = (uint)PortEvents.Revoked;

        /// <summary>Byte offset inside an Event Port ring VMO where packet slot 0 begins.</summary>
        public const ulong PortRingHeaderBytes = EventPortPacket.RingHeaderBytes;

        /// <summary>Byte stride of one Event Port packet slot.</summary>
        public const ulong PortPacketStride = EventPortPacket.PacketStride;

        /// <summary>MapProt bitmask for read-only non-executable user mappings.</summary>
        public const ulong ProtRead = (ulong)MapProt.Read;

        /// <summary>MapProt value selectively unmapping an existing VMO view.</summary>
        public const ulong ProtNone = (ulong)MapProt.None;

        /// <summary>MapProt bitmask for read-write non-executable user mappings.</summary>
        public const ulong ProtReadWrite = (ulong)MapProt.ReadWrite;

        /// <summary>MapProt bitmask for read-execute non-writable user mappings.</summary>
        public const ulong ProtReadExec = (ulong)MapProt.ReadExec;

        /// <summary>MapProt flag replacing protections in-place on an existing matching VMO mapping.</summary>
        public const ulong ProtReplace = (ulong)MapProt.Replace;

        /// <summary>Capability right bit permitting read access.</summary>
        public const ulong RightsRead = (ulong)CapRights.Read;

        /// <summary>Capability right bit permitting write access.</summary>
        public const ulong RightsWrite = (ulong)CapRights.Write;

        /// <summary>Capability right bit permitting execute access.</summary>
        public const ulong RightsExecute = (ulong)CapRights.Execute;

        /// <summary>Capability right bit permitting virtual mapping.</summary>
        public const ulong RightsMap = (ulong)CapRights.Map;

        /// <summary>Capability right bit permitting attenuated grant derivation.</summary>
        public const ulong RightsGrant = (ulong)CapRights.Grant;

        /// <summary>Capability right bit permitting linear IPC handle transfer.</summary>
        public const ulong RightsTransfer = (ulong)CapRights.Transfer;

        /// <summary>Capability right bit permitting authoritative revocation and administration.</summary>
        public const ulong RightsManage = (ulong)CapRights.Manage;

        /// <summary>TaskFlags bit suspending a task on fault for inspection.</summary>
        public const ulong TaskFlagFreezeOnFault = (ulong)TaskFlags.FreezeOnFault;

        /// <summary>TaskFlags bit creating a Pico-process container.</summary>
        public const ulong TaskFlagPicoProcess = (ulong)TaskFlags.PicoProcess;

        /// <summary>TaskFlags bit atomically moving a bootstrap channel endpoint into slot 0 of the new child task.</summary>
        public const ulong TaskFlagBootstrapChannel = (ulong)TaskFlags.BootstrapChannel;

        /// <summary>TaskFlags bit binding a caller-supplied 64-bit launch correlation tag to child FaultRecords.</summary>
        public const ulong TaskFlagFaultTag = (ulong)TaskFlags.FaultTag;

        /// <summary>TaskFlags bit applying inescapable hierarchical subtree frame, handle, and thread quotas encoded in Arg4 and Arg5.</summary>
        public const ulong TaskFlagResourceQuota = (ulong)TaskFlags.ResourceQuota;

        /// <summary>DmaRights value selectively unbinding a single VMO IOVA mapping via Call 12.</summary>
        public const ulong DmaNone = (ulong)DmaRights.None;

        /// <summary>DmaRights bitmask permitting hardware DMA reads from bound VMO pages.</summary>
        public const ulong DmaRead = (ulong)DmaRights.Read;

        /// <summary>DmaRights bitmask permitting hardware DMA writes into bound VMO pages.</summary>
        public const ulong DmaWrite = (ulong)DmaRights.Write;

        /// <summary>DmaRights bitmask permitting bidirectional hardware DMA access to bound VMO pages.</summary>
        public const ulong DmaReadWrite = (ulong)DmaRights.ReadWrite;

        /// <summary>KernelStatus code returned when hardware IOMMU synchronous completion times out or fails.</summary>
        public const long StatusHardwareError = (long)BasaltStatus.HardwareError;

        /// <summary>Magic signature identifying the read-only Basalt Boot Info v1 handoff VMO.</summary>
        public const ulong BootInfoMagic = BasaltAbi.BootInfoMagic;

        /// <summary>Explicit Call 8 sentinel terminating the calling thread cleanly.</summary>
        public const ulong ThreadExitMagic = BasaltAbi.ThreadExitMagic;

        /// <summary>Call 14 IrqBindEvent sentinel selecting kernel-mediated IOMMU-remapped PCI MSI instead of MSI-X on dual-capability devices.</summary>
        public const ulong IrqVectorLegacyMsi = BasaltAbi.IrqVectorLegacyMsi;

        /// <summary>Call 13 MmioMapBar sentinel mapping a device's 4 KB PCIe ECAM config space page read-only, uncacheable, and non-executable.</summary>
        public const ulong BarEcamConfig = BasaltAbi.BarEcamConfig;

        /// <summary>Invokes a Ring-0 capability syscall through the sealed trampoline page.</summary>
        /// <param name="callId">Capability syscall identifier (0 to 14).</param>
        /// <param name="arg0">First syscall argument.</param>
        /// <param name="arg1">Second syscall argument.</param>
        /// <param name="arg2">Third syscall argument.</param>
        /// <param name="arg3">Fourth syscall argument.</param>
        /// <param name="arg4">Fifth syscall argument.</param>
        /// <param name="arg5">Sixth syscall argument.</param>
        /// <param name="out0">Receives primary output value.</param>
        /// <param name="out1">Receives secondary output value.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long Syscall6(ulong callId, ulong arg0, ulong arg1, ulong arg2, ulong arg3, ulong arg4, ulong arg5, out ulong out0, out ulong out1)
            => BasaltAbi.Syscall6(callId, arg0, arg1, arg2, arg3, arg4, arg5, out out0, out out1);

        /// <summary>Invokes Call 5 RingSignal directly through the sealed trampoline.</summary>
        /// <param name="endpointHandle">Sender channel endpoint handle.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long FastRingSignal(ulong endpointHandle) => BasaltAbi.FastRingSignal(endpointHandle);

        /// <summary>Invokes Call 9 non-blocking inline single-channel WaitSetWait directly through the sealed trampoline.</summary>
        /// <param name="endpointHandle">Channel endpoint handle to poll.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long FastChannelPoll(ulong endpointHandle) => BasaltAbi.FastChannelPoll(endpointHandle);

        /// <summary>Performs a volatile 64-bit load from a mapped VMO virtual address.</summary>
        /// <param name="addr">8-byte-aligned Ring-3 virtual address.</param>
        /// <returns>64-bit value loaded from memory.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static ulong ReadU64(ulong addr) => BasaltAbi.ReadU64(addr);

        /// <summary>Performs a volatile 64-bit store to a mapped VMO virtual address.</summary>
        /// <param name="addr">8-byte-aligned Ring-3 virtual address.</param>
        /// <param name="value">64-bit value to store.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void WriteU64(ulong addr, ulong value) => BasaltAbi.WriteU64(addr, value);

        /// <summary>Performs a volatile 32-bit load from a mapped VMO virtual address.</summary>
        /// <param name="addr">4-byte-aligned Ring-3 virtual address.</param>
        /// <returns>32-bit value loaded from memory.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static uint ReadU32(ulong addr) => BasaltAbi.ReadU32(addr);

        /// <summary>Performs a volatile 32-bit store to a mapped VMO virtual address.</summary>
        /// <param name="addr">4-byte-aligned Ring-3 virtual address.</param>
        /// <param name="value">32-bit value to store.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void WriteU32(ulong addr, uint value) => BasaltAbi.WriteU32(addr, value);

        /// <summary>Performs a volatile 16-bit load from a mapped VMO virtual address.</summary>
        /// <param name="addr">2-byte-aligned Ring-3 virtual address.</param>
        /// <returns>16-bit value loaded from memory.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static ushort ReadU16(ulong addr) => BasaltAbi.ReadU16(addr);

        /// <summary>Performs a volatile 16-bit store to a mapped VMO virtual address.</summary>
        /// <param name="addr">2-byte-aligned Ring-3 virtual address.</param>
        /// <param name="value">16-bit value to store.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void WriteU16(ulong addr, ushort value) => BasaltAbi.WriteU16(addr, value);

        /// <summary>Performs a volatile 8-bit load from a mapped VMO virtual address.</summary>
        /// <param name="addr">Ring-3 virtual address.</param>
        /// <returns>Byte loaded from memory.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static byte ReadU8(ulong addr) => BasaltAbi.ReadU8(addr);

        /// <summary>Performs a volatile 8-bit store to a mapped VMO virtual address.</summary>
        /// <param name="addr">Ring-3 virtual address.</param>
        /// <param name="value">Byte value to store.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void WriteU8(ulong addr, byte value) => BasaltAbi.WriteU8(addr, value);

        /// <summary>Atomically adds a 64-bit integer at <paramref name="addr"/> and returns the prior value.</summary>
        /// <param name="addr">8-byte-aligned Ring-3 virtual address.</param>
        /// <param name="delta">Signed-compatible unsigned addend.</param>
        /// <returns>Previous 64-bit value before addition.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static ulong AtomicAddU64(ulong addr, ulong delta) => BasaltAbi.AtomicAddU64(addr, delta);

        /// <summary>Atomically compares and exchanges a 32-bit integer at <paramref name="addr"/>.</summary>
        /// <param name="addr">4-byte-aligned Ring-3 virtual address.</param>
        /// <param name="expected">Expected prior 32-bit value.</param>
        /// <param name="desired">Replacement 32-bit value.</param>
        /// <returns>Prior 32-bit value observed at <paramref name="addr"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static uint AtomicCmpXchgU32(ulong addr, uint expected, uint desired) => BasaltAbi.AtomicCmpXchgU32(addr, expected, desired);

        /// <summary>Copies <paramref name="byteLen"/> bytes from <paramref name="src"/> to <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination Ring-3 virtual address.</param>
        /// <param name="src">Source Ring-3 virtual address.</param>
        /// <param name="byteLen">Number of bytes to copy.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void MemCopy(ulong dst, ulong src, ulong byteLen) => BasaltAbi.MemCopy(dst, src, byteLen);

        /// <summary>Zeroes <paramref name="byteLen"/> bytes starting at <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination Ring-3 virtual address.</param>
        /// <param name="byteLen">Number of bytes to zero.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void MemZero(ulong dst, ulong byteLen) => BasaltAbi.MemZero(dst, byteLen);

        /// <summary>Fills <paramref name="byteLen"/> bytes starting at <paramref name="dst"/> with <paramref name="value"/>.</summary>
        /// <param name="dst">Destination Ring-3 virtual address.</param>
        /// <param name="value">Byte value to write.</param>
        /// <param name="byteLen">Number of bytes to fill.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void MemSet(ulong dst, byte value, ulong byteLen) => BasaltAbi.MemSet(dst, value, byteLen);

        /// <summary>Fills <paramref name="count"/> 32-bit pixels starting at <paramref name="dst"/> with <paramref name="value"/>.</summary>
        /// <param name="dst">4-byte-aligned destination Ring-3 virtual address.</param>
        /// <param name="value">32-bit pixel value to replicate.</param>
        /// <param name="count">Number of 32-bit words to fill.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void FillU32(ulong dst, uint value, ulong count) => BasaltAbi.FillU32(dst, value, count);

        /// <summary>Compares <paramref name="byteLen"/> bytes between <paramref name="a"/> and <paramref name="b"/>.</summary>
        /// <param name="a">First Ring-3 virtual address.</param>
        /// <param name="b">Second Ring-3 virtual address.</param>
        /// <param name="byteLen">Number of bytes to compare.</param>
        /// <returns>Zero when equal, negative when a is less than b, or positive when a is greater than b.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long MemCompare(ulong a, ulong b, ulong byteLen) => BasaltAbi.MemCompare(a, b, byteLen);

        /// <summary>Recycles a heap allocation given its raw virtual address back to its segregated free list.</summary>
        /// <param name="addr">Raw object header address returned by the per-SIP heap.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void HeapReleaseRaw(ulong addr) => BasaltAbi.HeapReleaseRaw(addr);

        /// <summary>Returns the current live byte count allocated across the per-SIP local heap.</summary>
        /// <returns>Active live heap bytes.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static ulong HeapGetLiveBytes() => BasaltAbi.HeapGetLiveBytes();

        /// <summary>Returns the number of 256 KB VMO segments mapped by the per-SIP local heap.</summary>
        /// <returns>Mapped 256 KB heap segment count.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static ulong HeapGetSegmentCount() => BasaltAbi.HeapGetSegmentCount();

        /// <summary>Emits a CPU PAUSE or YIELD hint inside brief spin-wait loops.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void SpinPause() => BasaltAbi.SpinPause();

        /// <summary>Executes a full hardware memory fence ordering shared-ring loads and stores.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void MemoryFence() => BasaltAbi.MemoryFence();

        /// <summary>Reads the serialized 64-bit hardware Time Stamp Counter.</summary>
        /// <returns>Current 64-bit TSC tick count.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static ulong ReadTsc() => BasaltAbi.ReadTsc();

        /// <summary>Attempts to sample one 64-bit hardware random word via CPU RNG gated by <paramref name="allowFlags"/>.</summary>
        /// <param name="allowFlags">Entropy source flags published in BasaltBootPlatformExt.</param>
        /// <param name="value">Receives the sampled 64-bit hardware random word on success.</param>
        /// <returns>Non-zero when hardware entropy was produced, or 0 when unavailable.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static uint TryCpuRandom64(ulong allowFlags, out ulong value) => BasaltAbi.TryCpuRandom64(allowFlags, out value);

        /// <summary>Encrypts one 16-byte AES-128 block using read-only RX-branched hardware AES and zeroes vector registers.</summary>
        /// <param name="cpuFeatureFlags">Read-only CPU crypto feature flags from BasaltBootPlatformExt.</param>
        /// <param name="rk0">Reference to byte 0 of the 176-byte expanded AES-128 round-key buffer.</param>
        /// <param name="in0">Reference to byte 0 of the 16-byte input block.</param>
        /// <param name="out0">Reference to byte 0 of the 16-byte output block.</param>
        /// <returns>1 when hardware AES encrypted the block, or 0 for software fallback.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static uint Aes128EncryptBlockHw(ulong cpuFeatureFlags, ref byte rk0, ref byte in0, ref byte out0)
            => BasaltAbi.Aes128EncryptBlockHw(cpuFeatureFlags, ref rk0, ref in0, ref out0);

        /// <summary>Immediately zeroes volatile Ring-3 SIMD vector registers.</summary>
        /// <param name="cpuFeatureFlags">Read-only CPU crypto feature flags from BasaltBootPlatformExt.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void ZeroVectorRegs(ulong cpuFeatureFlags) => BasaltAbi.ZeroVectorRegs(cpuFeatureFlags);

        /// <summary>Allocates a zero-filled Virtual Memory Object (Call 0).</summary>
        /// <param name="byteLength">Requested size in bytes rounded up to 4 KB pages.</param>
        /// <param name="vmoHandle">Receives the created 64-bit capability handle.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long VmoCreate(ulong byteLength, out ulong vmoHandle)
            => (long)BasaltAbi.VmoCreate(byteLength, out vmoHandle);

        /// <summary>Maps a Virtual Memory Object slice into a task address space (Call 1).</summary>
        /// <param name="taskHandle">Target task handle, or 0 for the calling task.</param>
        /// <param name="vmoHandle">Capability handle to the VMO.</param>
        /// <param name="vaddrHint">Target 4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="offset">Page-aligned byte offset into the VMO.</param>
        /// <param name="length">Page-aligned byte length to map.</param>
        /// <param name="prot">Page protection mask enforcing W^X.</param>
        /// <param name="mappedVaddr">Receives the mapped virtual address.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long VmoMap(ulong taskHandle, ulong vmoHandle, ulong vaddrHint, ulong offset, ulong length, ulong prot, out ulong mappedVaddr)
            => (long)BasaltAbi.VmoMap(taskHandle, vmoHandle, vaddrHint, offset, length, (MapProt)prot, out mappedVaddr);

        /// <summary>Derives a monotonically attenuated VMO or exclusive revocable DeviceCap handle (Call 2).</summary>
        /// <param name="sourceHandle">Source VMO or root DeviceCap capability handle with Grant rights.</param>
        /// <param name="restrictedRights">Subset of source rights to encode in the derived handle.</param>
        /// <param name="derivedHandle">Receives the attenuated handle on success.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long CapGrant(ulong sourceHandle, ulong restrictedRights, out ulong derivedHandle)
            => (long)BasaltAbi.CapGrant(sourceHandle, (CapRights)restrictedRights, out derivedHandle);

        /// <summary>Derives a monotonically attenuated VMO capability handle (Call 2).</summary>
        /// <param name="vmoHandle">Source VMO capability handle with Grant rights.</param>
        /// <param name="restrictedRights">Subset of source rights to encode in the derived handle.</param>
        /// <param name="derivedHandle">Receives the attenuated VMO handle on success.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long VmoGrant(ulong vmoHandle, ulong restrictedRights, out ulong derivedHandle)
            => CapGrant(vmoHandle, restrictedRights, out derivedHandle);

        /// <summary>Selectively unmaps an exact or subrange virtual mapping of a VMO (Call 1 with MapProt.None).</summary>
        /// <param name="taskHandle">Target task handle, or 0 for the calling task.</param>
        /// <param name="vmoHandle">Capability handle to the VMO.</param>
        /// <param name="vaddr">4 KB-aligned Ring-3 virtual start address.</param>
        /// <param name="offset">4 KB-aligned VMO byte offset.</param>
        /// <param name="length">4 KB-aligned byte length to unmap.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long VmoUnmap(ulong taskHandle, ulong vmoHandle, ulong vaddr, ulong offset, ulong length)
            => (long)BasaltAbi.VmoUnmap(taskHandle, vmoHandle, vaddr, offset, length);

        /// <summary>Updates W^X page protections in-place on an existing matching VMO mapping (Call 1 with MapProt.Replace).</summary>
        /// <param name="taskHandle">Target task handle, or 0 for the calling task.</param>
        /// <param name="vmoHandle">Capability handle to the VMO.</param>
        /// <param name="vaddr">4 KB-aligned Ring-3 virtual start address.</param>
        /// <param name="offset">4 KB-aligned VMO byte offset.</param>
        /// <param name="length">4 KB-aligned byte length to reprotect.</param>
        /// <param name="prot">Target W^X protection mask.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long VmoProtect(ulong taskHandle, ulong vmoHandle, ulong vaddr, ulong offset, ulong length, ulong prot)
            => (long)BasaltAbi.VmoProtect(taskHandle, vmoHandle, vaddr, offset, length, (MapProt)prot);

        /// <summary>Revokes derived VMO or DeviceCap leases or closes a capability handle (Call 3).</summary>
        /// <param name="handle">Capability handle to revoke or close.</param>
        /// <param name="flags">0 to revoke derived grants or close channel/thread/task handles, 1 to close a VMO or root DeviceCap handle.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long CapRevoke(ulong handle, ulong flags)
            => (long)BasaltAbi.CapRevoke(handle, flags);

        /// <summary>Creates an isolated Ring-3 SIP or Pico-process task optionally bound to a supervisor fault channel (Call 10).</summary>
        /// <param name="taskFlags">TaskFlags bitmask.</param>
        /// <param name="faultEndpointHandle">Optional supervisor fault channel endpoint handle, or 0.</param>
        /// <param name="taskHandle">Receives the newly created Task capability handle.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long TaskCreate(ulong taskFlags, ulong faultEndpointHandle, out ulong taskHandle)
            => (long)BasaltAbi.TaskCreate((TaskFlags)taskFlags, faultEndpointHandle, out taskHandle);

        /// <summary>Creates an isolated child task bound to a hierarchical subtree frame, handle, and thread quota (Call 10).</summary>
        /// <param name="taskFlags">TaskFlags bitmask combined with TaskFlagResourceQuota.</param>
        /// <param name="faultEndpointHandle">Optional validated supervisor fault channel endpoint handle, or 0.</param>
        /// <param name="maxFrames">Maximum 4 KB physical frames permitted across the child and all its descendants.</param>
        /// <param name="maxHandles">Maximum simultaneous live capability handles across the subtree.</param>
        /// <param name="maxThreads">Maximum simultaneous live threads across the subtree.</param>
        /// <param name="taskHandle">Receives the newly created Task capability handle.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long TaskCreateWithQuota(
            ulong taskFlags,
            ulong faultEndpointHandle,
            ulong maxFrames,
            ulong maxHandles,
            ulong maxThreads,
            out ulong taskHandle)
        {
            ulong packed = (maxThreads << 32) | (maxHandles & 0xFFFFFFFFUL);
            return BasaltAbi.Syscall6(10UL, taskFlags | TaskFlagResourceQuota, faultEndpointHandle, 0UL, 0UL, maxFrames, packed, out taskHandle, out _);
        }

        /// <summary>Creates an isolated child task with optional atomic bootstrap channel handoff and launch correlation tag (Call 10).</summary>
        /// <param name="taskFlags">TaskFlags bitmask.</param>
        /// <param name="faultEndpointHandle">Optional validated supervisor fault channel endpoint handle, or 0.</param>
        /// <param name="bootstrapEndpointHandle">Channel endpoint moved atomically into child slot 0 when BootstrapChannel is set.</param>
        /// <param name="faultTag">Non-zero 64-bit launch correlation tag when FaultTag is set.</param>
        /// <param name="taskHandle">Receives the parent packed Task capability handle.</param>
        /// <param name="childBootstrapHandle">Receives the child-local packed Channel handle at slot 0.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long TaskCreateWithBootstrap(
            ulong taskFlags,
            ulong faultEndpointHandle,
            ulong bootstrapEndpointHandle,
            ulong faultTag,
            out ulong taskHandle,
            out ulong childBootstrapHandle)
            => BasaltAbi.Syscall6(10UL, taskFlags, faultEndpointHandle, bootstrapEndpointHandle, faultTag, 0UL, 0UL, out taskHandle, out childBootstrapHandle);

        /// <summary>Creates an isolated child task combining atomic bootstrap channel handoff, fault correlation tag, and hierarchical subtree resource quotas (Call 10).</summary>
        /// <param name="taskFlags">TaskFlags bitmask.</param>
        /// <param name="faultEndpointHandle">Optional validated supervisor fault channel endpoint handle, or 0.</param>
        /// <param name="bootstrapEndpointHandle">Channel endpoint moved atomically into child slot 0.</param>
        /// <param name="faultTag">Non-zero 64-bit launch correlation tag.</param>
        /// <param name="maxFrames">Maximum 4 KB physical frames permitted across the child subtree.</param>
        /// <param name="maxHandles">Maximum simultaneous live capability handles across the child subtree.</param>
        /// <param name="maxThreads">Maximum simultaneous live threads across the child subtree.</param>
        /// <param name="taskHandle">Receives the parent packed Task capability handle.</param>
        /// <param name="childBootstrapHandle">Receives the child-local packed Channel handle at slot 0.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long TaskCreateWithBootstrapAndQuota(
            ulong taskFlags,
            ulong faultEndpointHandle,
            ulong bootstrapEndpointHandle,
            ulong faultTag,
            ulong maxFrames,
            ulong maxHandles,
            ulong maxThreads,
            out ulong taskHandle,
            out ulong childBootstrapHandle)
        {
            ulong allFlags = taskFlags | TaskFlagBootstrapChannel | TaskFlagFaultTag | TaskFlagResourceQuota;
            ulong packed = (maxThreads << 32) | (maxHandles & 0xFFFFFFFFUL);
            return BasaltAbi.Syscall6(10UL, allFlags, faultEndpointHandle, bootstrapEndpointHandle, faultTag, maxFrames, packed, out taskHandle, out childBootstrapHandle);
        }

        /// <summary>Registers a per-thread Ring-3 Pico-process syscall trap handler and VMO trap-frame address (Call 11).</summary>
        /// <param name="trapHandlerRip">User-executable Ring-3 trap handler instruction pointer.</param>
        /// <param name="trapFrameVaddr">Single-page user-writable PicoTrapFrame virtual address.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long PicoTrapRegister(ulong trapHandlerRip, ulong trapFrameVaddr)
            => (long)BasaltAbi.PicoTrapRegister(trapHandlerRip, trapFrameVaddr);

        /// <summary>Creates a bidirectional zero-copy IPC channel bound to a ring VMO (Call 4).</summary>
        /// <param name="ringVmoHandle">VMO handle backing the shared memory ring.</param>
        /// <param name="capacityPow2">Power-of-two ring slot count.</param>
        /// <param name="endpointA">Receives endpoint A capability handle.</param>
        /// <param name="endpointB">Receives endpoint B capability handle.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long ChannelCreate(ulong ringVmoHandle, ulong capacityPow2, out ulong endpointA, out ulong endpointB)
            => (long)BasaltAbi.ChannelCreate(ringVmoHandle, capacityPow2, out endpointA, out endpointB);

        /// <summary>Signals the peer endpoint of an IPC channel and wakes blocked waiters (Call 5).</summary>
        /// <param name="endpointHandle">Sender channel endpoint handle.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long RingSignal(ulong endpointHandle) => (long)BasaltAbi.RingSignal(endpointHandle);

        /// <summary>Linearly moves a capability handle to the peer task over a channel (Call 6 send).</summary>
        /// <param name="endpointHandle">Sender channel endpoint handle.</param>
        /// <param name="handleToMove">Capability handle to transfer linearly.</param>
        /// <param name="slotToken">Receives the destination slot index.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long HandleTransferSend(ulong endpointHandle, ulong handleToMove, out ulong slotToken)
            => (long)BasaltAbi.HandleTransferSend(endpointHandle, handleToMove, out slotToken);

        /// <summary>Dequeues the oldest linearly transferred capability handle on an endpoint (Call 6 receive).</summary>
        /// <param name="endpointHandle">Receiver channel endpoint handle.</param>
        /// <param name="receivedHandle">Receives the packed 64-bit capability handle.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long HandleTransferRecv(ulong endpointHandle, out ulong receivedHandle)
            => (long)BasaltAbi.HandleTransferRecv(endpointHandle, out receivedHandle);

        /// <summary>Spawns a preemptive Ring-3 thread in a target task (Call 7).</summary>
        /// <param name="taskHandle">Target task capability handle, or 0 for the calling task.</param>
        /// <param name="entryRip">User-executable entry instruction pointer.</param>
        /// <param name="stackRsp">Optional explicit stack pointer, or 0 for a kernel guard-paged 16 KB stack.</param>
        /// <param name="arg0">Initial argument delivered to the spawned thread.</param>
        /// <param name="threadHandle">Receives the created thread capability handle.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long ThreadSpawn(ulong taskHandle, ulong entryRip, ulong stackRsp, ulong arg0, out ulong threadHandle)
            => (long)BasaltAbi.ThreadSpawn(taskHandle, entryRip, stackRsp, arg0, out threadHandle);

        /// <summary>Yields the current processor voluntarily (Call 8).</summary>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long ThreadYield() => (long)BasaltAbi.ThreadYield();

        /// <summary>Waits on an inline single handle, a VMO handle array, or a pure deadline timer (Call 9).</summary>
        /// <param name="waitVmoHandle">VMO handle containing handle array, or 0 for inline single-handle mode.</param>
        /// <param name="offsetOrInlineHandle">Byte offset in VMO, or the single handle when waitVmoHandle is 0.</param>
        /// <param name="count">Number of handles in the wait set (0 to 16).</param>
        /// <param name="mode">WaitAny (0) or WaitAll (1).</param>
        /// <param name="timeoutTscDelta">Relative TSC tick timeout, 0 for poll, or NoDeadline for infinite wait.</param>
        /// <param name="signaledIndex">Receives the zero-based satisfied handle index on Ok.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long WaitSetWait(
            ulong waitVmoHandle,
            ulong offsetOrInlineHandle,
            ulong count,
            ulong mode,
            ulong timeoutTscDelta,
            out ulong signaledIndex)
            => (long)BasaltAbi.WaitSetWait(waitVmoHandle, offsetOrInlineHandle, count, (WaitMode)mode, timeoutTscDelta, out signaledIndex);

        /// <summary>Binds or updates <paramref name="watchedHandle"/> on a Channel-backed Event Port via Call 9.</summary>
        /// <param name="portEndpoint">Channel endpoint acting as the destination Event Port.</param>
        /// <param name="watchedHandle">Channel, IrqEvent, or Thread handle to observe.</param>
        /// <param name="eventMask">Requested event bitmask, or 0 for default kind events.</param>
        /// <param name="userKey">Caller-supplied 64-bit correlation key echoed in packets.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long PortBind(ulong portEndpoint, ulong watchedHandle, ulong eventMask, ulong userKey)
            => (long)BasaltAbi.PortBind(portEndpoint, watchedHandle, (PortEvents)(uint)eventMask, userKey);

        /// <summary>Unbinds <paramref name="watchedHandle"/> (or all handles when 0) from an Event Port via Call 9.</summary>
        /// <param name="portEndpoint">Channel endpoint acting as the destination Event Port.</param>
        /// <param name="watchedHandle">Previously bound handle to unbind, or 0 to unbind all handles.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long PortUnbind(ulong portEndpoint, ulong watchedHandle)
            => (long)BasaltAbi.PortUnbind(portEndpoint, watchedHandle);

        /// <summary>Maps a VMO into a PCIe device hardware IOMMU Second-Level Page Table at <paramref name="iova"/> (Call 12).</summary>
        /// <param name="deviceCapHandle">Exclusive DeviceCap capability handle with Map rights.</param>
        /// <param name="vmoHandle">VMO capability handle with Map and matching Read/Write rights.</param>
        /// <param name="iova">4 KB-aligned non-zero target I/O virtual address.</param>
        /// <param name="dmaRights">Hardware DMA read/write permission mask.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long IommuBindVmo(ulong deviceCapHandle, ulong vmoHandle, ulong iova, ulong dmaRights)
            => (long)BasaltAbi.IommuBindVmo(deviceCapHandle, vmoHandle, iova, (DmaRights)dmaRights);

        /// <summary>Selectively unbinds one active VMO-to-IOVA DMA mapping while preserving other device bindings (Call 12 with DmaNone).</summary>
        /// <param name="deviceCapHandle">Exclusive DeviceCap capability handle with Map rights.</param>
        /// <param name="vmoHandle">VMO capability handle bound at <paramref name="iova"/>.</param>
        /// <param name="iova">4 KB-aligned I/O virtual base address to unbind.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long IommuUnbindVmo(ulong deviceCapHandle, ulong vmoHandle, ulong iova)
            => (long)BasaltAbi.IommuBindVmo(deviceCapHandle, vmoHandle, iova, DmaRights.None);

        /// <summary>Maps non-MSI-X pages of PCIe <paramref name="barIndex"/> into the calling task as uncacheable RW+NX (Call 13).</summary>
        /// <param name="deviceCapHandle">Exclusive DeviceCap capability handle with Map rights.</param>
        /// <param name="barIndex">PCI BAR index (0 to 5) or <see cref="BarEcamConfig"/>.</param>
        /// <param name="targetVaddr">4 KB-aligned Ring-3 virtual destination base address.</param>
        /// <param name="mappedVaddr">Receives the mapped Ring-3 virtual base address.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long MmioMapBar(ulong deviceCapHandle, ulong barIndex, ulong targetVaddr, out ulong mappedVaddr)
            => (long)BasaltAbi.MmioMapBar(deviceCapHandle, barIndex, targetVaddr, out mappedVaddr);

        /// <summary>Maps a PCIe device's 4 KB ECAM configuration space read-only, uncacheable, and non-executable (Call 13).</summary>
        /// <param name="deviceCapHandle">Exclusive DeviceCap capability handle with Read and Map rights.</param>
        /// <param name="targetVaddr">4 KB-aligned Ring-3 virtual destination address.</param>
        /// <param name="mappedVaddr">Receives the mapped Ring-3 virtual address.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long MmioMapEcamConfig(ulong deviceCapHandle, ulong targetVaddr, out ulong mappedVaddr)
            => (long)BasaltAbi.MmioMapEcamConfig(deviceCapHandle, targetVaddr, out mappedVaddr);

        /// <summary>Allocates an IOMMU IRTE slot, programs the kernel-mediated MSI-X table entry, and returns an IrqEvent handle (Call 14).</summary>
        /// <param name="deviceCapHandle">Exclusive DeviceCap capability handle with Manage rights.</param>
        /// <param name="vectorIndex">Zero-based PCIe MSI-X vector index.</param>
        /// <param name="irqEventHandle">Receives the packed 64-bit IrqEvent capability handle.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static long IrqBindEvent(ulong deviceCapHandle, ulong vectorIndex, out ulong irqEventHandle)
            => (long)BasaltAbi.IrqBindEvent(deviceCapHandle, vectorIndex, out irqEventHandle);
    }
}
