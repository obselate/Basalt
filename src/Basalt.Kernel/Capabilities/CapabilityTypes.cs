using System;
using System.Runtime.InteropServices;

namespace Basalt.Kernel.Capabilities
{
    /// <summary>Defines stable negative error codes and success status returned across the Ring-3 capability ABI.</summary>
    internal enum KernelStatus : int
    {
        /// <summary>Operation succeeded.</summary>
        Ok = 0,

        /// <summary>Caller passed a misaligned, out-of-range, or invalid parameter.</summary>
        InvalidArgument = -1,

        /// <summary>Handle index, kind, rights encoding, or generation tag did not match a live slot.</summary>
        InvalidHandle = -2,

        /// <summary>Capability handle lacks the rights required for the requested operation.</summary>
        AccessDenied = -3,

        /// <summary>Requested virtual mapping violated strict write-xor-execute enforcement.</summary>
        WxViolation = -4,

        /// <summary>Kernel object table, handle table, or physical frame allocator is exhausted.</summary>
        OutOfMemory = -5,

        /// <summary>Syscall originated outside the kernel-mapped sealed capability trampoline.</summary>
        InvalidSyscallOrigin = -6,

        /// <summary>Derived capability or mapping was invalidated by an authoritative revocation.</summary>
        Revoked = -7,

        /// <summary>Device DMA operation requires an active hardware IOMMU isolation domain.</summary>
        IommuRequired = -8,

        /// <summary>Wait deadline elapsed or non-blocking receive queue was empty.</summary>
        TimedOut = -9,

        /// <summary>Peer endpoint of the IPC channel was closed and no pending signal or handle remains.</summary>
        PeerClosed = -10,

        /// <summary>Bounded transfer queue is full or endpoint cannot move while transferred handles are queued.</summary>
        Busy = -11
    }

    /// <summary>Enumerates kernel object types addressable through generational capability handles.</summary>
    internal enum ObjectKind : byte
    {
        /// <summary>Unused or invalidated capability slot.</summary>
        None = 0,

        /// <summary>Virtual Memory Object backed by physical pages.</summary>
        Vmo = 1,

        /// <summary>Asynchronous IPC message channel endpoint.</summary>
        Channel = 2,

        /// <summary>Isolated Ring-3 task address space and handle domain.</summary>
        Task = 3,

        /// <summary>Schedulable execution thread within a task.</summary>
        Thread = 4,

        /// <summary>Interrupt delivery event object.</summary>
        IrqEvent = 5,

        /// <summary>Hardware MMIO and DMA device capability.</summary>
        DeviceCap = 6
    }

    /// <summary>Specifies monotonically attenuable permission bits encoded in capability handles and slots.</summary>
    [Flags]
    internal enum RightsMask : byte
    {
        /// <summary>No permissions granted.</summary>
        None = 0,

        /// <summary>Permits read access to mapped memory or object state.</summary>
        Read = 1 << 0,

        /// <summary>Permits write access to mapped memory or object state.</summary>
        Write = 1 << 1,

        /// <summary>Permits instruction fetch on mapped memory.</summary>
        Execute = 1 << 2,

        /// <summary>Permits mapping a VMO into an address space.</summary>
        Map = 1 << 3,

        /// <summary>Permits deriving attenuated child capabilities.</summary>
        Grant = 1 << 4,

        /// <summary>Permits transferring the handle across IPC channels.</summary>
        Transfer = 1 << 5,

        /// <summary>Permits administrative control including authoritative revocation.</summary>
        Manage = 1 << 6,

        /// <summary>Full initial rights assigned to a newly created VMO handle.</summary>
        AllVmo = Read | Write | Execute | Map | Grant | Transfer | Manage,

        /// <summary>Full administrative rights assigned to a parent task handle.</summary>
        AllTask = Map | Manage | Transfer | Grant,

        /// <summary>Full rights assigned to newly created IPC channel endpoints.</summary>
        AllChannel = Read | Write | Transfer | Manage,

        /// <summary>Full rights assigned to spawned thread handles.</summary>
        AllThread = Read | Manage | Transfer,

        /// <summary>Full rights assigned to hardware PCIe device capability handles.</summary>
        AllDeviceCap = Read | Write | Map | Grant | Transfer | Manage,

        /// <summary>Full rights assigned to kernel-mediated IRQ event handles.</summary>
        AllIrqEvent = Read | Transfer | Manage
    }

    /// <summary>Specifies hardware DMA access permissions for an IOMMU VMO binding.</summary>
    [Flags]
    internal enum DmaRights : uint
    {
        /// <summary>No DMA access permitted.</summary>
        None = 0,

        /// <summary>Permits the PCIe device to DMA-read from the bound VMO frames.</summary>
        Read = 1 << 0,

        /// <summary>Permits the PCIe device to DMA-write into the bound VMO frames.</summary>
        Write = 1 << 1,

        /// <summary>Permits both device DMA reads and DMA writes on the bound VMO frames.</summary>
        ReadWrite = Read | Write
    }

    /// <summary>Defines synthetic non-CPU fault kind codes reported in <see cref="FaultRecord.FaultKind"/>.</summary>
    internal static class FaultKinds
    {
        /// <summary>Hardware IOMMU DMA or interrupt-remapping violation intercepted from VT-d or AMD-Vi.</summary>
        internal const uint IommuDma = 0x100u;
    }

    /// <summary>Controls whether WaitSetWait wakes when any handle signals or only when every handle is simultaneously signaled.</summary>
    internal enum WaitMode : uint
    {
        /// <summary>Wakes as soon as any single handle in the wait set becomes satisfied.</summary>
        WaitAny = 0,

        /// <summary>Wakes only when all handles in the wait set are simultaneously satisfied.</summary>
        WaitAll = 1
    }

    /// <summary>Specifies page protection flags requested for a virtual memory mapping.</summary>
    [Flags]
    internal enum MapProt : uint
    {
        /// <summary>No access permissions.</summary>
        None = 0,

        /// <summary>Readable user mapping.</summary>
        Read = 1 << 0,

        /// <summary>Writable user mapping (mutually exclusive with <see cref="Execute"/>).</summary>
        Write = 1 << 1,

        /// <summary>Executable user mapping (mutually exclusive with <see cref="Write"/>).</summary>
        Execute = 1 << 2
    }

    /// <summary>Controls per-task lifecycle and fault-handling policy.</summary>
    [Flags]
    internal enum TaskFlags : uint
    {
        /// <summary>Default policy that kills and reclaims the task on unhandled faults.</summary>
        None = 0,

        /// <summary>Suspends the task and preserves its trap frame for inspection on fault.</summary>
        FreezeOnFault = 1 << 0,

        /// <summary>Marks the task as a Ring-3 Pico-process container for Stage 4 compatibility workloads.</summary>
        PicoProcess = 1 << 1
    }

    /// <summary>Stores the authoritative kernel-side capability binding inside a task handle table.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct CapabilitySlot
    {
        /// <summary>Monotonically incremented slot generation preventing stale handle reuse.</summary>
        internal uint Generation;

        /// <summary>Kernel object table identifier referenced by this slot.</summary>
        internal uint ObjectId;

        /// <summary>Kernel object type bound to this slot.</summary>
        internal ObjectKind Kind;

        /// <summary>Effective permission bitmask authorized for this handle.</summary>
        internal RightsMask Rights;

        /// <summary>Non-zero when this slot holds an attenuated handle created by VmoGrant.</summary>
        internal byte IsDerivedGrant;

        /// <summary>Reserved byte for future flags.</summary>
        internal byte Reserved;

        /// <summary>Expected object generation counter matching the referenced task or thread at insertion time.</summary>
        internal uint TargetGeneration;
    }

    /// <summary>Records diagnostic details for the most recent Ring-3 hardware fault.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct FaultRecord
    {
        /// <summary>Identifier of the task that triggered the fault.</summary>
        internal ulong FaultingTask;

        /// <summary>Architectural CPU exception vector number.</summary>
        internal uint FaultKind;

        /// <summary>CPU-pushed hardware error code.</summary>
        internal uint ExtraCode;

        /// <summary>Instruction pointer at which the fault occurred.</summary>
        internal ulong FaultRip;

        /// <summary>Faulting linear address from CR2 for page faults, or zero otherwise.</summary>
        internal ulong FaultAddress;

        /// <summary>Non-zero inspector token when the task was frozen via <see cref="TaskFlags.FreezeOnFault"/>.</summary>
        internal ulong FrozenStateHandle;
    }

    /// <summary>Packs and unpacks 64-bit generational capability handle tokens.</summary>
    internal static class HandleCodec
    {
        /// <summary>Encodes generation, rights, object kind, and slot index into one 64-bit handle.</summary>
        /// <param name="generation">32-bit slot generation counter.</param>
        /// <param name="rights">8-bit rights bitmask.</param>
        /// <param name="kind">4-bit object kind tag.</param>
        /// <param name="slotIndex">20-bit per-task handle table index.</param>
        /// <returns>The packed 64-bit capability handle.</returns>
        internal static ulong Pack(uint generation, RightsMask rights, ObjectKind kind, uint slotIndex)
        {
            return ((ulong)generation << 32)
                 | ((ulong)(byte)rights << 24)
                 | (((ulong)(byte)kind & 0xFUL) << 20)
                 | ((ulong)slotIndex & 0xFFFFFUL);
        }

        /// <summary>Extracts the 32-bit generation counter from a packed capability handle.</summary>
        /// <param name="handle">The packed 64-bit handle.</param>
        /// <returns>The encoded generation counter.</returns>
        internal static uint GetGeneration(ulong handle) => (uint)(handle >> 32);

        /// <summary>Extracts the permission bitmask from a packed capability handle.</summary>
        /// <param name="handle">The packed 64-bit handle.</param>
        /// <returns>The encoded rights mask.</returns>
        internal static RightsMask GetRights(ulong handle) => (RightsMask)(byte)((handle >> 24) & 0xFFUL);

        /// <summary>Extracts the object kind tag from a packed capability handle.</summary>
        /// <param name="handle">The packed 64-bit handle.</param>
        /// <returns>The encoded object kind.</returns>
        internal static ObjectKind GetKind(ulong handle) => (ObjectKind)(byte)((handle >> 20) & 0xFUL);

        /// <summary>Extracts the 20-bit per-task slot index from a packed capability handle.</summary>
        /// <param name="handle">The packed 64-bit handle.</param>
        /// <returns>The zero-based slot index.</returns>
        internal static uint GetSlotIndex(ulong handle) => (uint)(handle & 0xFFFFFUL);
    }
}
