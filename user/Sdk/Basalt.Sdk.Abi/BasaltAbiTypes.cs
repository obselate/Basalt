using System;
using System.Runtime.InteropServices;

namespace Basalt.Sdk.Abi
{
    /// <summary>Stable signed status codes returned across the frozen 15-call Basalt Ring-0 capability ABI.</summary>
    public enum BasaltStatus : long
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
        Busy = -11,

        /// <summary>Hardware IOMMU invalidation or command completion failed or timed out.</summary>
        HardwareError = -12
    }

    /// <summary>Frozen 15-call Ring-0 capability syscall identifiers (Calls 0 through 14).</summary>
    public enum SyscallId : ulong
    {
        /// <summary>Call 0: Allocate a zero-filled Virtual Memory Object.</summary>
        VmoCreate = 0,

        /// <summary>Call 1: Map, unmap, or reprotect a VMO slice in a task address space.</summary>
        VmoMap = 1,

        /// <summary>Call 2: Derive a monotonically attenuated VMO or exclusive DeviceCap grant.</summary>
        CapGrant = 2,

        /// <summary>Call 3: Revoke derived grants or close a capability handle.</summary>
        CapRevoke = 3,

        /// <summary>Call 4: Create a bidirectional zero-copy IPC channel bound to a ring VMO.</summary>
        ChannelCreate = 4,

        /// <summary>Call 5: Signal the peer endpoint of an IPC channel and wake blocked waiters.</summary>
        RingSignal = 5,

        /// <summary>Call 6: Linearly move or dequeue a capability handle over an IPC channel.</summary>
        HandleTransfer = 6,

        /// <summary>Call 7: Spawn a preemptive Ring-3 thread in a target task.</summary>
        ThreadSpawn = 7,

        /// <summary>Call 8: Yield the current processor or terminate the calling thread.</summary>
        ThreadYield = 8,

        /// <summary>Call 9: Wait on an inline handle, handle array VMO, or pure tickless deadline.</summary>
        WaitSetWait = 9,

        /// <summary>Call 10: Create an isolated Ring-3 SIP or Pico-process child task.</summary>
        TaskCreate = 10,

        /// <summary>Call 11: Register a per-thread Ring-3 Pico-process syscall trap handler.</summary>
        PicoTrapRegister = 11,

        /// <summary>Call 12: Bind or unbind a VMO in a PCIe device hardware IOMMU domain.</summary>
        IommuBindVmo = 12,

        /// <summary>Call 13: Map non-MSI-X pages of a PCIe BAR as uncacheable RW+NX.</summary>
        MmioMapBar = 13,

        /// <summary>Call 14: Allocate an IOMMU IRTE slot and bind an IrqEvent handle to a PCIe vector.</summary>
        IrqBindEvent = 14
    }

    /// <summary>Capability right bitmask governing Ring-0 handle operations and monotonic attenuation.</summary>
    [Flags]
    public enum CapRights : ulong
    {
        /// <summary>No capability rights.</summary>
        None = 0,

        /// <summary>Permits reading object data or state.</summary>
        Read = 1,

        /// <summary>Permits mutating object data or state.</summary>
        Write = 2,

        /// <summary>Permits mapping VMO pages executable (subject to W^X).</summary>
        Execute = 4,

        /// <summary>Permits mapping VMO or device memory into virtual or IOVA space.</summary>
        Map = 8,

        /// <summary>Permits deriving monotonically attenuated child grants.</summary>
        Grant = 16,

        /// <summary>Permits linear IPC handle transfer over a channel.</summary>
        Transfer = 32,

        /// <summary>Permits authoritative revocation and device/task administration.</summary>
        Manage = 64
    }

    /// <summary>Virtual memory mapping protection flags enforcing strict write-xor-execute (W^X).</summary>
    [Flags]
    public enum MapProt : ulong
    {
        /// <summary>Unmap an existing virtual range via Call 1.</summary>
        None = 0,

        /// <summary>Read-only non-executable user mapping.</summary>
        Read = 1,

        /// <summary>Read-write non-executable user mapping.</summary>
        ReadWrite = 3,

        /// <summary>Read-execute non-writable user mapping.</summary>
        ReadExec = 5,

        /// <summary>Flag instructing Call 1 to update protections in-place on an existing matching VMO mapping.</summary>
        Replace = 8
    }

    /// <summary>Hardware IOMMU Second-Level Page Table DMA permission flags for Call 12.</summary>
    [Flags]
    public enum DmaRights : ulong
    {
        /// <summary>Selectively unbind an existing VMO-to-IOVA mapping.</summary>
        None = 0,

        /// <summary>Permit hardware DMA reads from bound VMO pages.</summary>
        Read = 1,

        /// <summary>Permit hardware DMA writes into bound VMO pages.</summary>
        Write = 2,

        /// <summary>Permit bidirectional hardware DMA access to bound VMO pages.</summary>
        ReadWrite = 3
    }

    /// <summary>Child task creation flags passed to Call 10 TaskCreate.</summary>
    [Flags]
    public enum TaskFlags : ulong
    {
        /// <summary>Standard isolated Ring-3 SIP task.</summary>
        None = 0,

        /// <summary>Suspend the task on fault so a supervisor can inspect its frozen snapshot.</summary>
        FreezeOnFault = 1,

        /// <summary>Create a Pico-process foreign ABI container.</summary>
        PicoProcess = 2,

        /// <summary>Atomically move a bootstrap channel endpoint into slot 0 of the new child task.</summary>
        BootstrapChannel = 4,

        /// <summary>Bind a caller-supplied 64-bit launch correlation tag to child fault records.</summary>
        FaultTag = 8,

        /// <summary>Apply inescapable hierarchical subtree frame, handle, and thread quotas.</summary>
        ResourceQuota = 32
    }

    /// <summary>Wait condition or Event Port control mode passed to Call 9 WaitSetWait.</summary>
    public enum WaitMode : ulong
    {
        /// <summary>Wake as soon as any single handle in the wait set signals.</summary>
        Any = 0,

        /// <summary>Wake only when every handle in the wait set is simultaneously signaled.</summary>
        All = 1,

        /// <summary>Bind or update a watched handle on a Channel-backed Event Port ring.</summary>
        PortBind = 2,

        /// <summary>Unbind a watched handle (or all handles when watched handle is 0) from an Event Port.</summary>
        PortUnbind = 3,

        /// <summary>Block while the 32-bit word at a mapped user address equals the expected value.</summary>
        FutexWait = 4,

        /// <summary>Wake blocked futex waiters keyed by the physical address of a mapped user word.</summary>
        FutexWake = 5
    }

    /// <summary>Event notification bits delivered in Call 9 Event Port ring packets.</summary>
    [Flags]
    public enum PortEvents : uint
    {
        /// <summary>No event bits set.</summary>
        None = 0,

        /// <summary>Channel received a RingSignal, transferred handle, or fault record.</summary>
        Readable = 1U << 0,

        /// <summary>Watched channel peer closed or watched IRQ event was disabled.</summary>
        PeerClosed = 1U << 1,

        /// <summary>Watched kernel-mediated IrqEvent fired.</summary>
        Irq = 1U << 2,

        /// <summary>Watched Thread exited, froze, or was reaped under a newer generation.</summary>
        ThreadExited = 1U << 3,

        /// <summary>Watched handle was transferred linearly away from the binding owner task.</summary>
        HandleMoved = 1U << 4,

        /// <summary>Watched handle was closed or revoked in its owner task.</summary>
        Revoked = 1U << 5
    }

    /// <summary>Fixed 16-byte event notification record written into an Event Port ring VMO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public readonly struct EventPortPacket
    {
        /// <summary>Byte offset inside an Event Port ring VMO where packet slot 0 begins.</summary>
        public const ulong RingHeaderBytes = 0x40UL;

        /// <summary>Byte stride of one <see cref="EventPortPacket"/> slot inside an Event Port ring VMO.</summary>
        public const ulong PacketStride = 16UL;

        /// <summary>Caller-supplied 64-bit correlation key registered during <see cref="WaitMode.PortBind"/>.</summary>
        public readonly ulong UserKey;

        /// <summary>Bitmask of triggered <see cref="PortEvents"/> flags.</summary>
        public readonly uint Events;

        /// <summary>Reserved zero padding preserving 16-byte alignment.</summary>
        public readonly uint Reserved;

        /// <summary>Initializes an Event Port notification packet value.</summary>
        /// <param name="userKey">Caller correlation key.</param>
        /// <param name="events">Triggered event flags.</param>
        public EventPortPacket(ulong userKey, PortEvents events)
        {
            UserKey = userKey;
            Events = (uint)events;
            Reserved = 0U;
        }
    }

    /// <summary>Declared Ring-3 package capability bits enforced by Supervisor on filtered SUP.DIR sessions.</summary>
    [Flags]
    public enum PackageCapability : uint
    {
        /// <summary>No elevated package capabilities granted.</summary>
        None = 0,

        /// <summary>Scoped read-write storage under `/apps/&lt;id&gt;`.</summary>
        StorageApp = 1,

        /// <summary>Client access to `NET.IP` TCP, UDP, DNS, and HTTPS services.</summary>
        NetClient = 2,

        /// <summary>Access to `UI.COMP` graphical window composition.</summary>
        UiWindow = 4,

        /// <summary>Access to `HID.IN` keyboard and pointer input streams or injection.</summary>
        UsbHid = 8,

        /// <summary>Brokered client access to `BLK.USB` mass storage.</summary>
        UsbBlock = 16,

        /// <summary>Pluggable Ring-3 filesystem driver package (`KindFsDriver`).</summary>
        FsDriver = 32,

        /// <summary>Strict W^X RW-to-RX code generation transitions.</summary>
        CodegenWx = 64,

        /// <summary>Brokered display GPU capsule access (`GPU.VK`).</summary>
        PciDisplay = 128,

        /// <summary>Exclusive PCIe lease permission for Network controller classes and external L2 link attachment.</summary>
        PciNetwork = 256,

        /// <summary>Exclusive PCIe lease permission for Communications / LPSS controller classes.</summary>
        PciComms = 512,

        /// <summary>Privileged desktop shell access to list installed packages, launch apps, inspect services, and request system power control.</summary>
        SysShell = 1024
    }

    /// <summary>Opaque value-type wrapper for a packed 64-bit generational Basalt capability handle.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public readonly struct BasaltHandle
    {
        /// <summary>Null handle sentinel representing no kernel object.</summary>
        public static readonly BasaltHandle Invalid = new BasaltHandle(0UL);

        /// <summary>Packed 64-bit kernel capability handle value.</summary>
        public readonly ulong RawValue;

        /// <summary>Initializes a capability handle wrapper from its packed 64-bit kernel representation.</summary>
        /// <param name="rawValue">Packed 64-bit capability handle.</param>
        public BasaltHandle(ulong rawValue)
        {
            RawValue = rawValue;
        }

        /// <summary>Gets a value indicating whether this handle is non-zero.</summary>
        public bool IsValid => RawValue != 0UL;
    }

    /// <summary>Canonical 8-byte little-endian ASCII service tags published by Basalt Base OS services.</summary>
    public static class ServiceTags
    {
        /// <summary>Supervisor directory service tag ("SUP.DIR").</summary>
        public const ulong SupDir = 0x005249442E505553UL;

        /// <summary>Root BasaltFS service tag ("FS.ROOT").</summary>
        public const ulong FsRoot = 0x00544F4F522E5346UL;

        /// <summary>NVMe block storage service tag ("BLK.NVME").</summary>
        public const ulong BlockNvme = 0x454D564E2E4B4C42UL;

        /// <summary>SATA AHCI block storage service tag ("BLK.AHCI").</summary>
        public const ulong BlockAhci = 0x494348412E4B4C42UL;

        /// <summary>USB mass storage block service tag ("BLK.USB").</summary>
        public const ulong BlockUsb = 0x004253552E4B4C42UL;

        /// <summary>USB xHCI and injected HID input service tag ("HID.IN").</summary>
        public const ulong HidIn = 0x00004E492E444948UL;

        /// <summary>Dual-stack TCP/IP and TLS 1.3 network service tag ("NET.IP").</summary>
        public const ulong NetIp = 0x000050492E54454EUL;

        /// <summary>Optional Vulkan GPU driver service tag ("GPU.VK").</summary>
        public const ulong GpuVulkan = 0x00004B562E555047UL;

        /// <summary>Optional window compositor service tag ("UI.COMP").</summary>
        public const ulong UiComp = 0x00504D4F432E4955UL;

        /// <summary>Optional desktop shell service tag ("UI.SHELL").</summary>
        public const ulong UiShell = 0x4C4C4548532E4955UL;
    }

    /// <summary>Bitmask of synchronous Ring-3 exceptions eligible for Call 11 Pico-process reflection.</summary>
    [Flags]
    public enum PicoFaultMask : ulong
    {
        /// <summary>No synchronous fault reflection registered.</summary>
        None = 0,

        /// <summary>Divide error (#DE, vector 0).</summary>
        DivideError = 1UL << 0,

        /// <summary>Breakpoint (#BP, vector 3 or ARM64 BRK).</summary>
        Breakpoint = 1UL << 3,

        /// <summary>Invalid opcode (#UD, vector 6 or ARM64 undefined instruction).</summary>
        InvalidOpcode = 1UL << 6,

        /// <summary>General protection fault (#GP, vector 13 or ARM64 alignment fault).</summary>
        GeneralProtection = 1UL << 13,

        /// <summary>Page fault (#PF, vector 14 or ARM64 instruction or data abort).</summary>
        PageFault = 1UL << 14,

        /// <summary>All reflectable synchronous Pico exception classes.</summary>
        All = DivideError | Breakpoint | InvalidOpcode | GeneralProtection | PageFault
    }

    /// <summary>304-byte Ring-3 VMO-mapped frame populated by Ring 0 on a reflected synchronous Pico-process exception.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct PicoFaultFrame
    {
        /// <summary>Saved guest general-purpose registers (x86_64 indices 0..14, ARM64 X0..X30).</summary>
        public fixed ulong Regs[31];

        /// <summary>Faulting guest instruction pointer (x86_64 RIP, ARM64 ELR_EL1).</summary>
        public ulong GuestRip;

        /// <summary>Faulting guest stack pointer (x86_64 RSP, ARM64 SP_EL0).</summary>
        public ulong GuestRsp;

        /// <summary>Sanitized guest flags (x86_64 RFLAGS, ARM64 NZCV).</summary>
        public ulong GuestFlags;

        /// <summary>Faulting linear address (x86_64 CR2 on #PF, ARM64 FAR_EL1 on abort or alignment fault).</summary>
        public ulong FaultAddress;

        /// <summary>Optional 16-byte-aligned Ring-3 fault handler stack pointer, or 0 to reuse guest stack.</summary>
        public ulong HandlerRsp;

        /// <summary>Normalized synchronous exception vector (0, 3, 6, 13, or 14).</summary>
        public uint FaultVector;

        /// <summary>Architecture error code or low 32 bits of ESR_EL1.</summary>
        public uint ErrorCode;

        /// <summary>Re-entrancy guard set to 1 by Ring 0 and cleared by the Ring-3 fault handler before resume.</summary>
        public uint ActiveFlag;

        /// <summary>Monotonically incremented count of reflected synchronous exceptions.</summary>
        public uint FaultCount;
    }
}
