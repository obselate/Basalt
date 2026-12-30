using System;
using System.Runtime.CompilerServices;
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
        Busy = -11,

        /// <summary>Hardware IOMMU invalidation or command completion failed or timed out.</summary>
        HardwareError = -12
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

    /// <summary>Controls whether WaitSetWait waits on handle sets or manages an O(1) Event Port binding.</summary>
    internal enum WaitMode : uint
    {
        /// <summary>Wakes as soon as any single handle in the wait set becomes satisfied.</summary>
        WaitAny = 0,

        /// <summary>Wakes only when all handles in the wait set are simultaneously satisfied.</summary>
        WaitAll = 1,

        /// <summary>Binds or updates a watched handle on a Channel-backed Event Port ring.</summary>
        PortBind = 2,

        /// <summary>Unbinds a watched handle (or all handles when watched handle is 0) from an Event Port.</summary>
        PortUnbind = 3,

        /// <summary>Blocks while the 32-bit word at a mapped user address equals the expected value.</summary>
        FutexWait = 4,

        /// <summary>Wakes blocked futex waiters keyed by the physical address of a mapped user word.</summary>
        FutexWake = 5
    }

    /// <summary>Defines event notification bits delivered in Event Port ring packets on Call 9.</summary>
    [Flags]
    internal enum PortEvents : uint
    {
        /// <summary>No event bits set.</summary>
        None = 0,

        /// <summary>Channel received a RingSignal, transferred handle, or fault record.</summary>
        Readable = 1u << 0,

        /// <summary>Watched channel peer closed or watched IRQ event was disabled.</summary>
        PeerClosed = 1u << 1,

        /// <summary>Watched kernel-mediated IrqEvent fired.</summary>
        Irq = 1u << 2,

        /// <summary>Watched Thread exited, froze, or was reaped under a newer generation.</summary>
        ThreadExited = 1u << 3,

        /// <summary>Watched handle was transferred linearly away from the binding owner task.</summary>
        HandleMoved = 1u << 4,

        /// <summary>Watched handle was closed or revoked in its owner task.</summary>
        Revoked = 1u << 5,

        /// <summary>Bitmask of caller-subscribable event bits accepted by <see cref="WaitMode.PortBind"/>.</summary>
        ValidSubscribeMask = Readable | PeerClosed | Irq | ThreadExited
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
        Execute = 1 << 2,

        /// <summary>Replaces page protections in-place on an existing matching VMO mapping while enforcing W^X.</summary>
        Replace = 1 << 3
    }

    /// <summary>Controls per-task lifecycle and fault-handling policy.</summary>
    [Flags]
    internal enum TaskFlags : uint
    {
        /// <summary>Default policy that kills and reclaims the task on unhandled faults.</summary>
        None = 0,

        /// <summary>Suspends the task and preserves its trap frame for inspection on fault.</summary>
        FreezeOnFault = 1 << 0,

        /// <summary>Marks the task as a Ring-3 Pico-process container for foreign-ABI compatibility workloads.</summary>
        PicoProcess = 1 << 1,

        /// <summary>Atomically moves the Arg2 channel endpoint into slot 0 of the new child task and returns the child handle in R8.</summary>
        BootstrapChannel = 1 << 2,

        /// <summary>Binds the non-zero 64-bit caller launch correlation tag in Arg3 to all FaultRecords emitted by the child task.</summary>
        FaultTag = 1 << 3,

        /// <summary>Applies inescapable hierarchical subtree physical-frame, handle, and thread quotas encoded in Arg4 and Arg5.</summary>
        ResourceQuota = 1 << 5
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

        /// <summary>Non-zero while this handle sits unread inside a channel transfer inbox and cannot be resolved directly by Ring 3.</summary>
        internal byte InFlightInbox;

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

    /// <summary>Fixed 128-byte header placed at offset 0 of the read-only root supervisor boot handoff VMO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct BasaltBootInfoHeader
    {
        /// <summary>Magic signature value identifying Basalt Boot Info v1.</summary>
        internal const ulong ExpectedMagic = 0xBA5A_17B0_071F_0001UL;

        /// <summary>Magic signature verifying the boot handoff VMO format.</summary>
        internal ulong Magic;

        /// <summary>Ring-0 ABI specification version number (1).</summary>
        internal uint AbiVersion;

        /// <summary>Byte length of this header structure (128).</summary>
        internal uint HeaderBytes;

        /// <summary>Calibrated monotonic processor Time Stamp Counter frequency in Hertz.</summary>
        internal ulong TscHz;

        /// <summary>Count of online logical processors available for SMP scheduling.</summary>
        internal uint OnlineCpuCount;

        /// <summary>Non-zero when a verified hardware IOMMU backend is active.</summary>
        internal byte IommuActive;

        /// <summary>Active hardware IOMMU backend identifier matching IommuBackendKind.</summary>
        internal byte IommuBackendKind;

        /// <summary>Non-zero when hardware IOMMU interrupt remapping is active.</summary>
        internal byte InterruptRemapActive;

        /// <summary>Bit 0 is AutoHalt, bit 1 is SecureBootActive, bit 2 is SetupModeActive, bit 3 is ActiveBootSlot, bit 4 is NvramBootRegistered, bit 5 is HardwareCompat.</summary>
        internal byte BootFlags;

        /// <summary>Packed read-only VMO handle to this boot handoff VMO installed in the root supervisor.</summary>
        internal ulong BootInfoVmoHandle;

        /// <summary>Number of populated <see cref="BasaltBootDeviceEntry"/> records starting at <see cref="DeviceTableOffset"/>.</summary>
        internal uint DeviceCount;

        /// <summary>Byte offset from the start of the boot handoff VMO to the device descriptor array (128).</summary>
        internal uint DeviceTableOffset;

        /// <summary>Number of populated <see cref="BasaltBootImageEntry"/> records starting at <see cref="ImageTableOffset"/>.</summary>
        internal uint ImageCount;

        /// <summary>Byte offset from the start of the boot handoff VMO to the staged image descriptor array (8320).</summary>
        internal uint ImageTableOffset;

        /// <summary>Requested root supervisor execution role selector.</summary>
        internal uint SupervisorRole;

        /// <summary>Exact file byte length of the staged kernel EFI binary backed by <see cref="KernelImageVmoHandle"/>, or 0 if unavailable.</summary>
        internal uint KernelImageBytes;

        /// <summary>Requested round count for bounded verification runs, or 0 for continuous service mode.</summary>
        internal ulong TargetRounds;

        /// <summary>Deterministic 64-bit boot seed from BOOT.CFG.</summary>
        internal ulong Seed;

        /// <summary>Packed write-combining physical MMIO VMO handle backing the UEFI GOP framebuffer, or 0 if unavailable.</summary>
        internal ulong GopFramebufferVmoHandle;

        /// <summary>Physical base address of the UEFI GOP linear framebuffer, or 0 if unavailable.</summary>
        internal ulong GopPhysicalBase;

        /// <summary>Page-rounded byte size of the UEFI GOP linear framebuffer VMO.</summary>
        internal ulong GopByteLength;

        /// <summary>Visible horizontal resolution of the UEFI GOP framebuffer in pixels.</summary>
        internal uint GopWidth;

        /// <summary>Visible vertical resolution of the UEFI GOP framebuffer in pixels.</summary>
        internal uint GopHeight;

        /// <summary>Scanline stride of the UEFI GOP framebuffer in 32-bit pixels.</summary>
        internal uint GopPixelsPerScanLine;

        /// <summary>UEFI GOP pixel format enumeration value (0=RGBX, 1=BGRX).</summary>
        internal uint GopPixelFormat;

        /// <summary>Packed read-only VMO handle to the staged kernel EFI binary installed in the root supervisor, or 0 if unavailable.</summary>
        internal ulong KernelImageVmoHandle;
    }

    /// <summary>Fixed 128-byte PCIe device descriptor published in the root supervisor boot handoff VMO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct BasaltBootDeviceEntry
    {
        /// <summary>Packed root DeviceCap handle installed in the root supervisor for Call 2 lease delegation.</summary>
        internal ulong RootDeviceCapHandle;

        /// <summary>PCI segment group number.</summary>
        internal ushort Segment;

        /// <summary>Packed 16-bit PCI Bus/Device/Function requester identifier.</summary>
        internal ushort Bdf;

        /// <summary>PCI Vendor identifier.</summary>
        internal ushort VendorId;

        /// <summary>PCI Device identifier.</summary>
        internal ushort DeviceId;

        /// <summary>Packed PCI Class, Subclass, ProgIf, and Revision register.</summary>
        internal uint ClassRev;

        /// <summary>Number of MSI-X interrupt vectors exposed by the endpoint.</summary>
        internal ushort MsixVectorCount;

        /// <summary>PCI BAR index (0..5) containing the MSI-X Table.</summary>
        internal byte MsixTableBir;

        /// <summary>PCI BAR index (0..5) containing the MSI-X Pending Bit Array.</summary>
        internal byte MsixPbaBir;

        /// <summary>Byte offset of the MSI-X Table inside <see cref="MsixTableBir"/>.</summary>
        internal uint MsixTableOffset;

        /// <summary>Byte length of the MSI-X Table.</summary>
        internal uint MsixTableBytes;

        /// <summary>Byte offset of the MSI-X PBA inside <see cref="MsixPbaBir"/>.</summary>
        internal uint MsixPbaOffset;

        /// <summary>Byte length of the MSI-X PBA.</summary>
        internal uint MsixPbaBytes;

        /// <summary>Page-rounded byte sizes of PCI Memory BARs 0..5 (0 for absent or I/O-port BARs).</summary>
        internal fixed ulong BarByteSize[6];

        /// <summary>Page-aligned byte offset of the first MSI-X Table page excluded by Call 13 inside <see cref="MsixTableBir"/>.</summary>
        internal uint MsixTableExcludedPageOffset;

        /// <summary>Count of 4 KB pages excluded for the MSI-X Table inside <see cref="MsixTableBir"/>.</summary>
        internal uint MsixTableExcludedPageCount;

        /// <summary>Page-aligned byte offset of the first MSI-X PBA page excluded by Call 13 inside <see cref="MsixPbaBir"/>.</summary>
        internal uint MsixPbaExcludedPageOffset;

        /// <summary>Count of 4 KB pages excluded for the MSI-X PBA inside <see cref="MsixPbaBir"/>.</summary>
        internal uint MsixPbaExcludedPageCount;

        /// <summary>Bitmask of PCI BARs 0..5 marked prefetchable in their PCI BAR header.</summary>
        internal ulong BarPrefetchableMask;

        /// <summary>Physical base address of PCI Memory BAR 0, or 0 if absent.</summary>
        internal ulong Bar0PhysicalBase;

        /// <summary>Physical base address of PCI Memory BAR 2 when present, or BAR 1 otherwise, keeping each descriptor 128 bytes.</summary>
        internal ulong SecondaryBarPhysicalBase;
    }

    /// <summary>Fixed 32-byte staged boot SIP executable descriptor published in the root supervisor boot handoff VMO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct BasaltBootImageEntry
    {
        /// <summary>Little-endian 8-byte ASCII image identifier tag.</summary>
        internal ulong NameTag;

        /// <summary>Packed read-only VMO handle containing the raw staged PE32+ or ELF64 bytes.</summary>
        internal ulong ImageVmoHandle;

        /// <summary>Exact valid byte length of the staged binary inside <see cref="ImageVmoHandle"/>.</summary>
        internal ulong ByteLength;

        /// <summary>Reserved zero padding keeping each image entry exactly 32 bytes.</summary>
        internal ulong Reserved;
    }

    /// <summary>Fixed 128-byte V1-compatible platform entropy and UTC clock trailer appended at the 64-byte-aligned offset immediately following the BasaltBootInfo image table.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct BasaltBootPlatformExt
    {
        /// <summary>Magic signature value identifying the BasaltBootPlatformExt v1 trailer.</summary>
        internal const ulong ExpectedMagic = 0xBA5A_17E8_7000_0001UL;

        /// <summary>Magic signature validating presence of this trailer.</summary>
        internal ulong Magic;

        /// <summary>Byte length of this structure (128).</summary>
        internal uint StructBytes;

        /// <summary>Bitmask of boot entropy sources (bit 0 = UEFI RNG, bit 1 = CPU RDRAND/RNDR, bit 2 = CPU RDSEED).</summary>
        internal uint EntropySourceFlags;

        /// <summary>Unix UTC epoch seconds captured from UEFI GetTime at boot, or 0 when unavailable.</summary>
        internal ulong BootUtcSeconds;

        /// <summary>Monotonic hardware cycle counter value paired with <see cref="BootUtcSeconds"/>.</summary>
        internal ulong BootCycleAnchor;

        /// <summary>Bitmask of boot UTC clock sources (bit 0 = UEFI GetTime valid).</summary>
        internal uint UtcSourceFlags;

        /// <summary>Reserved zero padding field.</summary>
        internal uint Reserved0;

        /// <summary>CPU crypto feature flag indicating x86_64 AES-NI support.</summary>
        internal const ulong CpuFeatX64AesNi = 1UL << 0;

        /// <summary>CPU crypto feature flag indicating x86_64 PCLMULQDQ carry-less multiplication support.</summary>
        internal const ulong CpuFeatX64Pclmul = 1UL << 1;

        /// <summary>CPU crypto feature flag indicating x86_64 AVX2 vector support.</summary>
        internal const ulong CpuFeatX64Avx2 = 1UL << 2;

        /// <summary>CPU crypto feature flag indicating x86_64 BMI2 bit manipulation support.</summary>
        internal const ulong CpuFeatX64Bmi2 = 1UL << 3;

        /// <summary>CPU crypto feature flag indicating x86_64 ADX multi-precision arithmetic support.</summary>
        internal const ulong CpuFeatX64Adx = 1UL << 4;

        /// <summary>CPU crypto feature flag indicating x86_64 SHA-NI hardware hashing support.</summary>
        internal const ulong CpuFeatX64ShaNi = 1UL << 5;

        /// <summary>CPU crypto feature flag indicating ARM64 FEAT_AES hardware AES support.</summary>
        internal const ulong CpuFeatArm64Aes = 1UL << 8;

        /// <summary>CPU crypto feature flag indicating ARM64 FEAT_PMULL carry-less multiplication support.</summary>
        internal const ulong CpuFeatArm64Pmull = 1UL << 9;

        /// <summary>CPU crypto feature flag indicating ARM64 FEAT_SHA256 hardware hashing support.</summary>
        internal const ulong CpuFeatArm64Sha2 = 1UL << 10;

        /// <summary>CPU crypto feature flag indicating ARM64 FEAT_SHA512 hardware hashing support.</summary>
        internal const ulong CpuFeatArm64Sha512 = 1UL << 11;

        /// <summary>CPU crypto feature flag indicating ARM64 FEAT_SHA3 hardware Keccak support.</summary>
        internal const ulong CpuFeatArm64Sha3 = 1UL << 12;

        /// <summary>64-byte hardware-mixed boot entropy seed (8 x 64-bit words) for Ring-3 CSPRNG initialization.</summary>
        internal fixed ulong BootEntropySeed[8];

        /// <summary>Read-only bitmask of detected x86_64 or ARM64 hardware crypto and vector extensions for RX-branched Ring-3 dispatch.</summary>
        internal ulong CpuFeatureFlags;

        /// <summary>Packed read-only VMO handle holding the active slot's authenticated `BOOT.CFG` bytes, or 0 if absent.</summary>
        internal ulong BootCfgVmoHandle;

        /// <summary>Exact byte length of the authenticated `BOOT.CFG` payload backed by <see cref="BootCfgVmoHandle"/>.</summary>
        internal ulong BootCfgBytes;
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
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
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
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static uint GetGeneration(ulong handle) => (uint)(handle >> 32);

        /// <summary>Extracts the permission bitmask from a packed capability handle.</summary>
        /// <param name="handle">The packed 64-bit handle.</param>
        /// <returns>The encoded rights mask.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static RightsMask GetRights(ulong handle) => (RightsMask)(byte)((handle >> 24) & 0xFFUL);

        /// <summary>Extracts the object kind tag from a packed capability handle.</summary>
        /// <param name="handle">The packed 64-bit handle.</param>
        /// <returns>The encoded object kind.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ObjectKind GetKind(ulong handle) => (ObjectKind)(byte)((handle >> 20) & 0xFUL);

        /// <summary>Extracts the 20-bit per-task slot index from a packed capability handle.</summary>
        /// <param name="handle">The packed 64-bit handle.</param>
        /// <returns>The zero-based slot index.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static uint GetSlotIndex(ulong handle) => (uint)(handle & 0xFFFFFUL);
    }
}
