using System.Runtime.InteropServices;
using Basalt.Kernel.Capabilities;

namespace Basalt.Kernel.Io
{
    /// <summary>Identifies the active hardware IOMMU translation backend.</summary>
    internal enum IommuBackendKind : byte
    {
        /// <summary>No active hardware IOMMU with DMA and interrupt remapping is present.</summary>
        None = 0,

        /// <summary>Intel VT-d DMA and Interrupt Remapping hardware.</summary>
        IntelVtd = 1,

        /// <summary>AMD-Vi I/O Virtualization hardware.</summary>
        AmdVi = 2
    }

    /// <summary>Stores hardware PCIe BAR geometry, MSI-X capability metadata, ownership, and SLPT root for one device capability.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct DeviceDescriptor
    {
        /// <summary>Non-zero while this PCIe endpoint slot is populated.</summary>
        internal uint Active;

        /// <summary>PCI segment group number.</summary>
        internal ushort Segment;

        /// <summary>Packed 16-bit PCI Bus/Device/Function requester identifier.</summary>
        internal ushort Bdf;

        /// <summary>Packed 32-bit PCI Vendor ID (low 16) and Device ID (high 16).</summary>
        internal uint VendorDeviceId;

        /// <summary>Packed 32-bit PCI Class/Subclass/ProgIf/Revision register.</summary>
        internal uint ClassRev;

        /// <summary>4 KiB physical ECAM base address of this PCIe function, or 0 for synthetic devices.</summary>
        internal ulong EcamPhys;

        /// <summary>Zero-based owning IOMMU DRHD or IVHD hardware unit index.</summary>
        internal byte UnitIndex;

        /// <summary>PCI capability offset of MSI-X, or 0 if absent.</summary>
        internal byte MsixCapOffset;

        /// <summary>PCI capability offset of legacy MSI, or 0 if absent.</summary>
        internal byte MsiCapOffset;

        /// <summary>PCI BAR index (0..5) hosting the MSI-X Table.</summary>
        internal byte MsixTableBir;

        /// <summary>PCI BAR index (0..5) hosting the MSI-X Pending Bit Array.</summary>
        internal byte MsixPbaBir;

        /// <summary>Cached PCI_COMMAND and MSI-X enable state avoiding redundant ECAM MMIO writes.</summary>
        internal byte CachedCommandState;

        /// <summary>Bitmask of PCI BARs 0..5 marked prefetchable in their PCI BAR header.</summary>
        internal byte BarPrefetchableMask;

        /// <summary>Non-zero when ACPI DMAR defines one or more RMRR regions for this endpoint.</summary>
        internal byte HasRmrr;

        /// <summary>Number of MSI-X table entries supported by this endpoint (1..2048).</summary>
        internal ushort MsixTableCount;

        /// <summary>Non-zero IOMMU hardware domain identifier (1..64, avoiding reserved domain 0 under VT-d CM=1).</summary>
        internal ushort DomainId;

        /// <summary>Cached 16-bit PCI Command register value avoiding redundant ECAM reads.</summary>
        internal ushort CachedPciCommand;

        /// <summary>Byte offset of the MSI-X Table inside <see cref="MsixTableBir"/>.</summary>
        internal uint MsixTableOffset;

        /// <summary>Byte offset of the MSI-X PBA inside <see cref="MsixPbaBir"/>.</summary>
        internal uint MsixPbaOffset;

        /// <summary>One-based task identifier holding the exclusive DeviceCap handle, or 0 if unassigned.</summary>
        internal uint OwnerTaskId;

        /// <summary>Zero-based handle slot index inside <see cref="OwnerTaskId"/>.</summary>
        internal uint HolderSlotIndex;

        /// <summary>Monotonically incremented generation counter preventing stale DeviceCap handle reuse.</summary>
        internal uint ObjectGeneration;

        /// <summary>Number of active VMO DMA bindings currently mapped in this device's SLPT.</summary>
        internal uint BoundVmoCount;

        /// <summary>Number of active MSI-X IRQ events currently bound to this device.</summary>
        internal uint ActiveIrqCount;

        /// <summary>Non-zero after a hardware IOMMU fault quarantined this device until explicitly released.</summary>
        internal uint Quarantined;

        /// <summary>One-based task identifier holding the root DeviceCap reassignment authority, or 0 if unassigned.</summary>
        internal uint AuthorityTaskId;

        /// <summary>Zero-based handle slot index of the root DeviceCap inside <see cref="AuthorityTaskId"/>.</summary>
        internal uint AuthoritySlotIndex;

        /// <summary>Monotonically incremented generation counter for root DeviceCap authority handles.</summary>
        internal uint AuthorityGeneration;

        /// <summary>Non-zero after a hardware IOMMU completion timeout permanently quarantined this device for the remainder of uptime.</summary>
        internal uint PermanentlyQuarantined;

        /// <summary>Count of non-root SLPT intermediate and leaf table frames currently allocated for this device.</summary>
        internal uint SlptFrameCount;

        /// <summary>4 KiB-aligned physical address of the device SLPT root table, or 0 when zero VMOs are bound.</summary>
        internal ulong SlptRootPhys;

        /// <summary>Permanent 4 KiB-aligned SLPT root preserving 1-to-1 RMRR translations when zero user VMOs are bound, or 0.</summary>
        internal ulong RmrrSlptRootPhys;

        /// <summary>Physical base addresses of PCI Memory BARs 0..5.</summary>
        internal fixed ulong BarBasePhys[6];

        /// <summary>Page-rounded byte sizes of PCI Memory BARs 0..5 (0 for absent or I/O-port BARs).</summary>
        internal fixed ulong BarByteSize[6];

        /// <summary>Ring-3 virtual base addresses currently mapped for BARs 0..5 inside <see cref="OwnerTaskId"/>, or 0 if unmapped.</summary>
        internal fixed ulong BarMappedVirt[6];

        /// <summary>Actual Ring-3 mapped aperture byte lengths for BARs 0..5 (clamped to 256 MiB for large ReBAR VRAM windows).</summary>
        internal fixed ulong BarMappedBytes[6];
    }

    /// <summary>Tracks one active VMO-to-IOVA hardware DMA binding inside a device's IOMMU domain.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct DmaBindingEntry
    {
        /// <summary>Non-zero while this DMA binding is live in the device SLPT.</summary>
        internal uint Active;

        /// <summary>One-based device descriptor identifier (1..64).</summary>
        internal uint DeviceId;

        /// <summary>Zero-based VMO descriptor identifier bound for DMA.</summary>
        internal uint VmoId;

        /// <summary>One-based task identifier that created this binding.</summary>
        internal uint TaskId;

        /// <summary>Number of contiguous 4 KiB VMO backing pages mapped at <see cref="IovaBase"/>.</summary>
        internal uint PageCount;

        /// <summary>Hardware DMA read/write permission mask.</summary>
        internal DmaRights Rights;

        /// <summary>Non-zero if created through an attenuated derived VMO grant handle.</summary>
        internal byte IsDerivedGrant;

        /// <summary>Explicit alignment padding.</summary>
        internal byte Pad0;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort Pad1;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad2;

        /// <summary>4 KiB-aligned I/O virtual base address mapped in the device SLPT.</summary>
        internal ulong IovaBase;
    }

    /// <summary>Tracks one kernel-mediated PCIe MSI-X interrupt event bound to an IRTE and CPU IDT vector.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct IrqEventEntry
    {
        /// <summary>Non-zero while this IRQ event binding is active.</summary>
        internal uint Active;

        /// <summary>One-based IRQ event object identifier (1..64).</summary>
        internal uint IrqEventId;

        /// <summary>One-based owning device descriptor identifier.</summary>
        internal uint DeviceId;

        /// <summary>Zero-based PCIe MSI-X table entry index on the device.</summary>
        internal uint MsixVectorIndex;

        /// <summary>Zero-based hardware IOMMU IRTE slot index.</summary>
        internal uint IrteIndex;

        /// <summary>One-based task identifier holding this IrqEvent handle.</summary>
        internal uint HolderTaskId;

        /// <summary>Zero-based capability slot index inside <see cref="HolderTaskId"/>.</summary>
        internal uint HolderSlotIndex;

        /// <summary>Monotonically incremented generation counter preventing stale IrqEvent handle reuse.</summary>
        internal uint ObjectGeneration;

        /// <summary>Auto-reset pending interrupt flag consumed by WaitSetWait.</summary>
        internal uint SignalPending;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad0;

        /// <summary>Cumulative hardware interrupts delivered on this IRQ event.</summary>
        internal ulong InterruptCount;

        /// <summary>Assigned CPU IDT interrupt vector in [0x40..0x7F].</summary>
        internal byte CpuVector;

        /// <summary>Explicit alignment padding.</summary>
        internal byte Pad1;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort Pad2;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad3;
    }

    /// <summary>Static storage buffer holding up to 64 <see cref="DeviceDescriptor"/> records.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct DeviceTableStorage
    {
        /// <summary>Raw byte backing store sized for 64 device descriptors.</summary>
        internal fixed byte Bytes[64 * 384];
    }

    /// <summary>Static storage buffer holding up to 128 <see cref="DmaBindingEntry"/> records.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct DmaBindingStorage
    {
        /// <summary>Raw byte backing store sized for 128 DMA binding entries.</summary>
        internal fixed byte Bytes[128 * 64];
    }

    /// <summary>Static storage buffer holding up to 64 <see cref="IrqEventEntry"/> records.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct IrqEventStorage
    {
        /// <summary>Raw byte backing store sized for 64 IRQ event entries.</summary>
        internal fixed byte Bytes[64 * 64];
    }

    /// <summary>Static storage tracking up to 8192 permanent boot IOMMU hardware table physical frame addresses.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct PermanentIommuFrameStorage
    {
        /// <summary>4 KiB-aligned physical frame addresses owned permanently by boot IOMMU hardware tables.</summary>
        internal fixed ulong Frames[8192];
    }
}
