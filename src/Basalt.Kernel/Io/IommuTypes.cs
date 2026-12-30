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
        AmdVi = 2,

        /// <summary>ARM System Memory Management Unit v3 hardware.</summary>
        ArmSmmuV3 = 3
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

        /// <summary>4 KB physical ECAM base address of this PCIe function, or 0 for synthetic devices.</summary>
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

        /// <summary>Non-zero when this endpoint's AMD-Vi DTE currently links <see cref="AmdIntTabPhys"/>.</summary>
        internal byte AmdIntTabLinked;

        /// <summary>Bitmask of PCI BARs 0..5 implemented as 64-bit Memory BAR decoders.</summary>
        internal byte Bar64BitMask;

        /// <summary>PCI capability offset of the PCI Express capability structure, or 0 if absent.</summary>
        internal byte PcieCapOffset;

        /// <summary>Non-zero when PCI Express Device Capabilities advertises Function Level Reset support.</summary>
        internal byte HasPcieFlr;

        /// <summary>Number of MSI-X table entries supported by this endpoint (1..2048).</summary>
        internal ushort MsixTableCount;

        /// <summary>Non-zero IOMMU hardware domain identifier (1..MaxDevices, avoiding reserved domain 0 under VT-d CM=1).</summary>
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

        /// <summary>One-based <see cref="Tasks.TaskQuotaGroup"/> identifier charged for this device's active SLPT frames, or 0 if unconstrained.</summary>
        internal uint SlptQuotaGroupId;

        /// <summary>4 KB-aligned physical address of the device SLPT root table, or 0 when zero VMOs are bound.</summary>
        internal ulong SlptRootPhys;

        /// <summary>Permanent 4 KB-aligned SLPT root preserving 1-to-1 RMRR translations when zero user VMOs are bound, or 0.</summary>
        internal ulong RmrrSlptRootPhys;

        /// <summary>Lazily allocated permanent 4 KB physical frame hosting this endpoint's AMD-Vi per-device Interrupt Remapping Table, or 0.</summary>
        internal ulong AmdIntTabPhys;

        /// <summary>Physical base addresses of PCI Memory BARs 0..5.</summary>
        internal fixed ulong BarBasePhys[6];

        /// <summary>Page-rounded byte sizes of PCI Memory BARs 0..5 (0 for absent or I/O-port BARs).</summary>
        internal fixed ulong BarByteSize[6];

        /// <summary>Ring-3 virtual base addresses currently mapped for BARs 0..5 inside <see cref="OwnerTaskId"/>, or 0 if unmapped.</summary>
        internal fixed ulong BarMappedVirt[6];

        /// <summary>Actual Ring-3 mapped aperture byte lengths for BARs 0..5.</summary>
        internal fixed ulong BarMappedBytes[6];

        /// <summary>Ring-3 virtual address of this device's read-only 4 KB PCIe ECAM configuration mapping, or 0 if unmapped.</summary>
        internal ulong EcamMappedVirt;

        /// <summary>Bitmask of discovered VirtIO PCIe capabilities (bit 0 common, bit 1 notify, bit 2 device config).</summary>
        internal byte VirtioCapFlags;

        /// <summary>PCI BAR index hosting the VirtIO common configuration structure, or 0xFF if absent.</summary>
        internal byte VirtioCommonBar;

        /// <summary>PCI BAR index hosting the VirtIO queue notification structure, or 0xFF if absent.</summary>
        internal byte VirtioNotifyBar;

        /// <summary>PCI BAR index hosting the VirtIO device-specific configuration structure, or 0xFF if absent.</summary>
        internal byte VirtioDeviceCfgBar;

        /// <summary>Byte offset of the VirtIO common configuration structure within <see cref="VirtioCommonBar"/>.</summary>
        internal uint VirtioCommonOffset;

        /// <summary>Byte offset of the VirtIO notification region within <see cref="VirtioNotifyBar"/>.</summary>
        internal uint VirtioNotifyOffset;

        /// <summary>Stride multiplier in bytes applied to VirtIO queue notify_off indices.</summary>
        internal uint VirtioNotifyMultiplier;

        /// <summary>One-based binding ID of the root node in this device's balanced AVL IOVA interval tree, or 0 when empty.</summary>
        internal uint IovaTreeRoot;

        /// <summary>One-based binding ID of the head node in this device's active DMA binding linked list, or 0 when empty.</summary>
        internal uint FirstBindingId;

        /// <summary>Byte offset of the VirtIO device configuration region within <see cref="VirtioDeviceCfgBar"/>.</summary>
        internal uint VirtioDeviceCfgOffset;
    }

    /// <summary>Tracks one active VMO-to-IOVA hardware DMA binding inside a device's IOMMU domain and balanced AVL interval tree.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct DmaBindingEntry
    {
        /// <summary>Non-zero while this DMA binding is live in the device SLPT.</summary>
        internal uint Active;

        /// <summary>One-based device descriptor identifier (1..MaxDevices).</summary>
        internal uint DeviceId;

        /// <summary>Zero-based VMO descriptor identifier bound for DMA.</summary>
        internal uint VmoId;

        /// <summary>One-based task identifier that created this binding.</summary>
        internal uint TaskId;

        /// <summary>Number of contiguous 4 KB VMO backing pages mapped at <see cref="IovaBase"/>.</summary>
        internal uint PageCount;

        /// <summary>Hardware DMA read/write permission mask.</summary>
        internal DmaRights Rights;

        /// <summary>Non-zero if created through an attenuated derived VMO grant handle.</summary>
        internal byte IsDerivedGrant;

        /// <summary>Binding lifecycle state (0 = Bound, 1 = Binding in flight, 2 = Unbinding in flight).</summary>
        internal byte State;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort Pad1;

        /// <summary>Monotonic non-zero operation sequence counter matching an in-flight out-of-lock IOTLB flush.</summary>
        internal uint OpSeq;

        /// <summary>4 KB-aligned I/O virtual base address mapped in the device SLPT.</summary>
        internal ulong IovaBase;

        /// <summary>One-based binding ID of the left child in the device's AVL IOVA interval tree, or 0.</summary>
        internal uint LeftId;

        /// <summary>One-based binding ID of the right child in the device's AVL IOVA interval tree, or 0.</summary>
        internal uint RightId;

        /// <summary>One-based binding ID of the parent node in the device's AVL IOVA interval tree, or 0 at root.</summary>
        internal uint ParentId;

        /// <summary>Balanced AVL subtree height (1 for a leaf node).</summary>
        internal int Height;

        /// <summary>One-based next binding ID in the global free list when inactive, or in the per-device active list when active.</summary>
        internal uint NextFreeOrDevId;

        /// <summary>One-based previous binding ID in the per-device active list, or 0 at head.</summary>
        internal uint PrevOnDevId;
    }

    /// <summary>Captures parameters for an out-of-lock hardware IOMMU IOTLB invalidation detached from TaskLock and VmoLock.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct PendingIotlbOp
    {
        /// <summary>Owning hardware IOMMU unit index.</summary>
        internal byte UnitIndex;

        /// <summary>Non-zero when a domain-selective IOTLB flush is required rather than a range flush.</summary>
        internal byte FullDomainFlush;

        /// <summary>Non-zero for a DMA bind flush, or 0 for a DMA unbind flush.</summary>
        internal byte IsBind;

        /// <summary>Explicit alignment padding.</summary>
        internal byte Pad0;

        /// <summary>Hardware IOMMU domain identifier.</summary>
        internal ushort DomainId;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort Pad1;

        /// <summary>Starting 4 KB-aligned IOVA for range invalidation.</summary>
        internal ulong Iova;

        /// <summary>Number of contiguous 4 KB pages affected.</summary>
        internal uint PageCount;

        /// <summary>One-based device descriptor identifier.</summary>
        internal uint DeviceId;

        /// <summary>Captured device object generation counter.</summary>
        internal uint DeviceGen;

        /// <summary>One-based <see cref="DmaBindingEntry"/> identifier.</summary>
        internal uint BindingId;

        /// <summary>Monotonic operation sequence counter validating the binding across lock release.</summary>
        internal uint OpSeq;

        /// <summary>Zero-based VMO descriptor identifier.</summary>
        internal uint VmoId;
    }

    /// <summary>Tracks one kernel-mediated PCIe MSI-X interrupt event bound to an IRTE and CPU IDT vector.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct IrqEventEntry
    {
        /// <summary>Non-zero while this IRQ event binding is active.</summary>
        internal uint Active;

        /// <summary>One-based IRQ event object identifier (1..MaxIrqEvents).</summary>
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

        /// <summary>One-based identifier of the next active <see cref="IrqEventEntry"/> multiplexed onto the same <see cref="CpuVector"/>, or 0 at tail.</summary>
        internal uint NextVectorIrqId;

        /// <summary>Cumulative hardware interrupts delivered on this IRQ event.</summary>
        internal ulong InterruptCount;

        /// <summary>Last MSI-X entry physical address programmed for this IRTE slot whose upper words (+4, +8) are known zero.</summary>
        internal ulong LastMsixEntryPhys;

        /// <summary>Assigned CPU IDT interrupt vector in [0x40..0xDF].</summary>
        internal byte CpuVector;

        /// <summary>Non-zero when the corresponding MSI-X table entry is currently unmasked in hardware.</summary>
        internal byte MsixUnmasked;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort Pad2;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad3;
    }
}
