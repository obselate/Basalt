using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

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

        /// <summary>Non-zero IOMMU hardware domain identifier (1..32, avoiding reserved domain 0 under VT-d CM=1).</summary>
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

        /// <summary>One-based device descriptor identifier (1..32).</summary>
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

    /// <summary>Implements dual-target IOMMU domain tables, Second-Level Page Tables, Calls 12..14, IRQ events, and HW-01 synchronous teardown.</summary>
    internal static unsafe class IommuDomainStore
    {
        /// <summary>Maximum PCIe endpoint devices tracked in static kernel storage.</summary>
        internal const int MaxDevices = 64;

        /// <summary>Maximum concurrent VMO-to-IOVA DMA bindings across all devices.</summary>
        internal const int MaxDmaBindings = 128;

        /// <summary>Maximum concurrent kernel-mediated MSI-X IRQ event bindings.</summary>
        internal const int MaxIrqEvents = 64;

        /// <summary>Maximum permanent boot IOMMU hardware table 4 KiB frames tracked for KernelAudit.</summary>
        internal const int MaxPermanentHwFrames = 8192;

        /// <summary>Maximum 4 KiB pages permitted per DMAR RMRR region when constructing 1-to-1 SLPT mappings (256 MiB).</summary>
        private const ulong MaxRmrrPagesPerRegion = 65536UL;

        /// <summary>Maximum Ring-3 BAR aperture window mapped per Call 13 invocation (256 MiB).</summary>
        internal const ulong MaxMappedBarBytes = 256UL * 1024UL * 1024UL;

        /// <summary>First CPU IDT interrupt vector reserved for remapped PCIe MSI-X device events (0x40..0x7F).</summary>
        internal const byte VectorDeviceIrqBase = 0x40;

        /// <summary>Active hardware IOMMU backend kind (<see cref="IommuBackendKind.None"/> when absent).</summary>
        internal static IommuBackendKind BackendKind;

        /// <summary>True only when hardware DMA and interrupt remapping are active and default-deny enforced.</summary>
        internal static bool IsHardwareActive;

        /// <summary>True when hardware IOMMU page walks snoop CPU caches without requiring CLFLUSH.</summary>
        internal static bool IsPageWalkCoherent;

        /// <summary>Number of Second-Level Page Table levels (3 for 39-bit AGAW, 4 for 48-bit AGAW).</summary>
        internal static int SlptLevels;

        /// <summary>VT-d Context Entry AW field code (1 for 39-bit 3-level, 2 for 48-bit 4-level).</summary>
        internal static byte AgawCode;

        /// <summary>Exclusive maximum IOVA supported by the active IOMMU domain width.</summary>
        internal static ulong MaxIovaAddress;

        /// <summary>Count of discovered PCIe endpoints stored in <see cref="_devices"/>.</summary>
        internal static uint DeviceCount;

        /// <summary>Count of permanent boot IOMMU 4 KiB hardware frames recorded in <see cref="_permanentFrames"/>.</summary>
        internal static uint PermanentHwFrameCount;

        /// <summary>Count of unconfirmed 4 KiB frames quarantined in <see cref="_quarantinedBitmap"/> after invalidation timeouts.</summary>
        internal static ulong QuarantinedHwFrameCount;

        /// <summary>Exact total count of 4 KiB frames currently allocated to permanent IOMMU tables, quarantined frames, and active SLPTs.</summary>
        internal static ulong AllocatedFrameCount;

        /// <summary>Static table of PCIe device descriptors.</summary>
        private static DeviceTableStorage _devices;

        /// <summary>Static table of active VMO-to-IOVA DMA bindings.</summary>
        private static DmaBindingStorage _bindings;

        /// <summary>Roving start index accelerating sequential selective DMA unbind scans.</summary>
        private static int _nextUnbindHint;

        /// <summary>Static table of active MSI-X IRQ event bindings.</summary>
        private static IrqEventStorage _irqEvents;

        /// <summary>Static list of permanent boot IOMMU hardware table frames for 1-to-1 KernelAudit uniqueness verification.</summary>
        private static PermanentIommuFrameStorage _permanentFrames;

        /// <summary>Full-RAM 2 MiB bitmap tracking every unconfirmed 4 KiB physical frame quarantined after hardware IOMMU timeout.</summary>
        private static FrameBitmap2MiB _quarantinedBitmap;

        /// <summary>Lowest dirty word index set in <see cref="_quarantinedBitmap"/> when <see cref="QuarantinedHwFrameCount"/> is non-zero.</summary>
        private static int _quarantinedMinWord;

        /// <summary>Highest dirty word index set in <see cref="_quarantinedBitmap"/> when <see cref="QuarantinedHwFrameCount"/> is non-zero.</summary>
        private static int _quarantinedMaxWord;

        /// <summary>Returns a pointer to the <see cref="DeviceDescriptor"/> for one-based <paramref name="deviceId"/>.</summary>
        /// <param name="deviceId">One-based device identifier (1..32).</param>
        /// <returns>Pointer to the descriptor, or null if out of range.</returns>
        internal static DeviceDescriptor* GetDevicePtr(uint deviceId)
        {
            if (deviceId == 0 || deviceId > MaxDevices)
            {
                return null;
            }
            fixed (DeviceTableStorage* s = &_devices)
            {
                return ((DeviceDescriptor*)s->Bytes) + (deviceId - 1u);
            }
        }

        /// <summary>Returns a pointer to the <see cref="DmaBindingEntry"/> at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based binding index (0..127).</param>
        /// <returns>Pointer to the binding slot.</returns>
        internal static DmaBindingEntry* GetBindingPtr(int index)
        {
            fixed (DmaBindingStorage* s = &_bindings)
            {
                return ((DmaBindingEntry*)s->Bytes) + index;
            }
        }

        /// <summary>Returns a pointer to the <see cref="IrqEventEntry"/> for one-based <paramref name="irqEventId"/>.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier (1..64).</param>
        /// <returns>Pointer to the IRQ event entry, or null if out of range.</returns>
        internal static IrqEventEntry* GetIrqEventPtr(uint irqEventId)
        {
            if (irqEventId == 0 || irqEventId > MaxIrqEvents)
            {
                return null;
            }
            fixed (IrqEventStorage* s = &_irqEvents)
            {
                return ((IrqEventEntry*)s->Bytes) + (irqEventId - 1u);
            }
        }

        /// <summary>Returns the physical address of permanent boot IOMMU hardware frame <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based index below <see cref="PermanentHwFrameCount"/>.</param>
        /// <returns>4 KiB physical frame address, or 0 if out of range.</returns>
        internal static ulong GetPermanentHwFramePhys(uint index)
        {
            if (index >= PermanentHwFrameCount)
            {
                return 0;
            }
            fixed (PermanentIommuFrameStorage* s = &_permanentFrames)
            {
                return s->Frames[index];
            }
        }

        /// <summary>Reports whether <paramref name="framePhys"/> is currently quarantined against allocator reuse.</summary>
        /// <param name="framePhys">4 KiB-aligned physical frame address.</param>
        /// <returns>True when the frame bit is set in <see cref="_quarantinedBitmap"/>.</returns>
        internal static bool IsFrameQuarantined(ulong framePhys)
        {
            if (framePhys == 0 || (framePhys & (PhysicalAllocator.Page4K - 1UL)) != 0 || QuarantinedHwFrameCount == 0)
            {
                return false;
            }
            ulong frame = framePhys >> 12;
            if (frame < (PhysicalAllocator.MinUsablePhys >> 12) || frame >= PhysicalAllocator.MaxManagedFrames)
            {
                return false;
            }
            int wordIdx = (int)(frame >> 6);
            ulong bit = 1UL << (int)(frame & 63UL);
            fixed (FrameBitmap2MiB* q = &_quarantinedBitmap)
            {
                return (q->Words[wordIdx] & bit) != 0UL;
            }
        }

        /// <summary>Walks every quarantined 4 KiB physical frame in <see cref="_quarantinedBitmap"/> and marks it unique in <see cref="Audit.KernelAudit"/>.</summary>
        /// <param name="seenWords">Audit uniqueness bitmap words.</param>
        /// <param name="freeWords">Physical allocator free bitmap words.</param>
        /// <param name="usedWords">Active word count in the bitmaps.</param>
        /// <param name="violations">Violation counter incremented on duplicate, free-bit, or invalid frame collisions.</param>
        /// <returns>Exact count of quarantined 4 KiB frames visited.</returns>
        internal static ulong WalkQuarantinedUniqueFrames(
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            if (QuarantinedHwFrameCount == 0 || _quarantinedMinWord > _quarantinedMaxWord)
            {
                return 0UL;
            }
            ulong count = 0UL;
            fixed (FrameBitmap2MiB* q = &_quarantinedBitmap)
            {
                for (int w = _quarantinedMinWord; w <= _quarantinedMaxWord; w++)
                {
                    ulong word = q->Words[w];
                    while (word != 0UL)
                    {
                        int bit = KernelPlatform.TrailingZeroCount64(word);
                        ulong phys = (((ulong)w << 6) + (ulong)bit) << 12;
                        MarkSlptFrameUnique(phys, seenWords, freeWords, usedWords, ref violations);
                        count++;
                        word &= word - 1UL;
                    }
                }
            }
            return count;
        }

        /// <summary>Records an unconfirmed 4 KiB physical frame withheld from physical allocator reuse after an IOMMU timeout.</summary>
        /// <param name="framePhys">4 KiB-aligned physical frame address.</param>
        internal static void QuarantineUnconfirmedFrame(ulong framePhys)
        {
            QuarantineFrameInternal(framePhys, alreadyCountedInAllocated: false);
        }

        /// <summary>Records an unconfirmed 4 KiB physical frame in <see cref="_quarantinedBitmap"/> without returning it to <see cref="PhysicalAllocator"/>.</summary>
        /// <param name="framePhys">4 KiB-aligned physical frame address.</param>
        /// <param name="alreadyCountedInAllocated">True when the frame is already accounted in <see cref="AllocatedFrameCount"/> (such as an SLPT frame).</param>
        private static void QuarantineFrameInternal(ulong framePhys, bool alreadyCountedInAllocated)
        {
            if (framePhys == 0 || (framePhys & (PhysicalAllocator.Page4K - 1UL)) != 0)
            {
                return;
            }
            ulong frame = framePhys >> 12;
            if (frame < (PhysicalAllocator.MinUsablePhys >> 12) || frame >= PhysicalAllocator.MaxManagedFrames)
            {
                return;
            }
            int wordIdx = (int)(frame >> 6);
            ulong bit = 1UL << (int)(frame & 63UL);
            fixed (FrameBitmap2MiB* q = &_quarantinedBitmap)
            {
                if ((q->Words[wordIdx] & bit) != 0UL)
                {
                    return;
                }
                q->Words[wordIdx] |= bit;
            }
            if (QuarantinedHwFrameCount == 0)
            {
                _quarantinedMinWord = wordIdx;
                _quarantinedMaxWord = wordIdx;
            }
            else
            {
                if (wordIdx < _quarantinedMinWord)
                {
                    _quarantinedMinWord = wordIdx;
                }
                if (wordIdx > _quarantinedMaxWord)
                {
                    _quarantinedMaxWord = wordIdx;
                }
            }
            QuarantinedHwFrameCount++;
            if (!alreadyCountedInAllocated)
            {
                AllocatedFrameCount++;
            }
        }

        /// <summary>Resets all devices, bindings, IRQ events, and IOMMU hardware state for boot or host test initialization.</summary>
        internal static void ResetAllForTests()
        {
            BackendKind = IommuBackendKind.None;
            IsHardwareActive = false;
            IsPageWalkCoherent = true;
            SlptLevels = 4;
            AgawCode = 2;
            MaxIovaAddress = 1UL << 48;
            DeviceCount = 0;
            PermanentHwFrameCount = 0;
            AllocatedFrameCount = 0;

            fixed (DeviceTableStorage* d = &_devices)
            {
                for (int i = 0; i < sizeof(DeviceTableStorage); i++)
                {
                    d->Bytes[i] = 0;
                }
            }
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                dev->ObjectGeneration = 1u;
                dev->AuthorityGeneration = 1u;
                dev->DomainId = (ushort)id;
            }
            fixed (DmaBindingStorage* b = &_bindings)
            {
                for (int i = 0; i < sizeof(DmaBindingStorage); i++)
                {
                    b->Bytes[i] = 0;
                }
            }
            fixed (IrqEventStorage* q = &_irqEvents)
            {
                for (int i = 0; i < sizeof(IrqEventStorage); i++)
                {
                    q->Bytes[i] = 0;
                }
            }
            for (uint id = 1u; id <= MaxIrqEvents; id++)
            {
                IrqEventEntry* ev = GetIrqEventPtr(id);
                ev->ObjectGeneration = 1u;
            }
            fixed (PermanentIommuFrameStorage* p = &_permanentFrames)
            {
                for (int i = 0; i < MaxPermanentHwFrames; i++)
                {
                    p->Frames[i] = 0;
                }
            }
            if (QuarantinedHwFrameCount > 0)
            {
                fixed (FrameBitmap2MiB* q = &_quarantinedBitmap)
                {
                    for (int w = _quarantinedMinWord; w <= _quarantinedMaxWord; w++)
                    {
                        q->Words[w] = 0;
                    }
                }
            }
            QuarantinedHwFrameCount = 0;
            _quarantinedMinWord = 0;
            _quarantinedMaxWord = 0;
            _nextUnbindHint = 0;
        }

        /// <summary>Updates PCIe Command flags via ECAM only when the desired Memory, BusMaster, or INTx state differs from cache.</summary>
        /// <param name="dev">Target device descriptor.</param>
        /// <param name="enableMemory">True to set PCI_COMMAND.MemorySpace.</param>
        /// <param name="enableBusMaster">True to set PCI_COMMAND.BusMaster.</param>
        /// <param name="disableIntx">True to set PCI_COMMAND.IntxDisable.</param>
        private static void SyncDeviceCommandFlagsLocked(DeviceDescriptor* dev, bool enableMemory, bool enableBusMaster, bool disableIntx)
        {
            if (dev->EcamPhys == 0)
            {
                return;
            }
            if (!enableBusMaster && dev->HasRmrr != 0 && dev->Quarantined == 0 && dev->PermanentlyQuarantined == 0)
            {
                enableBusMaster = true;
            }
            byte desiredCmd = (byte)(0x01 | (enableMemory ? 0x02 : 0) | (enableBusMaster ? 0x04 : 0) | (disableIntx ? 0x08 : 0));
            if ((dev->CachedCommandState & 0x0F) == desiredCmd)
            {
                return;
            }
            PciConfig.UpdateCommandFlags(
                dev->EcamPhys,
                ref dev->CachedPciCommand,
                (dev->CachedCommandState & 0x01) != 0,
                enableMemory,
                enableBusMaster,
                disableIntx);
            dev->CachedCommandState = (byte)((dev->CachedCommandState & 0xF0) | desiredCmd);
        }

        /// <summary>Updates PCIe MSI-X enable state via ECAM only when it differs from <see cref="DeviceDescriptor.CachedCommandState"/>.</summary>
        /// <param name="dev">Target device descriptor.</param>
        /// <param name="enable">True to enable MSI-X and mask legacy MSI, false to disable both.</param>
        private static void SyncDeviceMsixStateLocked(DeviceDescriptor* dev, bool enable)
        {
            if (dev->EcamPhys == 0)
            {
                return;
            }
            byte desiredMsix = (byte)(0x10 | (enable ? 0x20 : 0));
            if ((dev->CachedCommandState & 0x30) == desiredMsix)
            {
                return;
            }
            PciConfig.SetMsixState(dev->EcamPhys, dev->MsixCapOffset, dev->MsiCapOffset, enable);
            dev->CachedCommandState = (byte)((dev->CachedCommandState & 0xCF) | desiredMsix);
        }

        /// <summary>Clears all runtime task/VMO/IRQ bindings while preserving discovered hardware devices and boot IOMMU tables.</summary>
        internal static void ResetRuntimeBindings()
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                for (uint id = 1u; id <= MaxDevices; id++)
                {
                    DeviceDescriptor* dev = GetDevicePtr(id);
                    if (dev->Active == 0)
                    {
                        continue;
                    }
                    dev->CachedCommandState = 0;
                    if (dev->OwnerTaskId != 0 || dev->AuthorityTaskId != 0 || dev->SlptRootPhys != 0 || dev->BoundVmoCount != 0 || dev->Quarantined != 0)
                    {
                        ReleaseDeviceInternalLocked(TaskManager.GetTaskById(dev->OwnerTaskId), dev, quarantine: false, releaseAuthority: true);
                    }
                }

                for (uint q = 1u; q <= MaxIrqEvents; q++)
                {
                    IrqEventEntry* ev = GetIrqEventPtr(q);
                    if (ev->Active != 0)
                    {
                        DisableIrqEventLocked(ev);
                    }
                }

                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
        }

        /// <summary>Records one permanent 4 KiB physical frame owned by boot IOMMU Root, Context, IRTA, or QI hardware tables.</summary>
        /// <param name="framePhys">4 KiB-aligned physical frame address allocated from <see cref="PhysicalAllocator"/>.</param>
        internal static void RegisterPermanentHardwareFrame(ulong framePhys)
        {
            if (framePhys == 0 || PermanentHwFrameCount >= MaxPermanentHwFrames)
            {
                return;
            }
            fixed (PermanentIommuFrameStorage* p = &_permanentFrames)
            {
                p->Frames[PermanentHwFrameCount++] = framePhys;
            }
            AllocatedFrameCount++;
        }

        /// <summary>Builds a permanent 1-to-1 VT-d or AMD-Vi SLPT hierarchy covering all firmware unity regions applicable to <paramref name="dev"/>.</summary>
        /// <param name="dev">Discovered device descriptor with <see cref="DeviceDescriptor.HasRmrr"/> set.</param>
        /// <param name="backendKind">Hardware IOMMU backend kind determining page-table entry bit layout.</param>
        /// <param name="slptLevels">Number of SLPT page-table levels (3 or 4).</param>
        /// <param name="coherent">True when hardware IOMMU page walks snoop CPU caches.</param>
        /// <param name="outRootPhys">Receives the permanent 4 KiB SLPT root physical address on success.</param>
        /// <returns>True when every unity region for <paramref name="dev"/> was mapped 1-to-1 cleanly.</returns>
        internal static bool TryBuildPermanentRmrrSlpt(DeviceDescriptor* dev, IommuBackendKind backendKind, int slptLevels, bool coherent, out ulong outRootPhys)
        {
            outRootPhys = 0UL;
            if (dev == null || dev->Active == 0 || dev->HasRmrr == 0)
            {
                return false;
            }
            if (dev->RmrrSlptRootPhys != 0UL)
            {
                outRootPhys = dev->RmrrSlptRootPhys;
                return true;
            }
            if (PermanentHwFrameCount >= MaxPermanentHwFrames)
            {
                return false;
            }

            ulong rootPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (rootPhys == 0UL)
            {
                return false;
            }
            RegisterPermanentHardwareFrame(rootPhys);

            int levels = slptLevels == 3 ? 3 : 4;
            for (uint r = 0; r < AcpiIommu.RmrrRegionCount; r++)
            {
                DmarRmrrRegion* region = AcpiIommu.GetRmrrRegion(r);
                if (!AcpiIommu.DoesRmrrApplyToBdf(region, dev->Segment, dev->Bdf))
                {
                    continue;
                }
                ulong startPage = region->BasePhys & ~0xFFFUL;
                ulong endPage = region->LimitPhys & ~0xFFFUL;
                if (endPage < startPage)
                {
                    continue;
                }
                ulong pageCount = ((endPage - startPage) >> 12) + 1UL;
                if (pageCount > MaxRmrrPagesPerRegion)
                {
                    return false;
                }
                for (ulong p = 0; p < pageCount; p++)
                {
                    ulong phys = startPage + (p << 12);
                    if (!MapPermanentRmrrPage4K(rootPhys, backendKind, levels, coherent, phys))
                    {
                        return false;
                    }
                }
            }

            dev->RmrrSlptRootPhys = rootPhys;
            outRootPhys = rootPhys;
            return true;
        }

        /// <summary>Maps one 4 KiB 1-to-1 VT-d RMRR or AMD-Vi IVMD leaf inside a permanent SLPT tree tracked in <see cref="_permanentFrames"/>.</summary>
        /// <param name="rootPhys">Permanent SLPT root physical address.</param>
        /// <param name="backendKind">Hardware IOMMU backend kind determining page-table entry bit layout.</param>
        /// <param name="slptLevels">Number of SLPT levels (3 or 4).</param>
        /// <param name="coherent">True when IOMMU page walks snoop CPU caches.</param>
        /// <param name="phys">4 KiB-aligned physical address mapped at identical IOVA.</param>
        /// <returns>True when the 1-to-1 leaf entry was installed.</returns>
        private static bool MapPermanentRmrrPage4K(ulong rootPhys, IommuBackendKind backendKind, int slptLevels, bool coherent, ulong phys)
        {
            ulong curTablePhys = rootPhys;
            for (int level = slptLevels; level > 1; level--)
            {
                int shift = 12 + ((level - 1) * 9);
                int idx = (int)((phys >> shift) & 0x1FFUL);
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong entry = table[idx];
                bool present = backendKind == IommuBackendKind.AmdVi ? ((entry & 1UL) != 0UL) : ((entry & 3UL) != 0UL);
                if (!present)
                {
                    if (PermanentHwFrameCount >= MaxPermanentHwFrames)
                    {
                        return false;
                    }
                    ulong childPhys = PhysicalAllocator.AllocZeroFrame4K();
                    if (childPhys == 0UL)
                    {
                        return false;
                    }
                    RegisterPermanentHardwareFrame(childPhys);
                    int nextLevel = level - 1;
                    ulong dirBits = backendKind == IommuBackendKind.AmdVi
                        ? (1UL | ((ulong)(nextLevel & 7) << 9) | (1UL << 61) | (1UL << 62))
                        : 0x3UL;
                    table[idx] = (childPhys & PageTables.AddrMask) | dirBits;
                    KernelPlatform.FlushCacheLineIfNeeded((ulong)(table + idx), coherent);
                    curTablePhys = childPhys;
                }
                else
                {
                    curTablePhys = entry & PageTables.AddrMask;
                }
            }

            int leafIdx = (int)((phys >> 12) & 0x1FFUL);
            ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            ulong leafBits = backendKind == IommuBackendKind.AmdVi
                ? (1UL | (1UL << 61) | (1UL << 62))
                : 0x3UL;
            leafTable[leafIdx] = (phys & PageTables.AddrMask) | leafBits;
            KernelPlatform.FlushCacheLineIfNeeded((ulong)(leafTable + leafIdx), coherent);
            return true;
        }

        /// <summary>Looks up a non-quarantined RMRR device's permanent fallback SLPT root for seamless hardware context continuity.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="domainId">Receives the device's hardware IOMMU domain identifier.</param>
        /// <param name="rmrrRootPhys">Receives the permanent 4 KiB RMRR SLPT root physical address.</param>
        /// <returns>True when the endpoint should revert to its permanent RMRR SLPT rather than not-present.</returns>
        internal static bool TryGetDeviceRmrrFallback(ushort segment, ushort bdf, out ushort domainId, out ulong rmrrRootPhys)
        {
            domainId = 0;
            rmrrRootPhys = 0UL;
            uint devId = FindDeviceByBdf(segment, bdf);
            if (devId == 0)
            {
                return false;
            }
            DeviceDescriptor* dev = GetDevicePtr(devId);
            if (dev == null ||
                dev->Active == 0 ||
                dev->HasRmrr == 0 ||
                dev->RmrrSlptRootPhys == 0UL ||
                dev->Quarantined != 0 ||
                dev->PermanentlyQuarantined != 0)
            {
                return false;
            }
            domainId = dev->DomainId;
            rmrrRootPhys = dev->RmrrSlptRootPhys;
            return true;
        }

        /// <summary>Seeds 1-to-1 RMRR page translations inside a freshly allocated active device SLPT root.</summary>
        /// <param name="dev">Target RMRR device descriptor.</param>
        /// <param name="slptRootPhys">Freshly allocated active SLPT root physical address.</param>
        /// <returns>True when every applicable RMRR page was mapped.</returns>
        private static bool SeedActiveSlptRmrrMappings(DeviceDescriptor* dev, ulong slptRootPhys)
        {
            for (uint r = 0; r < AcpiIommu.RmrrRegionCount; r++)
            {
                DmarRmrrRegion* region = AcpiIommu.GetRmrrRegion(r);
                if (!AcpiIommu.DoesRmrrApplyToBdf(region, dev->Segment, dev->Bdf))
                {
                    continue;
                }
                ulong startPage = region->BasePhys & ~0xFFFUL;
                ulong endPage = region->LimitPhys & ~0xFFFUL;
                if (endPage < startPage)
                {
                    continue;
                }
                ulong pageCount = ((endPage - startPage) >> 12) + 1UL;
                if (pageCount > MaxRmrrPagesPerRegion)
                {
                    return false;
                }
                for (ulong p = 0; p < pageCount; p++)
                {
                    ulong phys = startPage + (p << 12);
                    if (!MapSlpt4K(slptRootPhys, phys, phys, DmaRights.ReadWrite))
                    {
                        return false;
                    }
                }
            }
            return true;
        }

        /// <summary>Resolves the hardware SLPT root physical address for a VT-d unit from a 4-level or 5-level software SLPT root.</summary>
        /// <param name="softwareRootPhys">4 KiB physical address of the software SLPT root table.</param>
        /// <param name="unitAgaw">Target unit AW encoding (1 for 3-level 39-bit, 2 for 4-level 48-bit, 3 for 5-level 57-bit).</param>
        /// <param name="softwareLevels">Software SLPT depth (defaults to active <see cref="SlptLevels"/> when 0).</param>
        /// <returns>4 KiB physical root address matching <paramref name="unitAgaw"/>, or 0 if unmapped.</returns>
        internal static ulong ResolveVtdUnitSlptRoot(ulong softwareRootPhys, byte unitAgaw, int softwareLevels = 0)
        {
            if (softwareRootPhys == 0UL)
            {
                return 0UL;
            }
            int swLevels = softwareLevels != 0 ? softwareLevels : (SlptLevels != 0 ? SlptLevels : 4);
            int targetLevels = unitAgaw == 1 ? 3 : (unitAgaw == 3 ? 5 : 4);
            ulong curPhys = softwareRootPhys & PageTables.AddrMask;
            if (targetLevels > swLevels)
            {
                return 0UL;
            }
            for (int d = swLevels; d > targetLevels; d--)
            {
                ulong entry0 = *(ulong*)KernelPlatform.PhysToVirt(curPhys);
                if ((entry0 & 1UL) == 0UL)
                {
                    return 0UL;
                }
                curPhys = entry0 & PageTables.AddrMask;
            }
            return curPhys;
        }

        /// <summary>Activates the IOMMU capability layer with verified DMA and interrupt remapping parameters.</summary>
        /// <param name="kind">Active hardware backend kind (Intel VT-d or AMD-Vi).</param>
        /// <param name="slptLevels">Number of SLPT page-table levels (3 for 39-bit, 4 for 48-bit, 5 for 57-bit).</param>
        /// <param name="agawCode">VT-d Context Entry AW code (1, 2, or 3).</param>
        /// <param name="coherent">True when hardware IOMMU page walks snoop CPU caches.</param>
        /// <param name="maxIovaOverride">Optional exclusive maximum IOVA ceiling when heterogeneous units mix widths, or 0 for default.</param>
        internal static void ActivateHardware(IommuBackendKind kind, int slptLevels, byte agawCode, bool coherent, ulong maxIovaOverride = 0UL)
        {
            BackendKind = (kind == IommuBackendKind.IntelVtd || kind == IommuBackendKind.AmdVi)
                ? kind
                : IommuBackendKind.None;
            IsHardwareActive = BackendKind != IommuBackendKind.None;
            IsPageWalkCoherent = coherent;
            SlptLevels = slptLevels == 3 ? 3 : (slptLevels == 5 ? 5 : 4);
            AgawCode = agawCode;
            MaxIovaAddress = maxIovaOverride != 0UL
                ? maxIovaOverride
                : (SlptLevels == 3 ? (1UL << 39) : (1UL << 48));
        }

        /// <summary>Registers a discovered PCIe endpoint descriptor and returns its one-based device identifier.</summary>
        /// <param name="desc">Populated endpoint descriptor.</param>
        /// <returns>One-based device identifier (1..32), or 0 if the device table is full.</returns>
        internal static uint RegisterDiscoveredDevice(in DeviceDescriptor desc)
        {
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* slot = GetDevicePtr(id);
                if (slot->Active == 0)
                {
                    uint gen = slot->ObjectGeneration == 0 ? 1u : slot->ObjectGeneration;
                    uint authGen = slot->AuthorityGeneration == 0 ? 1u : slot->AuthorityGeneration;
                    *slot = desc;
                    slot->Active = 1u;
                    slot->DomainId = (ushort)id;
                    slot->ObjectGeneration = gen;
                    slot->AuthorityGeneration = authGen;
                    slot->OwnerTaskId = 0;
                    slot->HolderSlotIndex = 0;
                    slot->AuthorityTaskId = 0;
                    slot->AuthoritySlotIndex = 0;
                    slot->BoundVmoCount = 0;
                    slot->Quarantined = 0;
                    slot->PermanentlyQuarantined = 0;
                    slot->SlptRootPhys = 0;
                    slot->RmrrSlptRootPhys = 0;
                    for (int b = 0; b < 6; b++)
                    {
                        slot->BarMappedVirt[b] = 0;
                        slot->BarMappedBytes[b] = 0;
                    }
                    DeviceCount++;
                    return id;
                }
            }
            return 0;
        }

        /// <summary>Finds the first discovered PCIe endpoint matching PCI class, subclass, and programming interface.</summary>
        /// <param name="classCode">PCI base class code (such as 0x01 Mass Storage).</param>
        /// <param name="subclass">PCI subclass code (such as 0x08 NVM).</param>
        /// <param name="progIf">PCI programming interface (such as 0x02 NVMe).</param>
        /// <returns>One-based device identifier, or 0 if no matching endpoint was discovered.</returns>
        internal static uint FindDeviceByClass(byte classCode, byte subclass, byte progIf)
        {
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev->Active == 0)
                {
                    continue;
                }
                byte c = (byte)(dev->ClassRev >> 24);
                byte s = (byte)((dev->ClassRev >> 16) & 0xFFu);
                byte p = (byte)((dev->ClassRev >> 8) & 0xFFu);
                if (c == classCode && s == subclass && p == progIf)
                {
                    return id;
                }
            }
            return 0;
        }

        /// <summary>Finds a discovered PCIe endpoint by segment and 16-bit Bus/Device/Function identifier.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier.</param>
        /// <returns>One-based device identifier, or 0 if not found.</returns>
        internal static uint FindDeviceByBdf(ushort segment, ushort bdf)
        {
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev->Active != 0 && dev->Segment == segment && dev->Bdf == bdf)
                {
                    return id;
                }
            }
            return 0;
        }

        /// <summary>Grants exclusive ownership of PCIe endpoint <paramref name="deviceId"/> into <paramref name="targetTask"/>.</summary>
        /// <param name="targetTask">Driver or supervisor task receiving the DeviceCap capability.</param>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <param name="outDeviceHandle">Receives the packed 64-bit DeviceCap capability handle.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus GrantDeviceToTask(TaskControlBlock* targetTask, uint deviceId, out ulong outDeviceHandle)
        {
            outDeviceHandle = 0;
            if (targetTask == null || deviceId == 0 || deviceId > MaxDevices)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                DeviceDescriptor* dev = GetDevicePtr(deviceId);
                KernelStatus status;
                if (dev == null || dev->Active == 0)
                {
                    status = KernelStatus.InvalidHandle;
                }
                else if (dev->PermanentlyQuarantined != 0)
                {
                    status = KernelStatus.HardwareError;
                }
                else if (dev->AuthorityTaskId != 0 || dev->OwnerTaskId != 0)
                {
                    status = KernelStatus.Busy;
                }
                else
                {
                    dev->Quarantined = 0;
                    if (dev->AuthorityGeneration == 0u)
                    {
                        dev->AuthorityGeneration = 1u;
                    }
                    dev->ObjectGeneration = dev->AuthorityGeneration;
                    if (!TaskManager.TryInsertHandleWithTargetGenLocked(
                        targetTask,
                        ObjectKind.DeviceCap,
                        RightsMask.AllDeviceCap,
                        deviceId,
                        dev->AuthorityGeneration,
                        0,
                        incrementThreadRef: false,
                        out outDeviceHandle,
                        out uint slotIdx))
                    {
                        status = KernelStatus.OutOfMemory;
                    }
                    else
                    {
                        dev->AuthorityTaskId = targetTask->TaskId;
                        dev->AuthoritySlotIndex = slotIdx;
                        dev->OwnerTaskId = targetTask->TaskId;
                        dev->HolderSlotIndex = slotIdx;
                        status = KernelStatus.Ok;
                    }
                }

                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Derives an exclusive revocable driver DeviceCap lease from a root DeviceCap authority handle (Call 2).</summary>
        /// <param name="caller">Supervisor task holding the root DeviceCap handle with <see cref="RightsMask.Grant"/>.</param>
        /// <param name="rootDeviceHandle">Non-derived root DeviceCap handle.</param>
        /// <param name="restrictedRights">Requested non-zero attenuated rights subset excluding <see cref="RightsMask.Grant"/>.</param>
        /// <param name="outLeaseHandle">Receives the derived DeviceCap lease handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus GrantLease(
            TaskControlBlock* caller,
            ulong rootDeviceHandle,
            RightsMask restrictedRights,
            out ulong outLeaseHandle)
        {
            outLeaseHandle = 0;
            if (caller == null || restrictedRights == RightsMask.None)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = GrantLeaseLocked(caller, rootDeviceHandle, restrictedRights, out outLeaseHandle);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Derives an exclusive revocable driver DeviceCap lease while holding TaskLock and VmoLock.</summary>
        /// <param name="caller">Supervisor task holding the root DeviceCap.</param>
        /// <param name="rootDeviceHandle">Root DeviceCap handle.</param>
        /// <param name="restrictedRights">Attenuated rights bitmask for the lease.</param>
        /// <param name="outLeaseHandle">Receives the derived lease handle.</param>
        /// <returns><see cref="KernelStatus.Ok"/> or an explicit negative error code.</returns>
        private static KernelStatus GrantLeaseLocked(
            TaskControlBlock* caller,
            ulong rootDeviceHandle,
            RightsMask restrictedRights,
            out ulong outLeaseHandle)
        {
            outLeaseHandle = 0;
            if (!TaskManager.IsTaskAliveLocked(caller))
            {
                return KernelStatus.InvalidHandle;
            }
            if (!TaskManager.TryResolveHandleLocked(caller, rootDeviceHandle, ObjectKind.DeviceCap, out CapabilitySlot* sourceSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if (sourceSlot->IsDerivedGrant != 0 || (sourceSlot->Rights & RightsMask.Grant) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (((byte)restrictedRights & ~(byte)sourceSlot->Rights) != 0 || (restrictedRights & RightsMask.Grant) != 0)
            {
                return KernelStatus.AccessDenied;
            }

            uint deviceId = sourceSlot->ObjectId;
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            if (dev == null ||
                dev->Active == 0 ||
                dev->AuthorityTaskId != caller->TaskId ||
                dev->AuthoritySlotIndex != HandleCodec.GetSlotIndex(rootDeviceHandle) ||
                dev->AuthorityGeneration != sourceSlot->TargetGeneration)
            {
                return KernelStatus.InvalidHandle;
            }
            if (dev->PermanentlyQuarantined != 0)
            {
                return KernelStatus.HardwareError;
            }

            bool ownerIsRootItself = dev->OwnerTaskId == caller->TaskId && dev->HolderSlotIndex == dev->AuthoritySlotIndex;
            if (dev->OwnerTaskId != 0 && !ownerIsRootItself)
            {
                return KernelStatus.Busy;
            }
            if (HasActiveDeviceBindingsLocked(dev, deviceId))
            {
                return KernelStatus.Busy;
            }

            uint nextLeaseGen = dev->ObjectGeneration + 1u;
            if (nextLeaseGen == 0u)
            {
                nextLeaseGen = 1u;
            }
            if (!TaskManager.TryInsertHandleWithTargetGenLocked(
                caller,
                ObjectKind.DeviceCap,
                restrictedRights,
                deviceId,
                nextLeaseGen,
                isDerivedGrant: 1,
                incrementThreadRef: false,
                out outLeaseHandle,
                out uint leaseSlotIdx))
            {
                return KernelStatus.OutOfMemory;
            }

            dev->ObjectGeneration = nextLeaseGen;
            dev->OwnerTaskId = caller->TaskId;
            dev->HolderSlotIndex = leaseSlotIdx;
            dev->Quarantined = 0;
            return KernelStatus.Ok;
        }

        /// <summary>Checks whether <paramref name="dev"/> currently holds any active DMA bindings, mapped BARs, or bound IRQ events.</summary>
        /// <param name="dev">Active device descriptor.</param>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <returns>True when any hardware resource is still active on the device.</returns>
        private static bool HasActiveDeviceBindingsLocked(DeviceDescriptor* dev, uint deviceId)
        {
            if (dev->BoundVmoCount != 0 || dev->ActiveIrqCount != 0)
            {
                return true;
            }
            for (int b = 0; b < 6; b++)
            {
                if (dev->BarMappedVirt[b] != 0)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Validates that <paramref name="caller"/> holds active exclusive operational ownership of <paramref name="deviceCapHandle"/>.</summary>
        /// <param name="caller">Task invoking a device operation.</param>
        /// <param name="deviceCapHandle">Presented DeviceCap handle.</param>
        /// <param name="requiredRight">Required permission bit.</param>
        /// <param name="outDevSlot">Receives the validated capability slot.</param>
        /// <param name="outDev">Receives the validated device descriptor.</param>
        /// <returns><see cref="KernelStatus.Ok"/> when authorized, or an explicit negative error code.</returns>
        private static KernelStatus ResolveActiveDeviceOwnerLocked(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            RightsMask requiredRight,
            out CapabilitySlot* outDevSlot,
            out DeviceDescriptor* outDev)
        {
            outDevSlot = null;
            outDev = null;
            if (!TaskManager.IsTaskAliveLocked(caller))
            {
                return KernelStatus.InvalidHandle;
            }
            if (!TaskManager.TryResolveHandleLocked(caller, deviceCapHandle, ObjectKind.DeviceCap, out CapabilitySlot* devSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((devSlot->Rights & requiredRight) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            DeviceDescriptor* dev = GetDevicePtr(devSlot->ObjectId);
            if (dev == null || dev->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            uint slotIdx = HandleCodec.GetSlotIndex(deviceCapHandle);
            if (devSlot->IsDerivedGrant == 0)
            {
                if (dev->AuthorityTaskId != caller->TaskId ||
                    dev->AuthoritySlotIndex != slotIdx ||
                    dev->AuthorityGeneration != devSlot->TargetGeneration)
                {
                    return KernelStatus.InvalidHandle;
                }
                if (dev->PermanentlyQuarantined != 0)
                {
                    return KernelStatus.HardwareError;
                }
                if (dev->OwnerTaskId != 0 && !(dev->OwnerTaskId == caller->TaskId && dev->HolderSlotIndex == slotIdx))
                {
                    return KernelStatus.Busy;
                }
                if (dev->OwnerTaskId == 0)
                {
                    dev->OwnerTaskId = caller->TaskId;
                    dev->HolderSlotIndex = slotIdx;
                    dev->ObjectGeneration = dev->AuthorityGeneration;
                }
            }
            else
            {
                if (dev->OwnerTaskId != caller->TaskId ||
                    dev->HolderSlotIndex != slotIdx ||
                    dev->ObjectGeneration != devSlot->TargetGeneration)
                {
                    return KernelStatus.InvalidHandle;
                }
                if (dev->PermanentlyQuarantined != 0)
                {
                    return KernelStatus.HardwareError;
                }
            }
            if (dev->Quarantined != 0)
            {
                return KernelStatus.Revoked;
            }
            outDevSlot = devSlot;
            outDev = dev;
            return KernelStatus.Ok;
        }

        /// <summary>Returns the current object generation counter for <paramref name="deviceId"/> while holding TaskLock.</summary>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <returns>Current generation counter, or 0 if invalid.</returns>
        internal static uint GetDeviceGenerationLocked(uint deviceId)
        {
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            return dev != null && dev->Active != 0 ? dev->ObjectGeneration : 0u;
        }

        /// <summary>Returns the current object generation counter for <paramref name="irqEventId"/> while holding TaskLock.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <returns>Current generation counter, or 0 if invalid.</returns>
        internal static uint GetIrqEventGenerationLocked(uint irqEventId)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            return ev != null && ev->Active != 0 ? ev->ObjectGeneration : 0u;
        }

        /// <summary>Maps a VMO into a PCIe device's hardware IOMMU Second-Level Page Table at <paramref name="iova"/> (Call 12).</summary>
        /// <param name="caller">Task invoking IommuBindVmo.</param>
        /// <param name="deviceCapHandle">Exclusive DeviceCap handle with Map rights.</param>
        /// <param name="vmoHandle">VMO capability handle with Map and matching Read/Write rights.</param>
        /// <param name="iova">4 KiB-aligned non-zero target I/O virtual address.</param>
        /// <param name="rights">Requested hardware DMA Read/Write permissions.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, <see cref="KernelStatus.IommuRequired"/> when no IOMMU is active, or another error code.</returns>
        internal static KernelStatus BindVmo(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            ulong vmoHandle,
            ulong iova,
            DmaRights rights)
        {
            if (!IsHardwareActive)
            {
                return KernelStatus.IommuRequired;
            }
            if (caller == null ||
                (rights & ~DmaRights.ReadWrite) != 0 ||
                iova < PageTables.Page4K ||
                (iova & (PageTables.Page4K - 1UL)) != 0 ||
                iova >= MaxIovaAddress)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = rights == DmaRights.None
                    ? UnbindSingleVmoIovaLocked(caller, deviceCapHandle, vmoHandle, iova)
                    : BindVmoLocked(caller, deviceCapHandle, vmoHandle, iova, rights);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Selectively unbinds one active VMO-to-IOVA DMA mapping and confirms synchronous IOTLB completion while preserving all other bindings.</summary>
        /// <param name="caller">Calling task.</param>
        /// <param name="deviceCapHandle">Active DeviceCap handle with Map rights.</param>
        /// <param name="vmoHandle">VMO capability handle previously bound at <paramref name="iova"/>.</param>
        /// <param name="iova">4 KiB-aligned IOVA base address of the binding to remove.</param>
        /// <returns><see cref="KernelStatus.Ok"/>, <see cref="KernelStatus.HardwareError"/> on timeout, or another negative error code.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static KernelStatus UnbindSingleVmoIovaLocked(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            ulong vmoHandle,
            ulong iova)
        {
            KernelStatus devSt = ResolveActiveDeviceOwnerLocked(caller, deviceCapHandle, RightsMask.Map, out CapabilitySlot* devSlot, out DeviceDescriptor* dev);
            if (devSt != KernelStatus.Ok)
            {
                return devSt;
            }
            if (!TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((vmoSlot->Rights & RightsMask.Map) == 0)
            {
                return KernelStatus.AccessDenied;
            }

            uint vmoId = vmoSlot->ObjectId;
            if (!VmoStore.IsVmoActive(vmoId))
            {
                return KernelStatus.InvalidHandle;
            }

            DmaBindingEntry* match = null;
            int startIdx = _nextUnbindHint;
            if (GetBindingPtr(startIdx)->Active == 0)
            {
                startIdx = 0;
            }
            for (int step = 0; step < MaxDmaBindings; step++)
            {
                int i = (startIdx + step) & (MaxDmaBindings - 1);
                DmaBindingEntry* b = GetBindingPtr(i);
                if (b->Active != 0 && b->DeviceId == devSlot->ObjectId && b->VmoId == vmoId && b->IovaBase == iova)
                {
                    if (vmoSlot->IsDerivedGrant != 0 && b->IsDerivedGrant == 0)
                    {
                        return KernelStatus.AccessDenied;
                    }
                    match = b;
                    _nextUnbindHint = (i + 1) & (MaxDmaBindings - 1);
                    break;
                }
            }
            if (match == null)
            {
                return KernelStatus.InvalidArgument;
            }

            uint unbindPages = match->PageCount;
            ulong* unlinkedSlpt = stackalloc ulong[16];
            uint unlinkedSlptCount = 0u;
            if (dev->SlptRootPhys != 0)
            {
                for (uint p = 0; p < unbindPages; p++)
                {
                    UnmapSlpt4K(dev->SlptRootPhys, iova + ((ulong)p * PageTables.Page4K));
                }
                if (dev->SlptFrameCount > 64u)
                {
                    unlinkedSlptCount = UnlinkEmptySlptLeafTablesInRange(
                        dev->SlptRootPhys,
                        iova,
                        unbindPages,
                        &dev->SlptFrameCount,
                        unlinkedSlpt,
                        16u);
                }
            }
            match->Active = 0;
            VmoStore.OnDmaUnboundLocked(vmoId);
            if (dev->BoundVmoCount > 0)
            {
                dev->BoundVmoCount--;
            }

            bool synced = KernelPlatform.IommuSyncIotlbRange(dev->UnitIndex, dev->DomainId, iova, unbindPages, wasPresent: true);

            if (!synced)
            {
                for (uint f = 0; f < unlinkedSlptCount; f++)
                {
                    QuarantineFrameInternal(unlinkedSlpt[f], alreadyCountedInAllocated: true);
                }
                VmoStore.MarkUnconfirmedDmaLocked(vmoId);
                SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                SyncDeviceMsixStateLocked(dev, enable: false);
                if (dev->BoundVmoCount == 0 && dev->SlptRootPhys != 0)
                {
                    QuarantineSlptTree(dev->SlptRootPhys, SlptLevels);
                    dev->SlptRootPhys = 0;
                    dev->SlptFrameCount = 0;
                }
                dev->Quarantined = 1u;
                dev->PermanentlyQuarantined = 1u;
                return KernelStatus.HardwareError;
            }
            for (uint f = 0; f < unlinkedSlptCount; f++)
            {
                FreeSlptFrame(unlinkedSlpt[f]);
            }
            return KernelStatus.Ok;
        }

        /// <summary>Maps a VMO into a device's IOMMU SLPT while holding TaskLock and VmoLock.</summary>
        /// <param name="caller">Calling task.</param>
        /// <param name="deviceCapHandle">Device capability handle.</param>
        /// <param name="vmoHandle">VMO capability handle.</param>
        /// <param name="iova">Validated 4 KiB-aligned IOVA.</param>
        /// <param name="rights">Validated DMA rights.</param>
        /// <returns><see cref="KernelStatus.Ok"/> or an error code.</returns>
        private static KernelStatus BindVmoLocked(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            ulong vmoHandle,
            ulong iova,
            DmaRights rights)
        {
            KernelStatus devSt = ResolveActiveDeviceOwnerLocked(caller, deviceCapHandle, RightsMask.Map, out CapabilitySlot* devSlot, out DeviceDescriptor* dev);
            if (devSt != KernelStatus.Ok)
            {
                return devSt;
            }

            if (!TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((vmoSlot->Rights & RightsMask.Map) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if ((rights & DmaRights.Read) != 0 && (vmoSlot->Rights & RightsMask.Read) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if ((rights & DmaRights.Write) != 0 && (vmoSlot->Rights & RightsMask.Write) == 0)
            {
                return KernelStatus.AccessDenied;
            }

            uint vmoId = vmoSlot->ObjectId;
            if (!VmoStore.IsVmoActive(vmoId))
            {
                return KernelStatus.InvalidHandle;
            }
            VmoObject* vmo = VmoStore.GetVmoPtr(vmoId);
            if (vmo->MmioPhysBase != 0UL)
            {
                return KernelStatus.AccessDenied;
            }
            if (vmo->Revoked != 0 && vmoSlot->IsDerivedGrant != 0)
            {
                return KernelStatus.Revoked;
            }
            if (vmo->ByteSize == 0 || vmo->ByteSize > MaxIovaAddress - iova)
            {
                return KernelStatus.InvalidArgument;
            }

            ulong reqEnd = iova + vmo->ByteSize;
            const ulong X86MsiWindowStart = 0xFEE0_0000UL;
            const ulong X86MsiWindowEnd = 0xFEF0_0000UL;
            const ulong AmdHtMsiWindowStart = 0x00FD_0000_0000UL;
            const ulong AmdHtMsiWindowEnd = 0x0100_0000_0000UL;
            if ((iova < X86MsiWindowEnd && reqEnd > X86MsiWindowStart) ||
                (iova < AmdHtMsiWindowEnd && reqEnd > AmdHtMsiWindowStart))
            {
                return KernelStatus.InvalidArgument;
            }
            if (dev->HasRmrr != 0 && AcpiIommu.DoesIovaOverlapRmrr(dev->Segment, dev->Bdf, iova, reqEnd))
            {
                return KernelStatus.Busy;
            }
            int freeBindIdx = -1;
            uint remainingDevBindings = dev->BoundVmoCount;
            for (int i = 0; i < MaxDmaBindings; i++)
            {
                if (freeBindIdx >= 0 && remainingDevBindings == 0u)
                {
                    break;
                }
                DmaBindingEntry* b = GetBindingPtr(i);
                if (b->Active == 0)
                {
                    if (freeBindIdx < 0)
                    {
                        freeBindIdx = i;
                    }
                    continue;
                }
                if (b->DeviceId == devSlot->ObjectId)
                {
                    ulong bStart = b->IovaBase;
                    ulong bEnd = bStart + ((ulong)b->PageCount * PageTables.Page4K);
                    if (iova < bEnd && bStart < reqEnd)
                    {
                        return KernelStatus.Busy;
                    }
                    if (remainingDevBindings > 0u)
                    {
                        remainingDevBindings--;
                    }
                }
            }
            if (freeBindIdx < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            bool createdRoot = false;
            if (dev->SlptRootPhys == 0)
            {
                ulong rootPhys = AllocSlptFrame();
                if (rootPhys == 0)
                {
                    return KernelStatus.OutOfMemory;
                }
                if (dev->HasRmrr != 0 && !SeedActiveSlptRmrrMappings(dev, rootPhys))
                {
                    DestroySlptTree(rootPhys, SlptLevels);
                    return KernelStatus.OutOfMemory;
                }
                dev->SlptRootPhys = rootPhys;
                dev->SlptFrameCount = 0u;
                createdRoot = true;
            }

            for (uint p = 0; p < vmo->PageCount; p++)
            {
                ulong framePhys = VmoStore.GetBackingFramePhys(vmo, p);
                ulong pageIova = iova + ((ulong)p * PageTables.Page4K);
                if (!MapSlpt4K(dev->SlptRootPhys, pageIova, framePhys, rights, &dev->SlptFrameCount))
                {
                    for (uint k = 0; k < p; k++)
                    {
                        UnmapSlpt4K(dev->SlptRootPhys, iova + ((ulong)k * PageTables.Page4K));
                    }
                    if (createdRoot)
                    {
                        DestroySlptTree(dev->SlptRootPhys, SlptLevels);
                        dev->SlptRootPhys = 0;
                        dev->SlptFrameCount = 0u;
                    }
                    return KernelStatus.OutOfMemory;
                }
            }

            DmaBindingEntry* binding = GetBindingPtr(freeBindIdx);
            binding->Active = 1u;
            binding->DeviceId = devSlot->ObjectId;
            binding->VmoId = vmoId;
            binding->TaskId = caller->TaskId;
            binding->PageCount = vmo->PageCount;
            binding->Rights = rights;
            binding->IsDerivedGrant = vmoSlot->IsDerivedGrant;
            binding->IovaBase = iova;
            dev->BoundVmoCount++;
            VmoStore.OnDmaBoundLocked(vmoId);

            bool syncOk = createdRoot
                ? KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, dev->SlptRootPhys, AgawCode, present: true)
                : KernelPlatform.IommuSyncIotlbRange(dev->UnitIndex, dev->DomainId, iova, vmo->PageCount, wasPresent: false);
            if (!syncOk)
            {
                VmoStore.MarkUnconfirmedDmaLocked(vmoId);
                SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                SyncDeviceMsixStateLocked(dev, enable: false);
                for (uint p = 0; p < vmo->PageCount; p++)
                {
                    UnmapSlpt4K(dev->SlptRootPhys, iova + ((ulong)p * PageTables.Page4K));
                }
                binding->Active = 0;
                VmoStore.OnDmaUnboundLocked(vmoId);
                dev->BoundVmoCount--;
                if (createdRoot && dev->SlptRootPhys != 0)
                {
                    QuarantineSlptTree(dev->SlptRootPhys, SlptLevels);
                    dev->SlptRootPhys = 0;
                }
                dev->Quarantined = 1u;
                dev->PermanentlyQuarantined = 1u;
                return KernelStatus.HardwareError;
            }
            SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: true, disableIntx: true);
            return KernelStatus.Ok;
        }

        /// <summary>Maps non-MSI-X pages of PCIe <paramref name="barIndex"/> into <paramref name="caller"/> as uncacheable RW+NX (Call 13).</summary>
        /// <param name="caller">Task invoking MmioMapBar.</param>
        /// <param name="deviceCapHandle">Exclusive DeviceCap handle with Map rights.</param>
        /// <param name="barIndex">PCI BAR index (0..5).</param>
        /// <param name="targetVaddr">4 KiB-aligned Ring-3 virtual destination base address.</param>
        /// <param name="outMappedVaddr">Receives the mapped Ring-3 virtual base address on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, <see cref="KernelStatus.IommuRequired"/> when no IOMMU is active, or another error code.</returns>
        internal static KernelStatus MapMmioBar(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            uint barIndex,
            ulong targetVaddr,
            out ulong outMappedVaddr)
        {
            outMappedVaddr = 0;
            if (!IsHardwareActive)
            {
                return KernelStatus.IommuRequired;
            }
            if (caller == null ||
                barIndex >= 6u ||
                (targetVaddr & (PageTables.Page4K - 1UL)) != 0 ||
                targetVaddr < PageTables.UserVirtMin ||
                targetVaddr >= VmoStore.UserMapMax)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = MapMmioBarLocked(caller, deviceCapHandle, barIndex, targetVaddr, out outMappedVaddr);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Maps non-MSI-X BAR pages while holding TaskLock and VmoLock.</summary>
        /// <param name="caller">Calling task.</param>
        /// <param name="deviceCapHandle">Device capability handle.</param>
        /// <param name="barIndex">PCI BAR index (0..5).</param>
        /// <param name="targetVaddr">Validated Ring-3 virtual address.</param>
        /// <param name="outMappedVaddr">Receives mapped base virtual address.</param>
        /// <returns><see cref="KernelStatus.Ok"/> or an error code.</returns>
        private static KernelStatus MapMmioBarLocked(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            uint barIndex,
            ulong targetVaddr,
            out ulong outMappedVaddr)
        {
            outMappedVaddr = 0;
            KernelStatus devSt = ResolveActiveDeviceOwnerLocked(caller, deviceCapHandle, RightsMask.Map, out _, out DeviceDescriptor* dev);
            if (devSt != KernelStatus.Ok)
            {
                return devSt;
            }

            ulong barPhys = dev->BarBasePhys[barIndex];
            ulong barSize = dev->BarByteSize[barIndex];
            if (barPhys == 0 || barSize == 0 || barSize > PciConfig.MaxBarByteSize)
            {
                return KernelStatus.InvalidArgument;
            }
            ulong mapBytes = barSize > MaxMappedBarBytes ? MaxMappedBarBytes : barSize;
            if (targetVaddr + mapBytes > VmoStore.UserMapMax || targetVaddr + mapBytes < targetVaddr)
            {
                return KernelStatus.InvalidArgument;
            }
            if (dev->BarMappedVirt[barIndex] != 0)
            {
                return KernelStatus.Busy;
            }

            uint pageCount = (uint)(mapBytes >> 12);
            uint mappablePages = 0;
            for (uint p = 0; p < pageCount; p++)
            {
                ulong off = (ulong)p * PageTables.Page4K;
                if (PageTables.TryLookupUserPte(caller->Pml4Physical, targetVaddr + off, out _))
                {
                    return KernelStatus.Busy;
                }
                if (!PciConfig.DoesPageOverlapMsix(in *dev, barIndex, off))
                {
                    mappablePages++;
                }
            }
            if (mappablePages == 0)
            {
                return KernelStatus.AccessDenied;
            }

            bool hasMsixOnBar = dev->MsixCapOffset != 0 &&
                dev->MsixTableCount > 0 &&
                (dev->MsixTableBir == barIndex || dev->MsixPbaBir == barIndex);
            bool useWriteCombining = !hasMsixOnBar && (dev->BarPrefetchableMask & (byte)(1u << (int)barIndex)) != 0;

            caller->TrampolineOnlyPt = 0;
            for (uint p = 0; p < pageCount; p++)
            {
                ulong off = (ulong)p * PageTables.Page4K;
                if (PciConfig.DoesPageOverlapMsix(in *dev, barIndex, off))
                {
                    continue;
                }
                bool mappedPage = useWriteCombining
                    ? PageTables.MapUserWc4K(caller->Pml4Physical, targetVaddr + off, barPhys + off, writable: true, flushLocalTlb: false, mutationEpoch: &caller->Pml4MutationEpoch, userTableFrameCount: &caller->UserTableFrameCount)
                    : PageTables.MapUserMmio4K(caller->Pml4Physical, targetVaddr + off, barPhys + off, writable: true, flushLocalTlb: false, mutationEpoch: &caller->Pml4MutationEpoch, userTableFrameCount: &caller->UserTableFrameCount);
                if (!mappedPage)
                {
                    for (uint k = 0; k < p; k++)
                    {
                        ulong kOff = (ulong)k * PageTables.Page4K;
                        if (!PciConfig.DoesPageOverlapMsix(in *dev, barIndex, kOff))
                        {
                            PageTables.UnmapUser4K(caller->Pml4Physical, targetVaddr + kOff, flushLocalTlb: true, mutationEpoch: &caller->Pml4MutationEpoch);
                        }
                    }
                    return KernelStatus.OutOfMemory;
                }
            }

            SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: dev->BoundVmoCount > 0, disableIntx: true);
            dev->BarMappedVirt[barIndex] = targetVaddr;
            dev->BarMappedBytes[barIndex] = mapBytes;
            outMappedVaddr = targetVaddr;
            return KernelStatus.Ok;
        }

        /// <summary>Allocates an IOMMU IRTE slot, programs the kernel-mediated MSI-X table entry, and returns an IrqEvent handle (Call 14).</summary>
        /// <param name="caller">Task invoking IrqBindEvent.</param>
        /// <param name="deviceCapHandle">Exclusive DeviceCap handle with Manage rights.</param>
        /// <param name="vectorIndex">Zero-based PCIe MSI-X vector index.</param>
        /// <param name="outIrqHandle">Receives the packed 64-bit IrqEvent capability handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, <see cref="KernelStatus.IommuRequired"/> when no IOMMU is active, or another error code.</returns>
        internal static KernelStatus BindIrqEvent(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            uint vectorIndex,
            out ulong outIrqHandle)
        {
            outIrqHandle = 0;
            if (!IsHardwareActive)
            {
                return KernelStatus.IommuRequired;
            }
            if (caller == null)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = BindIrqEventLocked(caller, deviceCapHandle, vectorIndex, out outIrqHandle);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Allocates an IRTE and programs MSI-X while holding TaskLock and VmoLock.</summary>
        /// <param name="caller">Calling task.</param>
        /// <param name="deviceCapHandle">Device capability handle.</param>
        /// <param name="vectorIndex">Zero-based MSI-X vector index.</param>
        /// <param name="outIrqHandle">Receives the IrqEvent capability handle.</param>
        /// <returns><see cref="KernelStatus.Ok"/> or an error code.</returns>
        private static KernelStatus BindIrqEventLocked(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            uint vectorIndex,
            out ulong outIrqHandle)
        {
            outIrqHandle = 0;
            KernelStatus devSt = ResolveActiveDeviceOwnerLocked(caller, deviceCapHandle, RightsMask.Manage, out CapabilitySlot* devSlot, out DeviceDescriptor* dev);
            if (devSt != KernelStatus.Ok)
            {
                return devSt;
            }
            bool useLegacyMsi = dev->MsixCapOffset == 0 && dev->MsiCapOffset >= 0x40 && vectorIndex == 0u && dev->EcamPhys != 0;
            ulong msixEntryPhys = 0;
            if (useLegacyMsi)
            {
                msixEntryPhys = dev->EcamPhys | ((ulong)dev->MsiCapOffset << 48) | 1UL;
            }
            else
            {
                if (dev->MsixCapOffset == 0 || vectorIndex >= dev->MsixTableCount || dev->MsixTableBir >= 6)
                {
                    return KernelStatus.InvalidArgument;
                }
                ulong tableBarPhys = dev->BarBasePhys[dev->MsixTableBir];
                ulong tableBarSize = dev->BarByteSize[dev->MsixTableBir];
                ulong entryOffset = (ulong)dev->MsixTableOffset + ((ulong)vectorIndex * 16UL);
                if (tableBarPhys == 0 || entryOffset + 16UL > tableBarSize)
                {
                    return KernelStatus.InvalidArgument;
                }
                msixEntryPhys = tableBarPhys + entryOffset;
            }

            uint freeIrqId = 0;
            uint remainingDevIrqs = dev->ActiveIrqCount;
            for (uint id = 1u; id <= MaxIrqEvents; id++)
            {
                if (freeIrqId != 0u && remainingDevIrqs == 0u)
                {
                    break;
                }
                IrqEventEntry* existing = GetIrqEventPtr(id);
                if (existing->Active != 0)
                {
                    if (existing->DeviceId == devSlot->ObjectId)
                    {
                        if (existing->MsixVectorIndex == vectorIndex)
                        {
                            return KernelStatus.Busy;
                        }
                        if (remainingDevIrqs > 0u)
                        {
                            remainingDevIrqs--;
                        }
                    }
                }
                else if (freeIrqId == 0)
                {
                    freeIrqId = id;
                }
            }
            if (freeIrqId == 0)
            {
                return KernelStatus.OutOfMemory;
            }

            IrqEventEntry* ev = GetIrqEventPtr(freeIrqId);
            uint nextGen = ev->ObjectGeneration + 1u;
            if (nextGen == 0u)
            {
                nextGen = 1u;
            }
            if (!TaskManager.TryInsertHandleWithTargetGenLocked(
                caller,
                ObjectKind.IrqEvent,
                RightsMask.AllIrqEvent,
                freeIrqId,
                nextGen,
                0,
                incrementThreadRef: false,
                out outIrqHandle,
                out uint slotIdx))
            {
                return KernelStatus.OutOfMemory;
            }

            uint irteIdx = freeIrqId - 1u;
            byte cpuVec = (byte)(VectorDeviceIrqBase + irteIdx);
            ev->Active = 1u;
            ev->IrqEventId = freeIrqId;
            ev->DeviceId = devSlot->ObjectId;
            ev->MsixVectorIndex = vectorIndex;
            ev->IrteIndex = irteIdx;
            ev->HolderTaskId = caller->TaskId;
            ev->HolderSlotIndex = slotIdx;
            ev->ObjectGeneration = nextGen;
            ev->SignalPending = 0;
            ev->InterruptCount = 0;
            ev->CpuVector = cpuVec;

            if (!useLegacyMsi && (dev->CachedCommandState & 0x30) != 0x30)
            {
                PciConfig.ArmMsixFunctionMasked(dev->EcamPhys, dev->MsixCapOffset, dev->MsiCapOffset);
                dev->CachedCommandState = (byte)(dev->CachedCommandState & 0xCF);
            }

            if (!KernelPlatform.IommuProgramIrteAndMsix(dev->UnitIndex, irteIdx, dev->Bdf, cpuVec, msixEntryPhys, enable: true))
            {
                SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                if (!useLegacyMsi)
                {
                    SyncDeviceMsixStateLocked(dev, enable: false);
                }
                TaskManager.ClearSlotForLinearMoveLocked(caller, slotIdx);
                ev->Active = 0;
                ev->DeviceId = 0;
                ev->HolderTaskId = 0;
                ev->HolderSlotIndex = 0;
                dev->Quarantined = 1u;
                dev->PermanentlyQuarantined = 1u;
                outIrqHandle = 0;
                return KernelStatus.HardwareError;
            }
            dev->ActiveIrqCount++;
            if (!useLegacyMsi)
            {
                SyncDeviceMsixStateLocked(dev, enable: true);
            }
            return KernelStatus.Ok;
        }

        /// <summary>Signals an active <see cref="IrqEventEntry"/> from a hardware MSI-X interrupt vector and wakes blocked waiters.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier decoded from IDT vector.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        internal static void SignalIrqEventFromIsr(uint irqEventId, ulong nowTsc)
        {
            if (irqEventId == 0 || irqEventId > MaxIrqEvents)
            {
                return;
            }
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
                if (ev != null && ev->Active != 0)
                {
                    ev->SignalPending = 1u;
                    ev->InterruptCount++;
                    ChannelStore.WakeSatisfiedWaitersLocked(nowTsc);
                }
                IrqSpinLock.Release(tlk, tTok);
            }
        }

        /// <summary>Checks whether <paramref name="irqEventId"/> is active and matches <paramref name="targetGen"/> while holding TaskLock.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <param name="targetGen">Captured object generation counter.</param>
        /// <returns>True when the IRQ event is live and valid for WaitSetWait.</returns>
        internal static bool IsIrqEventActiveLocked(uint irqEventId, uint targetGen)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            return ev != null && ev->Active != 0 && (targetGen == 0u || ev->ObjectGeneration == targetGen);
        }

        /// <summary>Reports whether <paramref name="irqEventId"/> currently has a pending interrupt signal while holding TaskLock.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <returns>True when <see cref="IrqEventEntry.SignalPending"/> is non-zero.</returns>
        internal static bool IsIrqSignaledLocked(uint irqEventId)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            return ev != null && ev->Active != 0 && ev->SignalPending != 0;
        }

        /// <summary>Clears the auto-reset signal flag on <paramref name="irqEventId"/> when consumed by WaitSetWait.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        internal static void ConsumeIrqSignalLocked(uint irqEventId)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            if (ev != null && ev->Active != 0)
            {
                ev->SignalPending = 0;
            }
        }

        /// <summary>Reads the total hardware interrupts observed on <paramref name="irqEventId"/> for telemetry.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <returns>Cumulative interrupt count.</returns>
        internal static ulong GetIrqInterruptCount(uint irqEventId)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            return ev != null ? ev->InterruptCount : 0UL;
        }

        /// <summary>Checks whether a root or derived DeviceCap can be linearly transferred via HandleTransfer (must have zero active BAR/DMA/IRQ bindings).</summary>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <param name="expectedGen">Expected authority or lease generation.</param>
        /// <param name="isDerivedGrant">Zero for root DeviceCap authority, or non-zero for a derived driver lease.</param>
        /// <returns><see cref="KernelStatus.Ok"/> when transferable, <see cref="KernelStatus.Busy"/> if active bindings or lease exist, or an error code.</returns>
        internal static KernelStatus ValidateDeviceTransferLocked(uint deviceId, uint expectedGen, byte isDerivedGrant)
        {
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            if (dev == null || dev->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (dev->PermanentlyQuarantined != 0)
            {
                return KernelStatus.HardwareError;
            }
            if (isDerivedGrant == 0)
            {
                if (dev->AuthorityGeneration != expectedGen)
                {
                    return KernelStatus.InvalidHandle;
                }
                bool ownerIsRoot = dev->OwnerTaskId == dev->AuthorityTaskId && dev->HolderSlotIndex == dev->AuthoritySlotIndex;
                if (dev->OwnerTaskId != 0 && !ownerIsRoot)
                {
                    return KernelStatus.Busy;
                }
            }
            else if (dev->ObjectGeneration != expectedGen)
            {
                return KernelStatus.InvalidHandle;
            }
            if (dev->Quarantined != 0 || HasActiveDeviceBindingsLocked(dev, deviceId))
            {
                return KernelStatus.Busy;
            }
            return KernelStatus.Ok;
        }

        /// <summary>Updates DeviceCap (root authority or derived lease) or IrqEvent holder ownership atomically during a linear IPC HandleTransfer move.</summary>
        /// <param name="kind">Moved capability kind (DeviceCap or IrqEvent).</param>
        /// <param name="objectId">One-based object identifier.</param>
        /// <param name="toTaskId">One-based receiving task identifier.</param>
        /// <param name="toSlotIndex">Destination handle table slot index.</param>
        /// <param name="isDerivedGrant">Zero for root DeviceCap authority, non-zero for a derived lease.</param>
        internal static void OnHandleTransferredLocked(ObjectKind kind, uint objectId, uint toTaskId, uint toSlotIndex, byte isDerivedGrant)
        {
            if (kind == ObjectKind.DeviceCap)
            {
                DeviceDescriptor* dev = GetDevicePtr(objectId);
                if (dev != null && dev->Active != 0)
                {
                    if (isDerivedGrant == 0)
                    {
                        bool ownerWasRoot = dev->OwnerTaskId == dev->AuthorityTaskId && dev->HolderSlotIndex == dev->AuthoritySlotIndex;
                        dev->AuthorityTaskId = toTaskId;
                        dev->AuthoritySlotIndex = toSlotIndex;
                        if (ownerWasRoot)
                        {
                            dev->OwnerTaskId = toTaskId;
                            dev->HolderSlotIndex = toSlotIndex;
                        }
                    }
                    else
                    {
                        dev->OwnerTaskId = toTaskId;
                        dev->HolderSlotIndex = toSlotIndex;
                    }
                }
            }
            else if (kind == ObjectKind.IrqEvent)
            {
                IrqEventEntry* ev = GetIrqEventPtr(objectId);
                if (ev != null && ev->Active != 0)
                {
                    ev->HolderTaskId = toTaskId;
                    ev->HolderSlotIndex = toSlotIndex;
                }
            }
        }

        /// <summary>Unbinds all IOMMU DMA mappings referencing <paramref name="vmoId"/> and confirms synchronous IOTLB invalidation BEFORE frame release.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier being revoked or destroyed.</param>
        /// <param name="derivedOnly">True on VmoRevoke (unbinding derived DMA grants only), or false on VMO destruction.</param>
        /// <returns>True when every touched hardware IOMMU unit confirmed invalidation, or false if any timeout occurred.</returns>
        internal static bool UnbindVmoDmaLocked(uint vmoId, bool derivedOnly)
        {
            uint touchedDeviceMask = 0;
            for (int i = 0; i < MaxDmaBindings; i++)
            {
                DmaBindingEntry* b = GetBindingPtr(i);
                if (b->Active == 0 || b->VmoId != vmoId)
                {
                    continue;
                }
                if (derivedOnly && b->IsDerivedGrant == 0)
                {
                    continue;
                }

                DeviceDescriptor* dev = GetDevicePtr(b->DeviceId);
                if (dev != null && dev->Active != 0 && dev->SlptRootPhys != 0)
                {
                    for (uint p = 0; p < b->PageCount; p++)
                    {
                        UnmapSlpt4K(dev->SlptRootPhys, b->IovaBase + ((ulong)p * PageTables.Page4K));
                    }
                    if (dev->BoundVmoCount > 0)
                    {
                        dev->BoundVmoCount--;
                    }
                    touchedDeviceMask |= 1u << (int)(b->DeviceId - 1u);
                }
                b->Active = 0;
                VmoStore.OnDmaUnboundLocked(vmoId);
            }

            if (touchedDeviceMask == 0)
            {
                return true;
            }

            bool allConfirmed = true;
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                if ((touchedDeviceMask & (1u << (int)(id - 1u))) == 0)
                {
                    continue;
                }
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev == null || dev->Active == 0)
                {
                    continue;
                }
                bool synced;
                if (dev->BoundVmoCount == 0)
                {
                    SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                    synced = KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, 0UL, AgawCode, present: false);
                    if (dev->SlptRootPhys != 0)
                    {
                        if (synced)
                        {
                            DestroySlptTree(dev->SlptRootPhys, SlptLevels);
                        }
                        else
                        {
                            QuarantineSlptTree(dev->SlptRootPhys, SlptLevels);
                        }
                        dev->SlptRootPhys = 0;
                    }
                }
                else
                {
                    synced = KernelPlatform.IommuSyncIotlb(dev->UnitIndex, dev->DomainId);
                }
                if (!synced)
                {
                    VmoStore.MarkUnconfirmedDmaLocked(vmoId);
                    SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                    SyncDeviceMsixStateLocked(dev, enable: false);
                    dev->Quarantined = 1u;
                    dev->PermanentlyQuarantined = 1u;
                    allConfirmed = false;
                }
            }
            return allConfirmed;
        }

        /// <summary>Synchronously disables DMA, flushes IOTLB/IEC, unmaps BARs, and releases all devices and IRQs owned by <paramref name="taskId"/>.</summary>
        /// <param name="taskId">One-based identifier of the task being torn down.</param>
        /// <returns>True when every hardware IOMMU domain, IOTLB, and IEC invalidation succeeded, or false if any timed out.</returns>
        internal static bool OnTaskDestroyedLocked(uint taskId)
        {
            bool allSynced = true;
            TaskControlBlock* task = TaskManager.GetTaskById(taskId);
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev->Active == 0)
                {
                    continue;
                }
                if (dev->AuthorityTaskId == taskId)
                {
                    TaskControlBlock* leaseOwner = dev->OwnerTaskId != 0 ? TaskManager.GetTaskById(dev->OwnerTaskId) : null;
                    if (!ReleaseDeviceInternalLocked(leaseOwner, dev, quarantine: false, releaseAuthority: true))
                    {
                        allSynced = false;
                    }
                }
                else if (dev->OwnerTaskId == taskId)
                {
                    if (!ReleaseDeviceInternalLocked(task, dev, quarantine: false, releaseAuthority: false))
                    {
                        allSynced = false;
                    }
                }
            }

            for (uint q = 1u; q <= MaxIrqEvents; q++)
            {
                IrqEventEntry* ev = GetIrqEventPtr(q);
                if (ev->Active != 0 && ev->HolderTaskId == taskId)
                {
                    if (!DisableIrqEventLocked(ev))
                    {
                        allSynced = false;
                    }
                }
            }
            return allSynced;
        }

        /// <summary>Authoritatively revokes any active derived DeviceCap lease while keeping the caller's root DeviceCap authority intact (Call 3 flags=0).</summary>
        /// <param name="caller">Supervisor task holding the root DeviceCap.</param>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <param name="expectedAuthorityGen">Expected root authority generation.</param>
        /// <returns><see cref="KernelStatus.Ok"/>, <see cref="KernelStatus.HardwareError"/> if invalidation timed out, or <see cref="KernelStatus.InvalidHandle"/>.</returns>
        internal static KernelStatus RevokeDeviceLeaseLocked(TaskControlBlock* caller, uint deviceId, uint expectedAuthorityGen)
        {
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            if (dev == null ||
                dev->Active == 0 ||
                dev->AuthorityTaskId != caller->TaskId ||
                dev->AuthorityGeneration != expectedAuthorityGen)
            {
                return KernelStatus.InvalidHandle;
            }
            TaskControlBlock* leaseOwner = dev->OwnerTaskId != 0 ? TaskManager.GetTaskById(dev->OwnerTaskId) : null;
            bool ok = ReleaseDeviceInternalLocked(leaseOwner, dev, quarantine: false, releaseAuthority: false);
            return ok ? KernelStatus.Ok : KernelStatus.HardwareError;
        }

        /// <summary>Handles explicit CapRevoke close or unread-inbox closure for a root or derived DeviceCap handle while holding TaskLock and VmoLock.</summary>
        /// <param name="owner">Task closing the DeviceCap handle.</param>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <param name="expectedGen">Expected authority or lease generation.</param>
        /// <param name="isDerivedGrant">Zero for root authority handle, non-zero for derived driver lease.</param>
        /// <returns>True when hardware IOMMU teardown completed cleanly, or false on invalidation timeout.</returns>
        internal static bool OnDeviceCapClosedLocked(TaskControlBlock* owner, uint deviceId, uint expectedGen, byte isDerivedGrant)
        {
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            if (dev == null || dev->Active == 0)
            {
                return true;
            }
            if (isDerivedGrant == 0)
            {
                if (dev->AuthorityGeneration != expectedGen)
                {
                    return true;
                }
                if (owner != null && dev->AuthorityTaskId != owner->TaskId)
                {
                    return true;
                }
                TaskControlBlock* leaseOwner = dev->OwnerTaskId != 0 ? TaskManager.GetTaskById(dev->OwnerTaskId) : null;
                return ReleaseDeviceInternalLocked(leaseOwner, dev, quarantine: false, releaseAuthority: true);
            }
            else
            {
                if (dev->ObjectGeneration != expectedGen)
                {
                    return true;
                }
                if (owner != null && dev->OwnerTaskId != owner->TaskId)
                {
                    return true;
                }
                return ReleaseDeviceInternalLocked(owner, dev, quarantine: false, releaseAuthority: false);
            }
        }

        /// <summary>Handles explicit CapRevoke or handle-slot closure for an IrqEvent handle while holding TaskLock.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <param name="expectedGen">Expected IRQ event object generation.</param>
        /// <param name="nowTsc">Current monotonic TSC value for waking any cancelled waiters.</param>
        /// <returns>True when IEC invalidation completed cleanly, or false on hardware timeout.</returns>
        internal static bool OnIrqEventClosedLocked(uint irqEventId, uint expectedGen, ulong nowTsc)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            if (ev == null || ev->Active == 0 || (expectedGen != 0u && ev->ObjectGeneration != expectedGen))
            {
                return true;
            }
            return DisableIrqEventLocked(ev);
        }

        /// <summary>Quarantines a faulting PCIe endpoint by BDF and returns its owning task ID and generation while holding TaskLock and VmoLock.</summary>
        /// <param name="segment">PCI segment group.</param>
        /// <param name="bdf">16-bit faulting PCI Bus/Device/Function requester identifier.</param>
        /// <param name="ownerTaskId">Receives the owning one-based task identifier, or 0 if unassigned.</param>
        /// <param name="ownerTaskGen">Receives the owning task object generation, or 0 if unassigned.</param>
        /// <param name="isrFlushTimedOut">True when the fault ISR context or IOTLB invalidation timed out and bound frames must be quarantined.</param>
        /// <returns>True when an active owned device matched <paramref name="bdf"/>.</returns>
        internal static bool QuarantineFaultingDeviceByBdfLocked(ushort segment, ushort bdf, out uint ownerTaskId, out uint ownerTaskGen, bool isrFlushTimedOut = false)
        {
            ownerTaskId = 0;
            ownerTaskGen = 0;
            uint devId = FindDeviceByBdf(segment, bdf);
            if (devId == 0)
            {
                return false;
            }
            DeviceDescriptor* dev = GetDevicePtr(devId);
            if (dev == null || dev->Active == 0 || dev->OwnerTaskId == 0)
            {
                return false;
            }
            ownerTaskId = dev->OwnerTaskId;
            TaskControlBlock* owner = TaskManager.GetTaskById(ownerTaskId);
            ownerTaskGen = owner != null ? owner->ObjectGeneration : 0u;
            dev->Quarantined = 1u;
            dev->CachedCommandState = 0;
            SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
            bool syncOk = !isrFlushTimedOut && KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, 0UL, AgawCode, present: false);
            if (!syncOk)
            {
                dev->PermanentlyQuarantined = 1u;
                for (int i = 0; i < MaxDmaBindings; i++)
                {
                    DmaBindingEntry* b = GetBindingPtr(i);
                    if (b->Active != 0 && b->DeviceId == devId)
                    {
                        VmoStore.MarkUnconfirmedDmaLocked(b->VmoId);
                        VmoStore.OnDmaUnboundLocked(b->VmoId);
                        b->Active = 0;
                    }
                }
                dev->BoundVmoCount = 0;
                if (dev->SlptRootPhys != 0)
                {
                    QuarantineSlptTree(dev->SlptRootPhys, SlptLevels);
                    dev->SlptRootPhys = 0;
                }
            }
            return true;
        }

        /// <summary>Immediately revokes all active hardware DMA bindings for a task entering FreezeOnFault while keeping DeviceCap ownership intact for later termination.</summary>
        /// <param name="taskId">One-based identifier of the task being frozen.</param>
        /// <returns>Count of active DMA bindings revoked synchronously across all owned devices.</returns>
        internal static uint RevokeTaskDmaOnFreezeLocked(uint taskId)
        {
            uint revokedBindings = 0;
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev->Active == 0 || dev->OwnerTaskId != taskId)
                {
                    continue;
                }
                if (dev->BoundVmoCount == 0 && dev->SlptRootPhys == 0)
                {
                    continue;
                }

                SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                SyncDeviceMsixStateLocked(dev, enable: false);
                bool synced = KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, 0UL, AgawCode, present: false);

                for (int i = 0; i < MaxDmaBindings; i++)
                {
                    DmaBindingEntry* b = GetBindingPtr(i);
                    if (b->Active != 0 && b->DeviceId == id)
                    {
                        if (!synced)
                        {
                            VmoStore.MarkUnconfirmedDmaLocked(b->VmoId);
                        }
                        VmoStore.OnDmaUnboundLocked(b->VmoId);
                        b->Active = 0;
                        revokedBindings++;
                    }
                }
                dev->BoundVmoCount = 0;
                if (!synced)
                {
                    dev->Quarantined = 1u;
                    dev->PermanentlyQuarantined = 1u;
                }

                if (dev->SlptRootPhys != 0)
                {
                    if (synced)
                    {
                        DestroySlptTree(dev->SlptRootPhys, SlptLevels);
                    }
                    else
                    {
                        QuarantineSlptTree(dev->SlptRootPhys, SlptLevels);
                    }
                    dev->SlptRootPhys = 0;
                }
            }
            return revokedBindings;
        }

        /// <summary>Disables DMA, IRQs, BAR mappings, and SLPT frames for <paramref name="dev"/> following strict HW-01 teardown ordering.</summary>
        /// <param name="owner">Active operational owner task control block, if still live.</param>
        /// <param name="dev">Target device descriptor.</param>
        /// <param name="quarantine">True to retain quarantine flag instead of clearing lease ownership.</param>
        /// <param name="releaseAuthority">True to also clear root DeviceCap reassignment authority.</param>
        /// <returns>True when hardware IOMMU invalidations confirmed cleanly, or false on timeout.</returns>
        private static bool ReleaseDeviceInternalLocked(TaskControlBlock* owner, DeviceDescriptor* dev, bool quarantine, bool releaseAuthority)
        {
            uint devId = dev->DomainId;
            SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
            if (quarantine || releaseAuthority)
            {
                SyncDeviceMsixStateLocked(dev, enable: false);
            }

            bool hadBindings = dev->SlptRootPhys != 0 || dev->BoundVmoCount != 0;
            bool allSynced = true;

            if (dev->ActiveIrqCount != 0)
            {
                for (uint q = 1u; q <= MaxIrqEvents && dev->ActiveIrqCount != 0; q++)
                {
                    IrqEventEntry* ev = GetIrqEventPtr(q);
                    if (ev->Active != 0 && ev->DeviceId == devId)
                    {
                        if (ev->HolderTaskId != 0)
                        {
                            TaskControlBlock* irqHolder = TaskManager.GetTaskById(ev->HolderTaskId);
                            if (irqHolder != null && ev->HolderSlotIndex < TaskManager.MaxHandlesPerTask)
                            {
                                TaskManager.ClearSlotForLinearMoveLocked(irqHolder, ev->HolderSlotIndex);
                            }
                        }
                        if (!DisableIrqEventLocked(ev))
                        {
                            allSynced = false;
                        }
                    }
                }
            }

            bool domainSynced = true;
            if (IsHardwareActive && hadBindings)
            {
                domainSynced = KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, 0UL, AgawCode, present: false);
                if (!domainSynced)
                {
                    allSynced = false;
                }
            }

            for (int i = 0; i < MaxDmaBindings; i++)
            {
                DmaBindingEntry* b = GetBindingPtr(i);
                if (b->Active != 0 && b->DeviceId == devId)
                {
                    if (!domainSynced)
                    {
                        VmoStore.MarkUnconfirmedDmaLocked(b->VmoId);
                    }
                    VmoStore.OnDmaUnboundLocked(b->VmoId);
                    b->Active = 0;
                }
            }
            dev->BoundVmoCount = 0;

            if (dev->SlptRootPhys != 0)
            {
                if (domainSynced)
                {
                    DestroySlptTree(dev->SlptRootPhys, SlptLevels);
                }
                else
                {
                    QuarantineSlptTree(dev->SlptRootPhys, SlptLevels);
                }
                dev->SlptRootPhys = 0;
                dev->SlptFrameCount = 0;
            }

            bool unmappedAnyBar = false;
            if (owner != null && owner->Pml4Physical != 0)
            {
                for (int b = 0; b < 6; b++)
                {
                    ulong mappedVirt = dev->BarMappedVirt[b];
                    ulong mappedLen = dev->BarMappedBytes[b];
                    if (mappedVirt != 0 && mappedLen != 0)
                    {
                        uint pageCount = (uint)(mappedLen >> 12);
                        for (uint p = 0; p < pageCount; p++)
                        {
                            ulong off = (ulong)p * PageTables.Page4K;
                            if (!PciConfig.DoesPageOverlapMsix(in *dev, (uint)b, off))
                            {
                                PageTables.UnmapUser4K(owner->Pml4Physical, mappedVirt + off, flushLocalTlb: true, mutationEpoch: &owner->Pml4MutationEpoch);
                                unmappedAnyBar = true;
                            }
                        }
                    }
                    dev->BarMappedVirt[b] = 0;
                    dev->BarMappedBytes[b] = 0;
                }
                if (unmappedAnyBar)
                {
                    ulong mask = KernelPlatform.AtomicReadFencedU64(&owner->ActiveCpuMask);
                    if (mask != 0)
                    {
                        KernelPlatform.ShootdownTlb(mask, 0, fullFlush: true);
                    }
                }
            }
            else
            {
                for (int b = 0; b < 6; b++)
                {
                    dev->BarMappedVirt[b] = 0;
                    dev->BarMappedBytes[b] = 0;
                }
            }

            if (!allSynced)
            {
                SyncDeviceMsixStateLocked(dev, enable: false);
                dev->PermanentlyQuarantined = 1u;
            }

            if (quarantine)
            {
                dev->Quarantined = 1u;
            }
            else
            {
                if (owner != null && dev->OwnerTaskId == owner->TaskId && dev->HolderSlotIndex < TaskManager.MaxHandlesPerTask)
                {
                    CapabilitySlot* leaseSlot = ((CapabilitySlot*)owner->HandleSlots) + dev->HolderSlotIndex;
                    if (leaseSlot->Kind == ObjectKind.DeviceCap && leaseSlot->ObjectId == devId && leaseSlot->IsDerivedGrant != 0)
                    {
                        TaskManager.ClearSlotForLinearMoveLocked(owner, dev->HolderSlotIndex);
                    }
                }
                uint nextGen = dev->ObjectGeneration + 1u;
                if (nextGen == 0u)
                {
                    nextGen = 1u;
                }
                dev->ObjectGeneration = nextGen;
                uint wasQuarantined = dev->Quarantined;
                dev->OwnerTaskId = 0;
                dev->HolderSlotIndex = 0;
                dev->Quarantined = dev->PermanentlyQuarantined;
                if (IsHardwareActive && wasQuarantined != 0 && dev->Quarantined == 0 && dev->HasRmrr != 0 && dev->RmrrSlptRootPhys != 0)
                {
                    if (!KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, 0UL, AgawCode, present: false))
                    {
                        dev->Quarantined = 1u;
                        dev->PermanentlyQuarantined = 1u;
                        allSynced = false;
                    }
                }
            }

            if (releaseAuthority)
            {
                uint nextAuthGen = dev->AuthorityGeneration + 1u;
                if (nextAuthGen == 0u)
                {
                    nextAuthGen = 1u;
                }
                dev->AuthorityGeneration = nextAuthGen;
                dev->AuthorityTaskId = 0;
                dev->AuthoritySlotIndex = 0;
            }
            return allSynced;
        }

        /// <summary>Masks the hardware MSI-X entry, clears the IRTE, flushes IEC, and deactivates <paramref name="ev"/>.</summary>
        /// <param name="ev">Active IRQ event descriptor to disable.</param>
        /// <returns>True when hardware IEC invalidation confirmed cleanly.</returns>
        private static bool DisableIrqEventLocked(IrqEventEntry* ev)
        {
            bool synced = true;
            DeviceDescriptor* dev = GetDevicePtr(ev->DeviceId);
            if (dev != null && dev->Active != 0 && IsHardwareActive)
            {
                ulong msixEntryPhys = 0UL;
                if (dev->MsixCapOffset == 0 && dev->MsiCapOffset >= 0x40 && ev->MsixVectorIndex == 0u && dev->EcamPhys != 0)
                {
                    msixEntryPhys = dev->EcamPhys | ((ulong)dev->MsiCapOffset << 48) | 1UL;
                }
                else if (dev->MsixCapOffset != 0 && dev->MsixTableBir < 6)
                {
                    ulong tableBarPhys = dev->BarBasePhys[dev->MsixTableBir];
                    msixEntryPhys = tableBarPhys != 0
                        ? (tableBarPhys + dev->MsixTableOffset + ((ulong)ev->MsixVectorIndex * 16UL))
                        : 0UL;
                }
                if (msixEntryPhys != 0UL || dev->MsixCapOffset != 0)
                {
                    synced = KernelPlatform.IommuProgramIrteAndMsix(dev->UnitIndex, ev->IrteIndex, dev->Bdf, ev->CpuVector, msixEntryPhys, enable: false);
                }
                if (!synced)
                {
                    dev->Quarantined = 1u;
                    dev->PermanentlyQuarantined = 1u;
                }
            }

            if (dev != null && dev->ActiveIrqCount > 0)
            {
                dev->ActiveIrqCount--;
            }

            uint nextGen = ev->ObjectGeneration + 1u;
            if (nextGen == 0u)
            {
                nextGen = 1u;
            }
            ev->Active = 0;
            ev->DeviceId = 0;
            ev->HolderTaskId = 0;
            ev->HolderSlotIndex = 0;
            ev->SignalPending = 0;
            ev->ObjectGeneration = nextGen;
            return synced;
        }

        /// <summary>Allocates one zeroed 4 KiB SLPT frame and increments <see cref="AllocatedFrameCount"/>.</summary>
        /// <returns>4 KiB physical frame address, or 0 on allocation failure.</returns>
        private static ulong AllocSlptFrame()
        {
            ulong phys = PhysicalAllocator.AllocZeroFrame4K();
            if (phys != 0)
            {
                AllocatedFrameCount++;
            }
            return phys;
        }

        /// <summary>Frees one 4 KiB SLPT frame and decrements <see cref="AllocatedFrameCount"/>.</summary>
        /// <param name="phys">4 KiB physical frame address.</param>
        private static void FreeSlptFrame(ulong phys)
        {
            if (phys != 0)
            {
                PhysicalAllocator.FreeFrame4K(phys);
                if (AllocatedFrameCount > 0)
                {
                    AllocatedFrameCount--;
                }
            }
        }

        /// <summary>Maps one 4 KiB physical page at <paramref name="iova"/> inside a VT-d or AMD-Vi Second-Level Page Table.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="iova">4 KiB-aligned I/O virtual address.</param>
        /// <param name="framePhys">4 KiB-aligned physical backing frame address.</param>
        /// <param name="rights">Requested DMA read/write permissions.</param>
        /// <param name="slptFrameCount">Optional per-device counter incremented when allocating intermediate SLPT frames.</param>
        /// <returns>True when the leaf entry was written successfully.</returns>
        internal static bool MapSlpt4K(ulong rootPhys, ulong iova, ulong framePhys, DmaRights rights, uint* slptFrameCount = null)
        {
            ulong curTablePhys = rootPhys;
            for (int level = SlptLevels; level > 1; level--)
            {
                int shift = 12 + ((level - 1) * 9);
                int idx = (int)((iova >> shift) & 0x1FFUL);
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong entry = table[idx];
                if (!IsSlptEntryPresent(entry))
                {
                    ulong childPhys = AllocSlptFrame();
                    if (childPhys == 0)
                    {
                        return false;
                    }
                    if (slptFrameCount != null)
                    {
                        (*slptFrameCount)++;
                    }
                    table[idx] = FormatSlptDirEntry(childPhys, level - 1);
                    KernelPlatform.FlushCacheLineIfNeeded((ulong)(table + idx), IsPageWalkCoherent);
                    curTablePhys = childPhys;
                }
                else
                {
                    curTablePhys = entry & PageTables.AddrMask;
                }
            }

            int leafIdx = (int)((iova >> 12) & 0x1FFUL);
            ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            leafTable[leafIdx] = FormatSlptLeafEntry(framePhys, rights);
            KernelPlatform.FlushCacheLineIfNeeded((ulong)(leafTable + leafIdx), IsPageWalkCoherent);
            return true;
        }

        /// <summary>Unlinks empty SLPT leaf page tables covering [<paramref name="startIova"/>, <paramref name="startIova"/> + <paramref name="pageCount"/> * 4 KiB) so the caller can flush IOTLB before freeing or quarantining them.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="startIova">4 KiB-aligned starting IOVA.</param>
        /// <param name="pageCount">Number of 4 KiB pages unbound.</param>
        /// <param name="slptFrameCount">Per-device counter of non-root SLPT frames.</param>
        /// <param name="outFrames">Output buffer receiving unlinked 4 KiB leaf table physical addresses.</param>
        /// <param name="maxFrames">Maximum number of frame addresses that fit in <paramref name="outFrames"/>.</param>
        /// <returns>Count of unlinked SLPT leaf table frames written to <paramref name="outFrames"/>.</returns>
        private static uint UnlinkEmptySlptLeafTablesInRange(
            ulong rootPhys,
            ulong startIova,
            uint pageCount,
            uint* slptFrameCount,
            ulong* outFrames,
            uint maxFrames)
        {
            if (rootPhys == 0 || pageCount == 0 || slptFrameCount == null || *slptFrameCount <= 64u || outFrames == null || maxFrames == 0u)
            {
                return 0u;
            }
            ulong endIova = startIova + ((ulong)pageCount * PageTables.Page4K);
            ulong cur = startIova & ~(PageTables.Page2M - 1UL);
            uint unlinked = 0u;
            while (cur < endIova && unlinked < maxFrames && *slptFrameCount > 64u)
            {
                ulong curTablePhys = rootPhys;
                bool foundParent = true;
                for (int level = SlptLevels; level > 2; level--)
                {
                    int shift = 12 + ((level - 1) * 9);
                    int idx = (int)((cur >> shift) & 0x1FFUL);
                    ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                    ulong entry = table[idx];
                    if (!IsSlptEntryPresent(entry))
                    {
                        foundParent = false;
                        break;
                    }
                    curTablePhys = entry & PageTables.AddrMask;
                }
                if (foundParent)
                {
                    int pdIdx = (int)((cur >> 21) & 0x1FFUL);
                    ulong* pdTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                    ulong pdEntry = pdTable[pdIdx];
                    if (IsSlptEntryPresent(pdEntry))
                    {
                        ulong leafPhys = pdEntry & PageTables.AddrMask;
                        ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(leafPhys);
                        bool empty = true;
                        for (int e = 0; e < 512; e++)
                        {
                            if (IsSlptEntryPresent(leafTable[e]))
                            {
                                empty = false;
                                break;
                            }
                        }
                        if (empty)
                        {
                            pdTable[pdIdx] = 0UL;
                            KernelPlatform.FlushCacheLineIfNeeded((ulong)(pdTable + pdIdx), IsPageWalkCoherent);
                            outFrames[unlinked++] = leafPhys;
                            if (*slptFrameCount > 0u)
                            {
                                (*slptFrameCount)--;
                            }
                        }
                    }
                }
                cur += PageTables.Page2M;
            }
            return unlinked;
        }

        /// <summary>Clears one 4 KiB leaf entry at <paramref name="iova"/> inside a device Second-Level Page Table.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="iova">4 KiB-aligned I/O virtual address to unmap.</param>
        /// <returns>True if a present leaf entry was cleared.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool UnmapSlpt4K(ulong rootPhys, ulong iova)
        {
            ulong curTablePhys = rootPhys;
            for (int level = SlptLevels; level > 1; level--)
            {
                int shift = 12 + ((level - 1) * 9);
                int idx = (int)((iova >> shift) & 0x1FFUL);
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong entry = table[idx];
                if (!IsSlptEntryPresent(entry))
                {
                    return false;
                }
                curTablePhys = entry & PageTables.AddrMask;
            }

            int leafIdx = (int)((iova >> 12) & 0x1FFUL);
            ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            if (!IsSlptEntryPresent(leafTable[leafIdx]))
            {
                return false;
            }
            leafTable[leafIdx] = 0UL;
            KernelPlatform.FlushCacheLineIfNeeded((ulong)(leafTable + leafIdx), IsPageWalkCoherent);
            return true;
        }

        /// <summary>Looks up a raw 64-bit SLPT leaf entry for <paramref name="iova"/> inside <paramref name="rootPhys"/>.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="iova">4 KiB-aligned I/O virtual address.</param>
        /// <param name="leafEntry">Receives the raw 64-bit leaf entry when present.</param>
        /// <returns>True when a present leaf entry exists at <paramref name="iova"/>.</returns>
        internal static bool TryLookupSlptLeaf(ulong rootPhys, ulong iova, out ulong leafEntry)
        {
            leafEntry = 0;
            if (rootPhys == 0)
            {
                return false;
            }
            ulong curTablePhys = rootPhys;
            for (int level = SlptLevels; level > 1; level--)
            {
                int shift = 12 + ((level - 1) * 9);
                int idx = (int)((iova >> shift) & 0x1FFUL);
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong entry = table[idx];
                if (!IsSlptEntryPresent(entry))
                {
                    return false;
                }
                curTablePhys = entry & PageTables.AddrMask;
            }
            int leafIdx = (int)((iova >> 12) & 0x1FFUL);
            ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            ulong leaf = leafTable[leafIdx];
            if (!IsSlptEntryPresent(leaf))
            {
                return false;
            }
            leafEntry = leaf;
            return true;
        }

        /// <summary>Recursively frees every 4 KiB table frame in a device SLPT hierarchy after synchronous IOTLB flush.</summary>
        /// <param name="tablePhys">Physical address of the current SLPT table.</param>
        /// <param name="level">Current table level (3 or 4 at root, 1 at leaf PT).</param>
        private static void DestroySlptTree(ulong tablePhys, int level)
        {
            if (tablePhys == 0)
            {
                return;
            }
            if (level > 1)
            {
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(tablePhys);
                for (int i = 0; i < 512; i++)
                {
                    ulong entry = table[i];
                    if (IsSlptEntryPresent(entry))
                    {
                        DestroySlptTree(entry & PageTables.AddrMask, level - 1);
                    }
                }
            }
            FreeSlptFrame(tablePhys);
        }

        /// <summary>Recursively quarantines every 4 KiB table frame in an SLPT hierarchy whose hardware invalidation timed out.</summary>
        /// <param name="tablePhys">Physical address of the current SLPT table.</param>
        /// <param name="level">Current table level (3 or 4 at root, 1 at leaf PT).</param>
        private static void QuarantineSlptTree(ulong tablePhys, int level)
        {
            if (tablePhys == 0)
            {
                return;
            }
            if (level > 1)
            {
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(tablePhys);
                for (int i = 0; i < 512; i++)
                {
                    ulong entry = table[i];
                    if (IsSlptEntryPresent(entry))
                    {
                        QuarantineSlptTree(entry & PageTables.AddrMask, level - 1);
                    }
                }
            }
            QuarantineFrameInternal(tablePhys, alreadyCountedInAllocated: true);
        }

        /// <summary>Recursively walks an active device SLPT tree, marking every table frame unique in <see cref="Audit.KernelAudit"/>.</summary>
        /// <param name="tablePhys">Physical address of the current SLPT table.</param>
        /// <param name="level">Current level (3 or 4 at root, 1 at leaf PT).</param>
        /// <param name="seenWords">Audit uniqueness bitmap words.</param>
        /// <param name="freeWords">Physical allocator free bitmap words.</param>
        /// <param name="usedWords">Active word count in the bitmaps.</param>
        /// <param name="violations">Violation counter incremented on duplicate or invalid frames.</param>
        /// <returns>Exact count of 4 KiB SLPT frames visited.</returns>
        internal static ulong WalkSlptUniqueFrames(
            ulong tablePhys,
            int level,
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            MarkSlptFrameUnique(tablePhys, seenWords, freeWords, usedWords, ref violations);
            ulong count = 1;
            if (level <= 1)
            {
                return count;
            }
            ulong* table = (ulong*)KernelPlatform.PhysToVirt(tablePhys);
            for (int i = 0; i < 512; i++)
            {
                ulong entry = table[i];
                if (IsSlptEntryPresent(entry))
                {
                    count += WalkSlptUniqueFrames(entry & PageTables.AddrMask, level - 1, seenWords, freeWords, usedWords, ref violations);
                }
            }
            return count;
        }

        /// <summary>Audits device handles, IRQ event handles, DMA bindings, and SLPT leaf mappings while holding TaskLock, VmoLock, and AllocLock.</summary>
        /// <returns>Count of integrity violations detected.</returns>
        internal static ulong AuditLocked()
        {
            ulong violations = 0;

            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev->Active == 0)
                {
                    continue;
                }
                if (dev->ObjectGeneration == 0 || dev->AuthorityGeneration == 0)
                {
                    violations++;
                }
                if (dev->AuthorityTaskId != 0)
                {
                    TaskControlBlock* auth = TaskManager.GetTaskById(dev->AuthorityTaskId);
                    if (auth == null || auth->State == TaskState.Free || dev->AuthoritySlotIndex >= TaskManager.MaxHandlesPerTask)
                    {
                        violations++;
                    }
                    else
                    {
                        CapabilitySlot* authSlot = ((CapabilitySlot*)auth->HandleSlots) + dev->AuthoritySlotIndex;
                        if (authSlot->Kind != ObjectKind.DeviceCap ||
                            authSlot->ObjectId != id ||
                            authSlot->IsDerivedGrant != 0 ||
                            authSlot->TargetGeneration != dev->AuthorityGeneration)
                        {
                            violations++;
                        }
                    }
                }
                if (dev->OwnerTaskId != 0)
                {
                    bool ownerIsRoot = dev->OwnerTaskId == dev->AuthorityTaskId && dev->HolderSlotIndex == dev->AuthoritySlotIndex;
                    if (!ownerIsRoot)
                    {
                        TaskControlBlock* owner = TaskManager.GetTaskById(dev->OwnerTaskId);
                        if (owner == null || owner->State == TaskState.Free || dev->HolderSlotIndex >= TaskManager.MaxHandlesPerTask)
                        {
                            violations++;
                        }
                        else
                        {
                            CapabilitySlot* slot = ((CapabilitySlot*)owner->HandleSlots) + dev->HolderSlotIndex;
                            if (slot->Kind != ObjectKind.DeviceCap ||
                                slot->ObjectId != id ||
                                slot->IsDerivedGrant == 0 ||
                                slot->TargetGeneration != dev->ObjectGeneration)
                            {
                                violations++;
                            }
                        }
                    }
                }
                else if (dev->SlptRootPhys != 0 || dev->BoundVmoCount != 0)
                {
                    violations++;
                }
            }

            for (int i = 0; i < MaxDmaBindings; i++)
            {
                DmaBindingEntry* b = GetBindingPtr(i);
                if (b->Active == 0)
                {
                    continue;
                }
                DeviceDescriptor* dev = GetDevicePtr(b->DeviceId);
                if (dev == null || dev->Active == 0 || dev->SlptRootPhys == 0 || !VmoStore.IsVmoActive(b->VmoId))
                {
                    violations++;
                    continue;
                }
                VmoObject* vmo = VmoStore.GetVmoPtr(b->VmoId);
                for (uint p = 0; p < b->PageCount; p++)
                {
                    ulong expectedPhys = VmoStore.GetBackingFramePhys(vmo, p);
                    if (!TryLookupSlptLeaf(dev->SlptRootPhys, b->IovaBase + ((ulong)p * PageTables.Page4K), out ulong leaf) ||
                        (leaf & PageTables.AddrMask) != expectedPhys)
                    {
                        violations++;
                    }
                }
            }

            for (uint q = 1u; q <= MaxIrqEvents; q++)
            {
                IrqEventEntry* ev = GetIrqEventPtr(q);
                if (ev->Active == 0)
                {
                    continue;
                }
                TaskControlBlock* holder = TaskManager.GetTaskById(ev->HolderTaskId);
                if (holder == null || holder->State == TaskState.Free || ev->HolderSlotIndex >= TaskManager.MaxHandlesPerTask)
                {
                    violations++;
                    continue;
                }
                CapabilitySlot* slot = ((CapabilitySlot*)holder->HandleSlots) + ev->HolderSlotIndex;
                if (slot->Kind != ObjectKind.IrqEvent || slot->ObjectId != q || slot->TargetGeneration != ev->ObjectGeneration)
                {
                    violations++;
                }
            }

            return violations;
        }

        /// <summary>Verifies that a root or derived DeviceCap handle slot is back-referenced by an active device descriptor.</summary>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <param name="taskId">Expected holding task identifier.</param>
        /// <param name="slotIndex">Expected handle slot index.</param>
        /// <param name="targetGen">Expected authority or lease generation.</param>
        /// <param name="isDerivedGrant">Zero for root authority handle, non-zero for derived lease handle.</param>
        /// <returns>True when the device descriptor matches the slot exactly.</returns>
        internal static bool IsDeviceHeldByLocked(uint deviceId, uint taskId, uint slotIndex, uint targetGen, byte isDerivedGrant)
        {
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            if (dev == null || dev->Active == 0)
            {
                return false;
            }
            if (isDerivedGrant == 0)
            {
                return dev->AuthorityTaskId == taskId &&
                    dev->AuthoritySlotIndex == slotIndex &&
                    dev->AuthorityGeneration == targetGen;
            }
            return dev->OwnerTaskId == taskId &&
                dev->HolderSlotIndex == slotIndex &&
                dev->ObjectGeneration == targetGen;
        }

        /// <summary>Verifies that an IrqEvent handle slot is back-referenced by an active IRQ event descriptor.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <param name="taskId">Expected holding task identifier.</param>
        /// <param name="slotIndex">Expected handle slot index.</param>
        /// <param name="targetGen">Expected IRQ event object generation.</param>
        /// <returns>True when the IRQ event descriptor matches the slot exactly.</returns>
        internal static bool IsIrqEventHeldByLocked(uint irqEventId, uint taskId, uint slotIndex, uint targetGen)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            return ev != null &&
                ev->Active != 0 &&
                ev->HolderTaskId == taskId &&
                ev->HolderSlotIndex == slotIndex &&
                ev->ObjectGeneration == targetGen;
        }

        /// <summary>Checks whether a 64-bit VT-d or AMD-Vi SLPT entry is present.</summary>
        /// <param name="entry">Raw 64-bit SLPT entry.</param>
        /// <returns>True when present according to the active <see cref="BackendKind"/>.</returns>
        private static bool IsSlptEntryPresent(ulong entry)
        {
            return BackendKind == IommuBackendKind.AmdVi ? ((entry & 1UL) != 0) : ((entry & 3UL) != 0);
        }

        /// <summary>Formats a non-leaf SLPT directory entry for Intel VT-d or AMD-Vi with zero illegal reserved bits.</summary>
        /// <param name="childPhys">4 KiB-aligned physical address of the child SLPT table.</param>
        /// <param name="nextLevel">Child level number (3, 2, or 1) used by AMD-Vi NextLevel bits [11:9].</param>
        /// <returns>Encoded 64-bit SLPT directory entry.</returns>
        private static ulong FormatSlptDirEntry(ulong childPhys, int nextLevel)
        {
            ulong addr = childPhys & PageTables.AddrMask;
            if (BackendKind == IommuBackendKind.AmdVi)
            {
                return addr | 1UL | ((ulong)(nextLevel & 7) << 9) | (1UL << 61) | (1UL << 62);
            }
            return addr | 0x3UL;
        }

        /// <summary>Formats a 4 KiB leaf SLPT entry for Intel VT-d (R=bit0, W=bit1) or AMD-Vi (PR=bit0, IR=bit61, IW=bit62).</summary>
        /// <param name="framePhys">4 KiB-aligned physical backing frame address.</param>
        /// <param name="rights">Requested hardware DMA read/write permissions.</param>
        /// <returns>Encoded 64-bit SLPT leaf entry.</returns>
        private static ulong FormatSlptLeafEntry(ulong framePhys, DmaRights rights)
        {
            ulong addr = framePhys & PageTables.AddrMask;
            if (BackendKind == IommuBackendKind.AmdVi)
            {
                ulong bits = 1UL;
                if ((rights & DmaRights.Read) != 0) bits |= 1UL << 61;
                if ((rights & DmaRights.Write) != 0) bits |= 1UL << 62;
                return addr | bits;
            }

            ulong vtdBits = 0UL;
            if ((rights & DmaRights.Read) != 0) vtdBits |= 1UL << 0;
            if ((rights & DmaRights.Write) != 0) vtdBits |= 1UL << 1;
            return addr | vtdBits;
        }

        /// <summary>Marks one 4 KiB SLPT physical frame in the audit uniqueness bitmap.</summary>
        /// <param name="phys">4 KiB physical frame address.</param>
        /// <param name="seenWords">Audit seen bitmap words.</param>
        /// <param name="freeWords">Free bitmap words.</param>
        /// <param name="usedWords">Active word count.</param>
        /// <param name="violations">Violation counter incremented on collision or invalid frame.</param>
        private static void MarkSlptFrameUnique(
            ulong phys,
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            if (phys == 0 || (phys & (PhysicalAllocator.Page4K - 1UL)) != 0)
            {
                violations++;
                return;
            }
            ulong frame = phys >> 12;
            if (frame < (PhysicalAllocator.MinUsablePhys >> 12) || frame >= PhysicalAllocator.MaxManagedFrames)
            {
                violations++;
                return;
            }
            int wordIdx = (int)(frame >> 6);
            if (wordIdx >= usedWords)
            {
                violations++;
                return;
            }
            ulong bit = 1UL << (int)(frame & 63UL);
            if ((freeWords[wordIdx] & bit) != 0 || (seenWords[wordIdx] & bit) != 0)
            {
                violations++;
                return;
            }
            seenWords[wordIdx] |= bit;
        }
    }
}
