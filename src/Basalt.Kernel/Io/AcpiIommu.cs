using System.Runtime.InteropServices;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Io
{
    /// <summary>Stores one validated ACPI MCFG PCIe Enhanced Configuration Access Mechanism segment window.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct McfgSegmentEntry
    {
        /// <summary>Physical base address corresponding to PCI Bus 0 of this segment group.</summary>
        internal ulong EcamBasePhys;

        /// <summary>PCI segment group number.</summary>
        internal ushort Segment;

        /// <summary>First PCI bus number decoded by this segment allocation.</summary>
        internal byte StartBus;

        /// <summary>Last inclusive PCI bus number decoded by this segment allocation.</summary>
        internal byte EndBus;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad;
    }

    /// <summary>Stores one validated Intel VT-d DMA Remapping Hardware Unit Definition (DRHD) entry from ACPI DMAR.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct DmarDrhdUnit
    {
        /// <summary>4 KB-aligned MMIO register base physical address of this VT-d unit.</summary>
        internal ulong RegisterBasePhys;

        /// <summary>PCI segment group served by this DRHD unit.</summary>
        internal ushort Segment;

        /// <summary>Raw DRHD flags byte (bit 0 indicates INCLUDE_PCI_ALL).</summary>
        internal byte Flags;

        /// <summary>Number of explicit PCI endpoint BDF device scopes recorded in <see cref="ExplicitScopeBdfs"/>.</summary>
        internal byte ScopeCount;

        /// <summary>Size encoding from VT-d 4.0+ DRHD header (0 indicates at least 4 KB).</summary>
        internal byte SizeEncoding;

        /// <summary>Number of explicit PCI sub-hierarchy bridge bus ranges recorded in <see cref="BridgeBusRanges"/>.</summary>
        internal byte BridgeRangeCount;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort Pad1;

        /// <summary>Up to 8 explicit PCI Bus/Device/Function scopes attached to this non-catch-all DRHD unit.</summary>
        internal fixed ushort ExplicitScopeBdfs[8];

        /// <summary>Up to 8 explicit PCI sub-hierarchy bridge bus ranges encoded as (subordinate &lt;&lt; 8) | secondary.</summary>
        internal fixed ushort BridgeBusRanges[8];
    }

    /// <summary>Stores one validated AMD-Vi I/O Virtualization Hardware Definition (IVHD) entry from ACPI IVRS.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct IvrsIvhdUnit
    {
        /// <summary>MMIO register base physical address of this AMD-Vi IOMMU unit.</summary>
        internal ulong IommuBasePhys;

        /// <summary>64-bit Extended Feature Register image from IVHD type 0x11 or 0x40 headers, or 0 for type 0x10.</summary>
        internal ulong EfrImage;

        /// <summary>PCI segment group served by this IVHD unit.</summary>
        internal ushort Segment;

        /// <summary>PCI DeviceID (Bus/Device/Function) of the IOMMU capability function itself.</summary>
        internal ushort DeviceId;

        /// <summary>PCI capability offset of the IOMMU capability block.</summary>
        internal ushort CapabilityOffset;

        /// <summary>IVHD info word reporting MSI message numbers and unit attributes.</summary>
        internal ushort IommuInfo;

        /// <summary>IVHD feature reporting word (EFR/attributes).</summary>
        internal uint FeatureInfo;

        /// <summary>IVHD block type (0x10, 0x11, or 0x40).</summary>
        internal byte BlockType;

        /// <summary>IVHD flags byte (bit 4 indicates IOTLB support).</summary>
        internal byte Flags;

        /// <summary>Non-zero when an IVHD All device entry or catch-all fallback applies to this segment.</summary>
        internal byte IncludeAll;

        /// <summary>Number of explicit PCI endpoint BDF scopes recorded in <see cref="ExplicitScopeBdfs"/>.</summary>
        internal byte ScopeCount;

        /// <summary>Number of explicit PCI BDF ranges recorded in <see cref="BdfRanges"/>.</summary>
        internal byte RangeCount;

        /// <summary>Explicit alignment padding.</summary>
        internal byte Pad0;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort Pad1;

        /// <summary>Up to 8 explicit PCI Bus/Device/Function scopes attached to this IVHD unit.</summary>
        internal fixed ushort ExplicitScopeBdfs[8];

        /// <summary>Up to 8 inclusive PCI Bus/Device/Function ranges packed as (endBdf &lt;&lt; 16) | startBdf.</summary>
        internal fixed uint BdfRanges[8];
    }

    /// <summary>Stores one validated Intel VT-d Reserved Memory Region Reporting (RMRR) entry from ACPI DMAR.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct DmarRmrrRegion
    {
        /// <summary>4 KB-aligned inclusive base physical address of this reserved DMA region.</summary>
        internal ulong BasePhys;

        /// <summary>Page-rounded inclusive limit physical address of this reserved DMA region.</summary>
        internal ulong LimitPhys;

        /// <summary>PCI segment group served by this RMRR entry.</summary>
        internal ushort Segment;

        /// <summary>Number of explicit PCI endpoint BDF scopes recorded in <see cref="ExplicitScopeBdfs"/>.</summary>
        internal byte ScopeCount;

        /// <summary>Number of explicit PCI sub-hierarchy bridge bus ranges recorded in <see cref="BridgeBusRanges"/>.</summary>
        internal byte BridgeRangeCount;

        /// <summary>Non-zero when an AMD-Vi IVMD type 0x20 unity block applies to all BDFs on <see cref="Segment"/>.</summary>
        internal byte IncludeAll;

        /// <summary>Non-zero when an AMD-Vi IVMD type 0x22 unity block covers <see cref="BdfRangeStart"/> through <see cref="BdfRangeEnd"/>.</summary>
        internal byte HasBdfRange;

        /// <summary>Inclusive starting BDF for an AMD-Vi IVMD type 0x22 unity range.</summary>
        internal ushort BdfRangeStart;

        /// <summary>Up to 8 explicit PCI Bus/Device/Function endpoint scopes governed by this RMRR or IVMD region.</summary>
        internal fixed ushort ExplicitScopeBdfs[8];

        /// <summary>Up to 8 explicit PCI sub-hierarchy bridge bus ranges encoded as (subordinate &lt;&lt; 8) | secondary.</summary>
        internal fixed ushort BridgeBusRanges[8];

        /// <summary>Inclusive ending BDF for an AMD-Vi IVMD type 0x22 unity range.</summary>
        internal ushort BdfRangeEnd;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort Pad0;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad1;
    }

    /// <summary>Fixed static backing store for up to 16 <see cref="DmarRmrrRegion"/> records.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct DmarRmrrStorage
    {
        /// <summary>Raw byte storage for DMAR RMRR regions.</summary>
        internal fixed byte Bytes[16 * 64];
    }

    /// <summary>Fixed static backing store for up to 4 <see cref="McfgSegmentEntry"/> records.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct McfgStorage
    {
        /// <summary>Raw byte storage for MCFG segments.</summary>
        internal fixed byte Bytes[4 * 32];
    }

    /// <summary>Fixed static backing store for up to 16 <see cref="DmarDrhdUnit"/> records.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct DmarDrhdStorage
    {
        /// <summary>Raw byte storage for DMAR DRHD units.</summary>
        internal fixed byte Bytes[16 * 96];
    }

    /// <summary>Fixed static backing store for up to 8 <see cref="IvrsIvhdUnit"/> records.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct IvrsIvhdStorage
    {
        /// <summary>Raw byte storage for IVRS IVHD units.</summary>
        internal fixed byte Bytes[8 * 128];
    }

    /// <summary>Stores one validated ARM SMMUv3 hardware node decoded from ACPI IORT.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct IortSmmuV3Unit
    {
        /// <summary>4 KB-aligned MMIO register base physical address of this SMMUv3 unit.</summary>
        internal ulong BasePhys;

        /// <summary>Byte offset of this SMMUv3 node inside the ACPI IORT table used to match PCI Root Complex ID mappings.</summary>
        internal uint NodeOffset;

        /// <summary>Raw IORT SMMUv3 flags word (bit 0 indicates hardware page-table walk coherency).</summary>
        internal uint Flags;

        /// <summary>GIC SPI interrupt identifier for the SMMUv3 event queue, or 0 if MSI-only.</summary>
        internal uint EventGsiv;

        /// <summary>GIC SPI interrupt identifier for the SMMUv3 PRI queue, or 0 if unsupported.</summary>
        internal uint PriGsiv;

        /// <summary>GIC SPI interrupt identifier for SMMUv3 global errors, or 0 if unsupported.</summary>
        internal uint GerrGsiv;

        /// <summary>GIC SPI interrupt identifier for SMMUv3 CMDQ sync completion, or 0 if polling.</summary>
        internal uint SyncGsiv;

        /// <summary>Resolved target GICv3 ITS identifier mapped downstream of this SMMUv3, or 0xFFFFFFFF when absent.</summary>
        internal uint TargetItsId;

        /// <summary>Input StreamID base for the SMMUv3-to-ITS translation mapping.</summary>
        internal uint ItsInputBase;

        /// <summary>Inclusive count-minus-one of IDs covered by the SMMUv3-to-ITS mapping.</summary>
        internal uint ItsIdCount;

        /// <summary>Output ITS DeviceID base for the SMMUv3-to-ITS translation mapping.</summary>
        internal uint ItsOutputBase;

        /// <summary>Raw flags word of the SMMUv3-to-ITS ID mapping (bit 0 indicates single-ID mapping).</summary>
        internal uint ItsMappingFlags;
    }

    /// <summary>Stores one validated PCI Root Complex ID mapping entry from ACPI IORT.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct IortPciMapping
    {
        /// <summary>Starting PCI requester identifier (BDF) covered by this mapping.</summary>
        internal uint InputBase;

        /// <summary>Number of requester identifiers in this mapping minus one (IORT specification encoding).</summary>
        internal uint IdCount;

        /// <summary>Starting output StreamID or ITS DeviceID produced by this mapping.</summary>
        internal uint OutputBase;

        /// <summary>Byte offset of the target IORT node referenced by this mapping.</summary>
        internal uint OutputReference;

        /// <summary>Raw IORT ID mapping flags (bit 0 indicates single output ID mapping).</summary>
        internal uint Flags;

        /// <summary>PCI segment group number from the owning PCI Root Complex node.</summary>
        internal ushort Segment;

        /// <summary>Resolved target node kind (1 = SMMUv3 unit, 2 = direct ITS Group).</summary>
        internal byte TargetKind;

        /// <summary>Zero-based index into parsed SMMUv3 units when <see cref="TargetKind"/> is 1.</summary>
        internal byte TargetIndex;

        /// <summary>Direct GICv3 ITS identifier when <see cref="TargetKind"/> is 2, or 0xFFFFFFFF otherwise.</summary>
        internal uint DirectItsId;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad0;
    }

    /// <summary>Fixed static backing store for up to 8 <see cref="IortSmmuV3Unit"/> records.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct IortSmmuV3Storage
    {
        /// <summary>Raw byte storage for IORT SMMUv3 units.</summary>
        internal fixed byte Bytes[8 * 64];
    }

    /// <summary>Fixed static backing store for up to 32 <see cref="IortPciMapping"/> records.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct IortPciMappingStorage
    {
        /// <summary>Raw byte storage for IORT PCI Root Complex ID mappings.</summary>
        internal fixed byte Bytes[32 * 32];
    }

    /// <summary>Dual-target parser for static ACPI MCFG (PCIe ECAM), DMAR (Intel VT-d), IVRS (AMD-Vi), and IORT (ARM SMMUv3) hardware tables.</summary>
    internal static unsafe class AcpiIommu
    {
        /// <summary>Maximum PCIe ECAM segment windows retained from ACPI MCFG.</summary>
        internal const int MaxMcfgSegments = 4;

        /// <summary>Maximum Intel VT-d DRHD units retained from ACPI DMAR.</summary>
        internal const int MaxDrhdUnits = 16;

        /// <summary>Maximum Intel VT-d RMRR regions retained from ACPI DMAR.</summary>
        internal const int MaxRmrrRegions = 16;

        /// <summary>Maximum AMD-Vi IVHD units retained from ACPI IVRS.</summary>
        internal const int MaxIvhdUnits = 8;

        /// <summary>Maximum ARM SMMUv3 hardware units retained from ACPI IORT.</summary>
        internal const int MaxSmmuV3Units = 8;

        /// <summary>Maximum PCI Root Complex ID mappings retained from ACPI IORT.</summary>
        internal const int MaxIortPciMappings = 32;

        /// <summary>ACPI MCFG 4-byte signature ("MCFG").</summary>
        internal const uint McfgSignature = 0x4746434Du;

        /// <summary>ACPI DMAR 4-byte signature ("DMAR").</summary>
        internal const uint DmarSignature = 0x52414D44u;

        /// <summary>ACPI IVRS 4-byte signature ("IVRS").</summary>
        internal const uint IvrsSignature = 0x53525649u;

        /// <summary>ACPI IORT 4-byte signature ("IORT").</summary>
        internal const uint IortSignature = 0x54524F49u;

        /// <summary>IORT SMMUv3 flags bit 0 indicating hardware cache-coherent page-table walks (COHACC).</summary>
        internal const uint IortSmmuFlagCoherent = 1u << 0;

        /// <summary>IORT ID mapping flags bit 0 indicating a single-ID output mapping.</summary>
        internal const uint IortMapFlagSingle = 1u << 0;

        /// <summary>DMAR Flags bit 0 indicating platform interrupt remapping support.</summary>
        internal const byte DmarFlagIntrRemap = 1 << 0;

        /// <summary>DMAR Flags bit 1 indicating platform x2APIC opt-out.</summary>
        internal const byte DmarFlagX2ApicOptOut = 1 << 1;

        /// <summary>DRHD Flags bit 0 indicating INCLUDE_PCI_ALL catch-all scope.</summary>
        internal const byte DrhdFlagIncludePciAll = 1 << 0;

        /// <summary>True when a valid checksum-verified ACPI MCFG table with at least one segment was parsed.</summary>
        internal static bool McfgFound;

        /// <summary>Number of validated PCIe ECAM segment entries in <see cref="_mcfgPhys"/>.</summary>
        internal static uint McfgSegmentCount;

        /// <summary>True when a valid checksum-verified ACPI DMAR table was parsed.</summary>
        internal static bool DmarFound;

        /// <summary>Host physical address width in bits decoded from DMAR (HostAddressWidth + 1).</summary>
        internal static byte DmarHostAddressWidth;

        /// <summary>Raw DMAR table flags byte.</summary>
        internal static byte DmarFlags;

        /// <summary>True when DMAR explicitly advertises platform Interrupt Remapping support.</summary>
        internal static bool DmarIntrRemapSupported;

        /// <summary>Number of validated Intel VT-d DRHD units in <see cref="_drhdPhys"/>.</summary>
        internal static uint DrhdCount;

        /// <summary>Number of RMRR structures observed inside DMAR for diagnostic telemetry.</summary>
        internal static uint DmarRmrrCount;

        /// <summary>Number of validated RMRR regions retained in <see cref="_rmrrPhys"/>.</summary>
        internal static uint RmrrRegionCount;

        /// <summary>True when a valid checksum-verified ACPI IVRS table was parsed.</summary>
        internal static bool IvrsFound;

        /// <summary>Raw IVRS IVinfo field reporting physical and virtual address sizes and EFR support.</summary>
        internal static uint IvrsIvInfo;

        /// <summary>Number of validated AMD-Vi IVHD units in <see cref="_ivhdPhys"/>.</summary>
        internal static uint IvhdCount;

        /// <summary>True when a valid checksum-verified ACPI IORT table was parsed.</summary>
        internal static bool IortFound;

        /// <summary>Number of validated ARM SMMUv3 units in <see cref="_smmuV3Phys"/>.</summary>
        internal static uint SmmuV3Count;

        /// <summary>Number of validated IORT PCI Root Complex ID mappings in <see cref="_iortPciMappingsPhys"/>.</summary>
        internal static uint IortPciMappingCount;

        /// <summary>True when MCFG parsing failed to grow dynamic segment storage and dropped entries.</summary>
        internal static bool McfgOverflowed;

        /// <summary>True when DMAR DRHD parsing failed to grow dynamic unit storage and dropped entries.</summary>
        internal static bool DrhdOverflowed;

        /// <summary>True when DMAR RMRR, IVRS IVMD, or synthetic RMRR insertion failed to grow dynamic region storage.</summary>
        internal static bool RmrrOverflowed;

        /// <summary>True when IVRS IVHD parsing failed to grow dynamic unit storage and dropped entries.</summary>
        internal static bool IvhdOverflowed;

        /// <summary>True when IORT SMMUv3 parsing failed to grow dynamic unit storage and dropped entries.</summary>
        internal static bool SmmuV3Overflowed;

        /// <summary>True when IORT PCI mapping parsing failed to grow dynamic mapping storage and dropped entries.</summary>
        internal static bool IortPciMappingOverflowed;

        /// <summary>Gets whether any ACPI IOMMU table overflowed dynamic arena allocation and must fail closed.</summary>
        internal static bool AnyOverflowed =>
            McfgOverflowed || DrhdOverflowed || RmrrOverflowed || IvhdOverflowed || SmmuV3Overflowed || IortPciMappingOverflowed;

        /// <summary>PhysicalAllocator epoch for which dynamic ACPI IOMMU buffers were carved.</summary>
        private static ulong _arenaEpoch;

        /// <summary>Dynamic physical backing buffer for parsed MCFG segments.</summary>
        private static ulong _mcfgPhys;

        /// <summary>Allocated element capacity of <see cref="_mcfgPhys"/>.</summary>
        private static uint _mcfgCap;

        /// <summary>Dynamic physical backing buffer for parsed DMAR DRHD units.</summary>
        private static ulong _drhdPhys;

        /// <summary>Allocated element capacity of <see cref="_drhdPhys"/>.</summary>
        private static uint _drhdCap;

        /// <summary>Dynamic physical backing buffer for parsed DMAR RMRR and IVRS IVMD regions.</summary>
        private static ulong _rmrrPhys;

        /// <summary>Allocated element capacity of <see cref="_rmrrPhys"/>.</summary>
        private static uint _rmrrCap;

        /// <summary>Dynamic physical backing buffer for parsed IVRS IVHD units.</summary>
        private static ulong _ivhdPhys;

        /// <summary>Allocated element capacity of <see cref="_ivhdPhys"/>.</summary>
        private static uint _ivhdCap;

        /// <summary>Dynamic physical backing buffer for parsed IORT SMMUv3 units.</summary>
        private static ulong _smmuV3Phys;

        /// <summary>Allocated element capacity of <see cref="_smmuV3Phys"/>.</summary>
        private static uint _smmuV3Cap;

        /// <summary>Dynamic physical backing buffer for parsed IORT PCI Root Complex ID mappings.</summary>
        private static ulong _iortPciMappingsPhys;

        /// <summary>Allocated element capacity of <see cref="_iortPciMappingsPhys"/>.</summary>
        private static uint _iortPciMappingsCap;

        /// <summary>Discards cached dynamic buffer pointers whenever <see cref="Memory.PhysicalAllocator.InitEpoch"/> advances.</summary>
        private static void SyncArenaEpoch()
        {
            ulong epoch = Memory.PhysicalAllocator.InitEpoch;
            if (_arenaEpoch != epoch)
            {
                _arenaEpoch = epoch;
                _mcfgPhys = 0UL;
                _mcfgCap = 0u;
                _drhdPhys = 0UL;
                _drhdCap = 0u;
                _rmrrPhys = 0UL;
                _rmrrCap = 0u;
                _ivhdPhys = 0UL;
                _ivhdCap = 0u;
                _smmuV3Phys = 0UL;
                _smmuV3Cap = 0u;
                _iortPciMappingsPhys = 0UL;
                _iortPciMappingsCap = 0u;
            }
        }

        /// <summary>Ensures a dynamic ACPI table buffer holds at least <paramref name="neededCount"/> elements, growing geometrically via <see cref="Memory.PhysicalAllocator.CarvePermanentArenaBytes"/>.</summary>
        /// <param name="bufPhys">Dynamic physical buffer address updated on growth.</param>
        /// <param name="bufCap">Current element capacity updated on growth.</param>
        /// <param name="existingCount">Number of live elements to copy when growing.</param>
        /// <param name="neededCount">Total elements required.</param>
        /// <param name="elemSize">Byte size of one element struct.</param>
        /// <param name="overflowFlag">Fail-closed overflow flag set when permanent arena carving fails.</param>
        /// <returns>True when the buffer can hold <paramref name="neededCount"/> elements.</returns>
        private static bool EnsureDynamicCapacity(
            ref ulong bufPhys,
            ref uint bufCap,
            uint existingCount,
            uint neededCount,
            ulong elemSize,
            ref bool overflowFlag)
        {
            SyncArenaEpoch();
            if (neededCount == 0u)
            {
                return true;
            }
            if (bufPhys != 0UL && neededCount <= bufCap)
            {
                return true;
            }
            if (Memory.PhysicalAllocator.FreeBitmapPhys == 0UL)
            {
                overflowFlag = true;
                return false;
            }
            ulong newCap = neededCount;
            if (bufCap != 0u && ((ulong)bufCap * 2UL) > newCap)
            {
                newCap = (ulong)bufCap * 2UL;
            }
            ulong newPhys = Memory.PhysicalAllocator.CarvePermanentArenaBytes(newCap * elemSize);
            if (newPhys == 0UL)
            {
                overflowFlag = true;
                return false;
            }
            if (existingCount > 0u && bufPhys != 0UL)
            {
                byte* src = (byte*)Memory.PhysicalAllocator.PhysToVirt(bufPhys);
                byte* dst = (byte*)Memory.PhysicalAllocator.PhysToVirt(newPhys);
                ulong copyBytes = (ulong)existingCount * elemSize;
                for (ulong i = 0UL; i < copyBytes; i++)
                {
                    dst[i] = src[i];
                }
            }
            bufPhys = newPhys;
            bufCap = (uint)newCap;
            return true;
        }

        /// <summary>Resets all parsed ACPI MCFG, DMAR, IVRS, and IORT state to empty defaults.</summary>
        internal static void Reset()
        {
            SyncArenaEpoch();
            McfgFound = false;
            McfgSegmentCount = 0;
            DmarFound = false;
            DmarHostAddressWidth = 0;
            DmarFlags = 0;
            DmarIntrRemapSupported = false;
            DrhdCount = 0;
            DmarRmrrCount = 0;
            RmrrRegionCount = 0;
            IvrsFound = false;
            IvrsIvInfo = 0;
            IvhdCount = 0;
            IortFound = false;
            SmmuV3Count = 0;
            IortPciMappingCount = 0;
            McfgOverflowed = false;
            DrhdOverflowed = false;
            RmrrOverflowed = false;
            IvhdOverflowed = false;
            SmmuV3Overflowed = false;
            IortPciMappingOverflowed = false;
        }

        /// <summary>Returns a pointer to the parsed MCFG segment entry at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based segment index below <see cref="McfgSegmentCount"/>.</param>
        /// <returns>Pointer to the <see cref="McfgSegmentEntry"/> record, or null if unavailable.</returns>
        internal static McfgSegmentEntry* GetMcfgSegment(uint index)
        {
            if (_mcfgPhys == 0UL || index >= _mcfgCap)
            {
                return null;
            }
            return ((McfgSegmentEntry*)Memory.PhysicalAllocator.PhysToVirt(_mcfgPhys)) + index;
        }

        /// <summary>Returns a pointer to the parsed DMAR DRHD unit at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based unit index below <see cref="DrhdCount"/>.</param>
        /// <returns>Pointer to the <see cref="DmarDrhdUnit"/> record, or null if unavailable.</returns>
        internal static DmarDrhdUnit* GetDrhdUnit(uint index)
        {
            if (_drhdPhys == 0UL || index >= _drhdCap)
            {
                return null;
            }
            return ((DmarDrhdUnit*)Memory.PhysicalAllocator.PhysToVirt(_drhdPhys)) + index;
        }

        /// <summary>Returns a pointer to the parsed DMAR RMRR region at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based region index below <see cref="RmrrRegionCount"/>.</param>
        /// <returns>Pointer to the <see cref="DmarRmrrRegion"/> record, or null if unavailable.</returns>
        internal static DmarRmrrRegion* GetRmrrRegion(uint index)
        {
            if (_rmrrPhys == 0UL || index >= _rmrrCap)
            {
                return null;
            }
            return ((DmarRmrrRegion*)Memory.PhysicalAllocator.PhysToVirt(_rmrrPhys)) + index;
        }

        /// <summary>Checks whether <paramref name="region"/> governs PCI endpoint <paramref name="bdf"/> on <paramref name="segment"/>.</summary>
        /// <param name="region">Validated RMRR region descriptor.</param>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier.</param>
        /// <returns>True when the RMRR scope matches <paramref name="bdf"/>.</returns>
        internal static bool DoesRmrrApplyToBdf(DmarRmrrRegion* region, ushort segment, ushort bdf)
        {
            if (region == null || region->Segment != segment)
            {
                return false;
            }
            if (region->IncludeAll != 0)
            {
                return true;
            }
            if (region->HasBdfRange != 0 && bdf >= region->BdfRangeStart && bdf <= region->BdfRangeEnd)
            {
                return true;
            }
            for (byte s = 0; s < region->ScopeCount; s++)
            {
                if (region->ExplicitScopeBdfs[s] == bdf)
                {
                    return true;
                }
            }
            byte devBus = (byte)(bdf >> 8);
            for (byte b = 0; b < region->BridgeRangeCount; b++)
            {
                ushort range = region->BridgeBusRanges[b];
                byte secBus = (byte)(range & 0xFFu);
                byte subBus = (byte)(range >> 8);
                if (devBus >= secBus && devBus <= subBus)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Reports whether any validated DMAR RMRR region applies to PCI endpoint <paramref name="bdf"/> on <paramref name="segment"/>.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier.</param>
        /// <returns>True when at least one RMRR region covers this endpoint.</returns>
        internal static bool HasRmrrForBdf(ushort segment, ushort bdf)
        {
            for (uint i = 0; i < RmrrRegionCount; i++)
            {
                if (DoesRmrrApplyToBdf(GetRmrrRegion(i), segment, bdf))
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Reports whether the half-open IOVA range [<paramref name="iovaStart"/>, <paramref name="iovaEndExclusive"/>) overlaps any RMRR region for <paramref name="bdf"/>.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier.</param>
        /// <param name="iovaStart">4 KB-aligned inclusive start IOVA.</param>
        /// <param name="iovaEndExclusive">4 KB-aligned exclusive end IOVA.</param>
        /// <returns>True when any matching RMRR region overlaps the requested IOVA range.</returns>
        internal static bool DoesIovaOverlapRmrr(ushort segment, ushort bdf, ulong iovaStart, ulong iovaEndExclusive)
        {
            for (uint i = 0; i < RmrrRegionCount; i++)
            {
                DmarRmrrRegion* region = GetRmrrRegion(i);
                if (!DoesRmrrApplyToBdf(region, segment, bdf))
                {
                    continue;
                }
                if (iovaStart <= region->LimitPhys && region->BasePhys < iovaEndExclusive)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Returns a pointer to the parsed IVRS IVHD unit at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based unit index below <see cref="IvhdCount"/>.</param>
        /// <returns>Pointer to the <see cref="IvrsIvhdUnit"/> record, or null if unavailable.</returns>
        internal static IvrsIvhdUnit* GetIvhdUnit(uint index)
        {
            if (_ivhdPhys == 0UL || index >= _ivhdCap)
            {
                return null;
            }
            return ((IvrsIvhdUnit*)Memory.PhysicalAllocator.PhysToVirt(_ivhdPhys)) + index;
        }

        /// <summary>Returns a pointer to the parsed IORT SMMUv3 unit at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based unit index below <see cref="SmmuV3Count"/>.</param>
        /// <returns>Pointer to the <see cref="IortSmmuV3Unit"/> record, or null if unavailable.</returns>
        internal static IortSmmuV3Unit* GetSmmuV3Unit(uint index)
        {
            if (_smmuV3Phys == 0UL || index >= _smmuV3Cap)
            {
                return null;
            }
            return ((IortSmmuV3Unit*)Memory.PhysicalAllocator.PhysToVirt(_smmuV3Phys)) + index;
        }

        /// <summary>Returns a pointer to the parsed IORT PCI Root Complex mapping at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based mapping index below <see cref="IortPciMappingCount"/>.</param>
        /// <returns>Pointer to the <see cref="IortPciMapping"/> record, or null if unavailable.</returns>
        internal static IortPciMapping* GetIortPciMapping(uint index)
        {
            if (_iortPciMappingsPhys == 0UL || index >= _iortPciMappingsCap)
            {
                return null;
            }
            return ((IortPciMapping*)Memory.PhysicalAllocator.PhysToVirt(_iortPciMappingsPhys)) + index;
        }

        /// <summary>Matches a PCI segment and BDF through ACPI IORT to its owning ARM SMMUv3 unit, StreamID, and downstream ITS DeviceID.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="unitIndex">Receives the zero-based SMMUv3 unit index.</param>
        /// <param name="streamId">Receives the translated SMMUv3 StreamID.</param>
        /// <param name="itsDeviceId">Receives the translated downstream GICv3 ITS DeviceID (or <paramref name="streamId"/> if unmapped).</param>
        /// <returns>True when an ACPI IORT PCI Root Complex mapping routes <paramref name="bdf"/> to a valid SMMUv3 unit.</returns>
        internal static bool TryMatchSmmuV3Unit(ushort segment, ushort bdf, out byte unitIndex, out uint streamId, out uint itsDeviceId)
        {
            unitIndex = 0;
            streamId = 0;
            itsDeviceId = 0;
            uint rid = bdf;
            for (uint i = 0; i < IortPciMappingCount; i++)
            {
                IortPciMapping* map = GetIortPciMapping(i);
                if (map->Segment != segment || map->TargetKind != 1 || map->TargetIndex >= SmmuV3Count)
                {
                    continue;
                }
                bool matches;
                uint outId;
                if ((map->Flags & IortMapFlagSingle) != 0u)
                {
                    matches = true;
                    outId = map->OutputBase;
                }
                else
                {
                    ulong endId = (ulong)map->InputBase + (ulong)map->IdCount;
                    matches = rid >= map->InputBase && rid <= endId;
                    outId = map->OutputBase + (rid - map->InputBase);
                }
                if (!matches)
                {
                    continue;
                }
                unitIndex = map->TargetIndex;
                streamId = outId;
                itsDeviceId = outId;
                IortSmmuV3Unit* unit = GetSmmuV3Unit(unitIndex);
                if (unit->TargetItsId != 0xFFFF_FFFFu)
                {
                    if ((unit->ItsMappingFlags & IortMapFlagSingle) != 0u)
                    {
                        itsDeviceId = unit->ItsOutputBase;
                    }
                    else
                    {
                        ulong itsEnd = (ulong)unit->ItsInputBase + (ulong)unit->ItsIdCount;
                        if (streamId >= unit->ItsInputBase && streamId <= itsEnd)
                        {
                            itsDeviceId = unit->ItsOutputBase + (streamId - unit->ItsInputBase);
                        }
                    }
                }
                return true;
            }
            return false;
        }

        /// <summary>Resolves the downstream GICv3 ITS DeviceID for PCI endpoint <paramref name="bdf"/> on <paramref name="segment"/> via IORT (through SMMUv3 or direct ITS).</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="itsDeviceId">Receives the resolved ITS DeviceID.</param>
        /// <returns>True when an ACPI IORT path to a GICv3 ITS exists.</returns>
        internal static bool TryResolvePciToItsDeviceId(ushort segment, ushort bdf, out uint itsDeviceId)
        {
            if (TryMatchSmmuV3Unit(segment, bdf, out _, out _, out itsDeviceId))
            {
                return true;
            }
            uint rid = bdf;
            for (uint i = 0; i < IortPciMappingCount; i++)
            {
                IortPciMapping* map = GetIortPciMapping(i);
                if (map->Segment != segment || map->TargetKind != 2)
                {
                    continue;
                }
                if ((map->Flags & IortMapFlagSingle) != 0u)
                {
                    itsDeviceId = map->OutputBase;
                    return true;
                }
                ulong endId = (ulong)map->InputBase + (ulong)map->IdCount;
                if (rid >= map->InputBase && rid <= endId)
                {
                    itsDeviceId = map->OutputBase + (rid - map->InputBase);
                    return true;
                }
            }
            itsDeviceId = bdf;
            return false;
        }

        /// <summary>Registers a synthetic RMRR unity-mapped region (for example Intel IGD stolen memory when BIOS omits a DMAR RMRR).</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier governed by the region.</param>
        /// <param name="basePhys">Inclusive physical base address.</param>
        /// <param name="limitPhys">Inclusive physical limit address.</param>
        /// <returns>True when the region was recorded dynamically.</returns>
        internal static bool TryRegisterSyntheticRmrr(ushort segment, ushort bdf, ulong basePhys, ulong limitPhys)
        {
            if (basePhys > limitPhys)
            {
                return false;
            }
            if (!EnsureDynamicCapacity(ref _rmrrPhys, ref _rmrrCap, RmrrRegionCount, RmrrRegionCount + 1u, (ulong)sizeof(DmarRmrrRegion), ref RmrrOverflowed))
            {
                return false;
            }
            DmarRmrrRegion* region = GetRmrrRegion(RmrrRegionCount++);
            *region = default;
            region->BasePhys = basePhys & ~0xFFFUL;
            region->LimitPhys = limitPhys | 0xFFFUL;
            region->Segment = segment;
            region->ExplicitScopeBdfs[0] = bdf;
            region->ScopeCount = 1;
            return true;
        }

        /// <summary>Resets parsed state and scans only ACPI MCFG from <paramref name="rsdpPhys"/> so callers can map ECAM uncacheable before parsing DMAR, IVRS, or IORT.</summary>
        /// <param name="rsdpPhys">Physical address of the verified ACPI RSDP.</param>
        /// <returns>True when RSDP and root SDT checksums were valid and scanned successfully.</returns>
        internal static bool ParseMcfgFromRsdp(ulong rsdpPhys)
        {
            Reset();
            if (!AcpiSdt.TryResolveRootSdt(rsdpPhys, out byte* entriesPtr, out uint entryCount, out bool is64Bit))
            {
                return false;
            }
            for (uint i = 0; i < entryCount; i++)
            {
                ulong tablePhys = is64Bit ? ((ulong*)entriesPtr)[i] : (ulong)((uint*)entriesPtr)[i];
                if (tablePhys == 0)
                {
                    continue;
                }
                AcpiSdtHeader* header = (AcpiSdtHeader*)KernelPlatform.PhysToVirt(tablePhys);
                if (header->Length >= 36u && header->Signature == McfgSignature && !McfgFound)
                {
                    ParseMcfgTable((byte*)header, header->Length);
                }
            }
            return true;
        }

        /// <summary>Scans ACPI DMAR, IVRS, and IORT tables from <paramref name="rsdpPhys"/> after ECAM windows have been mapped uncacheable.</summary>
        /// <param name="rsdpPhys">Physical address of the verified ACPI RSDP.</param>
        /// <returns>True when RSDP and root SDT checksums were valid and scanned successfully.</returns>
        internal static bool ParseIommuTablesFromRsdp(ulong rsdpPhys)
        {
            if (!AcpiSdt.TryResolveRootSdt(rsdpPhys, out byte* entriesPtr, out uint entryCount, out bool is64Bit))
            {
                return false;
            }
            for (uint i = 0; i < entryCount; i++)
            {
                ulong tablePhys = is64Bit ? ((ulong*)entriesPtr)[i] : (ulong)((uint*)entriesPtr)[i];
                if (tablePhys == 0)
                {
                    continue;
                }
                AcpiSdtHeader* header = (AcpiSdtHeader*)KernelPlatform.PhysToVirt(tablePhys);
                if (header->Length < 36u)
                {
                    continue;
                }
                if (header->Signature == DmarSignature && !DmarFound)
                {
                    ParseDmarTable((byte*)header, header->Length);
                }
                else if (header->Signature == IvrsSignature && !IvrsFound)
                {
                    ParseIvrsTable((byte*)header, header->Length);
                }
                else if (header->Signature == IortSignature && !IortFound)
                {
                    ParseIortTable((byte*)header, header->Length);
                }
            }
            return true;
        }

        /// <summary>Parses MCFG, DMAR, and IVRS tables from the ACPI 2.0+ RSDP and XSDT via <see cref="KernelPlatform.PhysToVirt"/>.</summary>
        /// <param name="rsdpPhys">Physical address of the verified ACPI 2.0+ RSDP.</param>
        /// <returns>True when RSDP and XSDT checksums were valid and scanned successfully.</returns>
        internal static bool ParseFromRsdp(ulong rsdpPhys)
        {
            if (!ParseMcfgFromRsdp(rsdpPhys))
            {
                return false;
            }
            return ParseIommuTablesFromRsdp(rsdpPhys);
        }

        /// <summary>Resolves the physical ECAM configuration address for a PCIe segment, bus, device, function, and register offset.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bus">PCI bus number (0..255).</param>
        /// <param name="dev">PCI device number (0..31).</param>
        /// <param name="func">PCI function number (0..7).</param>
        /// <param name="regOffset">Byte offset inside the 4 KB extended configuration space.</param>
        /// <param name="ecamPhys">Receives the resolved physical MMIO address on success.</param>
        /// <returns>True when a matching MCFG segment covers the requested PCIe address.</returns>
        internal static bool TryResolveEcamAddress(
            ushort segment,
            byte bus,
            byte dev,
            byte func,
            uint regOffset,
            out ulong ecamPhys)
        {
            ecamPhys = 0;
            if (dev >= 32 || func >= 8 || regOffset >= 4096u)
            {
                return false;
            }

            for (uint i = 0; i < McfgSegmentCount; i++)
            {
                McfgSegmentEntry* seg = GetMcfgSegment(i);
                if (seg->Segment == segment && bus >= seg->StartBus && bus <= seg->EndBus)
                {
                    ecamPhys = seg->EcamBasePhys
                        + ((ulong)bus << 20)
                        + ((ulong)dev << 15)
                        + ((ulong)func << 12)
                        + regOffset;
                    return true;
                }
            }
            return false;
        }

        /// <summary>Matches a PCI segment and BDF to its owning Intel VT-d DRHD unit, checking explicit device scopes before INCLUDE_PCI_ALL.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier.</param>
        /// <param name="unitIndex">Receives the matching zero-based DRHD unit index.</param>
        /// <returns>True if a DRHD unit governs <paramref name="bdf"/>.</returns>
        internal static bool TryMatchDrhdUnit(ushort segment, ushort bdf, out byte unitIndex)
        {
            unitIndex = 0;
            byte devBus = (byte)(bdf >> 8);
            for (uint i = 0; i < DrhdCount; i++)
            {
                DmarDrhdUnit* unit = GetDrhdUnit(i);
                if (unit->Segment != segment || (unit->Flags & DrhdFlagIncludePciAll) != 0)
                {
                    continue;
                }
                for (byte s = 0; s < unit->ScopeCount; s++)
                {
                    if (unit->ExplicitScopeBdfs[s] == bdf)
                    {
                        unitIndex = (byte)i;
                        return true;
                    }
                }
                for (byte b = 0; b < unit->BridgeRangeCount; b++)
                {
                    ushort range = unit->BridgeBusRanges[b];
                    byte secBus = (byte)(range & 0xFFu);
                    byte subBus = (byte)(range >> 8);
                    if (devBus >= secBus && devBus <= subBus)
                    {
                        unitIndex = (byte)i;
                        return true;
                    }
                }
            }

            for (uint i = 0; i < DrhdCount; i++)
            {
                DmarDrhdUnit* unit = GetDrhdUnit(i);
                if (unit->Segment == segment && (unit->Flags & DrhdFlagIncludePciAll) != 0)
                {
                    unitIndex = (byte)i;
                    return true;
                }
            }

            return false;
        }

        /// <summary>Matches a PCI segment and BDF to its owning AMD-Vi IVHD unit, checking explicit scopes and ranges before catch-all entries.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier.</param>
        /// <param name="unitIndex">Receives the matching zero-based IVHD unit index.</param>
        /// <returns>True if an IVHD unit governs <paramref name="bdf"/>.</returns>
        internal static bool TryMatchIvhdUnit(ushort segment, ushort bdf, out byte unitIndex)
        {
            unitIndex = 0;
            for (uint i = 0; i < IvhdCount; i++)
            {
                IvrsIvhdUnit* unit = GetIvhdUnit(i);
                if (unit->Segment != segment)
                {
                    continue;
                }
                for (byte s = 0; s < unit->ScopeCount; s++)
                {
                    if (unit->ExplicitScopeBdfs[s] == bdf)
                    {
                        unitIndex = (byte)i;
                        return true;
                    }
                }
                for (byte r = 0; r < unit->RangeCount; r++)
                {
                    uint range = unit->BdfRanges[r];
                    ushort startBdf = (ushort)(range & 0xFFFFu);
                    ushort endBdf = (ushort)(range >> 16);
                    if (bdf >= startBdf && bdf <= endBdf)
                    {
                        unitIndex = (byte)i;
                        return true;
                    }
                }
            }

            for (uint i = 0; i < IvhdCount; i++)
            {
                IvrsIvhdUnit* unit = GetIvhdUnit(i);
                if (unit->Segment == segment && unit->IncludeAll != 0)
                {
                    unitIndex = (byte)i;
                    return true;
                }
            }

            for (uint i = 0; i < IvhdCount; i++)
            {
                IvrsIvhdUnit* unit = GetIvhdUnit(i);
                if (unit->Segment == segment && unit->ScopeCount == 0 && unit->RangeCount == 0)
                {
                    unitIndex = (byte)i;
                    return true;
                }
            }

            return false;
        }

        /// <summary>Parses a validated ACPI MCFG table body into dynamic segment storage using two-pass count-then-carve allocation.</summary>
        /// <param name="table">Pointer to the MCFG header.</param>
        /// <param name="length">Total MCFG table byte length.</param>
        internal static void ParseMcfgTable(byte* table, uint length)
        {
            if (length < 44u || !AcpiSdt.VerifyChecksum(table, length))
            {
                return;
            }

            uint validCount = 0u;
            uint offset = 44u;
            while (offset + 16u <= length)
            {
                ulong basePhys = *(ulong*)(table + offset + 0u);
                byte startBus = table[offset + 10u];
                byte endBus = table[offset + 11u];
                if (basePhys != 0 && (basePhys & 0xFFFUL) == 0 && startBus <= endBus)
                {
                    validCount++;
                }
                offset += 16u;
            }

            if (!EnsureDynamicCapacity(ref _mcfgPhys, ref _mcfgCap, McfgSegmentCount, McfgSegmentCount + validCount, (ulong)sizeof(McfgSegmentEntry), ref McfgOverflowed))
            {
                return;
            }

            offset = 44u;
            while (offset + 16u <= length)
            {
                ulong basePhys = *(ulong*)(table + offset + 0u);
                ushort segment = *(ushort*)(table + offset + 8u);
                byte startBus = table[offset + 10u];
                byte endBus = table[offset + 11u];

                if (basePhys != 0 && (basePhys & 0xFFFUL) == 0 && startBus <= endBus)
                {
                    McfgSegmentEntry* dst = GetMcfgSegment(McfgSegmentCount++);
                    dst->EcamBasePhys = basePhys;
                    dst->Segment = segment;
                    dst->StartBus = startBus;
                    dst->EndBus = endBus;
                    dst->Pad = 0;
                }
                offset += 16u;
            }

            McfgFound = McfgSegmentCount > 0;
        }

        /// <summary>Parses a validated ACPI DMAR table body into dynamic DRHD and RMRR storage using two-pass count-then-carve allocation.</summary>
        /// <param name="table">Pointer to the DMAR header.</param>
        /// <param name="length">Total DMAR table byte length.</param>
        internal static void ParseDmarTable(byte* table, uint length)
        {
            if (length < 48u || !AcpiSdt.VerifyChecksum(table, length))
            {
                return;
            }

            DmarHostAddressWidth = (byte)(table[36] + 1);
            DmarFlags = table[37];
            DmarIntrRemapSupported = (DmarFlags & DmarFlagIntrRemap) != 0;

            uint validDrhd = 0u;
            uint validRmrr = 0u;
            uint offset = 48u;
            while (offset + 4u <= length)
            {
                ushort structType = *(ushort*)(table + offset + 0u);
                ushort structLen = *(ushort*)(table + offset + 2u);
                if (structLen < 4u || offset + structLen > length)
                {
                    break;
                }
                if (structType == 0u && structLen >= 16u)
                {
                    ulong regBase = *(ulong*)(table + offset + 8u);
                    if (regBase != 0 && (regBase & 0xFFFUL) == 0)
                    {
                        validDrhd++;
                    }
                }
                else if (structType == 1u && structLen >= 24u)
                {
                    ulong rawBase = *(ulong*)(table + offset + 8u);
                    ulong rawLimit = *(ulong*)(table + offset + 16u);
                    if (rawBase <= rawLimit)
                    {
                        validRmrr++;
                    }
                }
                offset += structLen;
            }

            bool drhdReady = EnsureDynamicCapacity(ref _drhdPhys, ref _drhdCap, DrhdCount, DrhdCount + validDrhd, (ulong)sizeof(DmarDrhdUnit), ref DrhdOverflowed);
            bool rmrrReady = EnsureDynamicCapacity(ref _rmrrPhys, ref _rmrrCap, RmrrRegionCount, RmrrRegionCount + validRmrr, (ulong)sizeof(DmarRmrrRegion), ref RmrrOverflowed);

            offset = 48u;
            while (offset + 4u <= length)
            {
                ushort structType = *(ushort*)(table + offset + 0u);
                ushort structLen = *(ushort*)(table + offset + 2u);
                if (structLen < 4u || offset + structLen > length)
                {
                    break;
                }

                if (structType == 0u && structLen >= 16u && drhdReady)
                {
                    byte flags = table[offset + 4u];
                    byte sizeEnc = table[offset + 5u];
                    ushort segment = *(ushort*)(table + offset + 6u);
                    ulong regBase = *(ulong*)(table + offset + 8u);

                    if (regBase != 0 && (regBase & 0xFFFUL) == 0)
                    {
                        DmarDrhdUnit* unit = GetDrhdUnit(DrhdCount++);
                        *unit = default;
                        unit->RegisterBasePhys = regBase;
                        unit->Segment = segment;
                        unit->Flags = flags;
                        unit->SizeEncoding = sizeEnc;

                        uint scopeOff = offset + 16u;
                        uint structEnd = offset + structLen;
                        while (scopeOff + 8u <= structEnd)
                        {
                            byte scopeType = table[scopeOff + 0u];
                            byte scopeLen = table[scopeOff + 1u];
                            if (scopeLen < 8u || scopeOff + scopeLen > structEnd)
                            {
                                break;
                            }
                            if (scopeType == 1u && unit->ScopeCount < 8)
                            {
                                if (TryResolveDmarEndpointPath(segment, table, scopeOff, scopeLen, out ushort bdf))
                                {
                                    unit->ExplicitScopeBdfs[unit->ScopeCount++] = bdf;
                                }
                            }
                            else if (scopeType == 2u && unit->BridgeRangeCount < 8)
                            {
                                if (TryResolveDmarBridgeRange(segment, table, scopeOff, scopeLen, out ushort busRange))
                                {
                                    unit->BridgeBusRanges[unit->BridgeRangeCount++] = busRange;
                                }
                            }
                            scopeOff += scopeLen;
                        }
                    }
                }
                else if (structType == 1u)
                {
                    DmarRmrrCount++;
                    if (structLen >= 24u && rmrrReady)
                    {
                        ushort seg = *(ushort*)(table + offset + 6u);
                        ulong rawBase = *(ulong*)(table + offset + 8u);
                        ulong rawLimit = *(ulong*)(table + offset + 16u);
                        if (rawBase <= rawLimit)
                        {
                            DmarRmrrRegion* region = GetRmrrRegion(RmrrRegionCount++);
                            *region = default;
                            region->BasePhys = rawBase & ~0xFFFUL;
                            region->LimitPhys = rawLimit | 0xFFFUL;
                            region->Segment = seg;

                            uint scopeOff = offset + 24u;
                            uint structEnd = offset + structLen;
                            while (scopeOff + 8u <= structEnd)
                            {
                                byte scopeType = table[scopeOff + 0u];
                                byte scopeLen = table[scopeOff + 1u];
                                if (scopeLen < 8u || scopeOff + scopeLen > structEnd)
                                {
                                    break;
                                }
                                if (scopeType == 1u && region->ScopeCount < 8)
                                {
                                    if (TryResolveDmarEndpointPath(seg, table, scopeOff, scopeLen, out ushort bdf))
                                    {
                                        region->ExplicitScopeBdfs[region->ScopeCount++] = bdf;
                                    }
                                }
                                else if (scopeType == 2u && region->BridgeRangeCount < 8)
                                {
                                    if (TryResolveDmarBridgeRange(seg, table, scopeOff, scopeLen, out ushort busRange))
                                    {
                                        region->BridgeBusRanges[region->BridgeRangeCount++] = busRange;
                                    }
                                }
                                scopeOff += scopeLen;
                            }
                        }
                    }
                }

                offset += structLen;
            }

            DmarFound = DrhdCount > 0;
        }

        /// <summary>Walks a DMAR Device Scope Type 1 PCI Endpoint path (including multi-hop PCIe bridges via ECAM) to resolve the leaf endpoint BDF.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="table">Pointer to the DMAR table base.</param>
        /// <param name="scopeOff">Byte offset of the Device Scope header.</param>
        /// <param name="scopeLen">Total byte length of the Device Scope structure (at least 8).</param>
        /// <param name="outBdf">Receives the resolved leaf 16-bit PCI BDF on success.</param>
        /// <returns>True when the endpoint path resolved cleanly.</returns>
        private static bool TryResolveDmarEndpointPath(ushort segment, byte* table, uint scopeOff, byte scopeLen, out ushort outBdf)
        {
            outBdf = 0;
            uint scopeEnd = scopeOff + scopeLen;
            byte curBus = table[scopeOff + 5u];
            uint pathOff = scopeOff + 6u;
            if (pathOff + 2u > scopeEnd)
            {
                return false;
            }
            while (pathOff + 4u <= scopeEnd)
            {
                byte pDev = table[pathOff + 0u];
                byte pFunc = table[pathOff + 1u];
                if (!McfgFound || !TryResolveEcamAddress(segment, curBus, pDev, pFunc, 0x18u, out ulong busRegPhys))
                {
                    return false;
                }
                uint busReg = KernelPlatform.ReadMmioU32(busRegPhys);
                byte candSec = (byte)((busReg >> 8) & 0xFFu);
                byte candSub = (byte)((busReg >> 16) & 0xFFu);
                if (candSec == 0 || candSub < candSec || candSec == 0xFF)
                {
                    return false;
                }
                curBus = candSec;
                pathOff += 2u;
            }
            byte leafDev = table[pathOff + 0u];
            byte leafFunc = table[pathOff + 1u];
            outBdf = (ushort)(((uint)curBus << 8) | (((uint)leafDev & 0x1Fu) << 3) | ((uint)leafFunc & 0x7u));
            return true;
        }

        /// <summary>Walks a DMAR Device Scope Type 2 PCI Sub-hierarchy bridge path via ECAM and validates a non-zero subordinate bus window.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="table">Pointer to the DMAR table base.</param>
        /// <param name="scopeOff">Byte offset of the Device Scope header.</param>
        /// <param name="scopeLen">Total byte length of the Device Scope structure (at least 8).</param>
        /// <param name="outBusRange">Receives the packed (subordinate &lt;&lt; 8) | secondary bus range when valid.</param>
        /// <returns>True when ECAM returned a valid populated secondary-to-subordinate bus range.</returns>
        private static bool TryResolveDmarBridgeRange(ushort segment, byte* table, uint scopeOff, byte scopeLen, out ushort outBusRange)
        {
            outBusRange = 0;
            byte curBus = table[scopeOff + 5u];
            byte secBus = 0;
            byte subBus = 0;
            bool validBridge = false;
            uint pathOff = scopeOff + 6u;
            uint scopeEnd = scopeOff + scopeLen;
            while (pathOff + 2u <= scopeEnd)
            {
                byte pDev = table[pathOff + 0u];
                byte pFunc = table[pathOff + 1u];
                if (!McfgFound || !TryResolveEcamAddress(segment, curBus, pDev, pFunc, 0x18u, out ulong busRegPhys))
                {
                    return false;
                }
                uint busReg = KernelPlatform.ReadMmioU32(busRegPhys);
                byte candSec = (byte)((busReg >> 8) & 0xFFu);
                byte candSub = (byte)((busReg >> 16) & 0xFFu);
                if (candSec == 0 || candSub < candSec || candSec == 0xFF)
                {
                    return false;
                }
                secBus = candSec;
                subBus = candSub;
                curBus = candSec;
                validBridge = true;
                pathOff += 2u;
            }
            if (!validBridge)
            {
                return false;
            }
            outBusRange = (ushort)(((uint)subBus << 8) | secBus);
            return true;
        }

        /// <summary>Parses a validated ACPI IVRS table body into dynamic IVHD and IVMD storage using two-pass count-then-carve allocation, allowing upgrades regardless of unit count.</summary>
        /// <param name="table">Pointer to the IVRS header.</param>
        /// <param name="length">Total IVRS table byte length.</param>
        internal static void ParseIvrsTable(byte* table, uint length)
        {
            if (length < 48u || !AcpiSdt.VerifyChecksum(table, length))
            {
                return;
            }

            IvrsIvInfo = *(uint*)(table + 36u);

            uint validIvhd = 0u;
            uint validIvmd = 0u;
            uint offset = 48u;
            while (offset + 4u <= length)
            {
                byte blockType = table[offset + 0u];
                byte flags = table[offset + 1u];
                ushort blockLen = *(ushort*)(table + offset + 2u);
                if (blockLen < 4u || offset + blockLen > length)
                {
                    break;
                }
                if ((blockType == 0x10u || blockType == 0x11u || blockType == 0x40u) && blockLen >= 24u)
                {
                    ulong iommuBase = *(ulong*)(table + offset + 8u);
                    if (iommuBase != 0 && (iommuBase & 0xFFFUL) == 0)
                    {
                        validIvhd++;
                    }
                }
                else if ((blockType == 0x20u || blockType == 0x21u || blockType == 0x22u) && blockLen >= 32u && (flags & 0x01u) != 0u)
                {
                    ushort devId = *(ushort*)(table + offset + 4u);
                    ushort auxData = *(ushort*)(table + offset + 6u);
                    ulong startPhys = *(ulong*)(table + offset + 16u);
                    ulong byteLen = *(ulong*)(table + offset + 24u);
                    if (byteLen != 0UL && startPhys <= (0xFFFF_FFFF_FFFF_FFFFUL - (byteLen - 1UL)) && (blockType != 0x22u || auxData >= devId))
                    {
                        validIvmd++;
                    }
                }
                offset += blockLen;
            }

            bool ivhdReady = EnsureDynamicCapacity(ref _ivhdPhys, ref _ivhdCap, IvhdCount, IvhdCount + validIvhd, (ulong)sizeof(IvrsIvhdUnit), ref IvhdOverflowed);
            bool rmrrReady = EnsureDynamicCapacity(ref _rmrrPhys, ref _rmrrCap, RmrrRegionCount, RmrrRegionCount + validIvmd, (ulong)sizeof(DmarRmrrRegion), ref RmrrOverflowed);

            offset = 48u;
            while (offset + 4u <= length)
            {
                byte blockType = table[offset + 0u];
                byte flags = table[offset + 1u];
                ushort blockLen = *(ushort*)(table + offset + 2u);
                if (blockLen < 4u || offset + blockLen > length)
                {
                    break;
                }

                if ((blockType == 0x10u || blockType == 0x11u || blockType == 0x40u) && blockLen >= 24u && ivhdReady)
                {
                    ushort devId = *(ushort*)(table + offset + 4u);
                    ushort capOff = *(ushort*)(table + offset + 6u);
                    ulong iommuBase = *(ulong*)(table + offset + 8u);
                    ushort segment = *(ushort*)(table + offset + 16u);
                    ushort info = *(ushort*)(table + offset + 18u);
                    uint feature = *(uint*)(table + offset + 20u);

                    if (iommuBase != 0 && (iommuBase & 0xFFFUL) == 0)
                    {
                        IvrsIvhdUnit* unit = null;
                        for (uint existingIdx = 0; existingIdx < IvhdCount; existingIdx++)
                        {
                            IvrsIvhdUnit* existing = GetIvhdUnit(existingIdx);
                            if (existing->Segment == segment && existing->IommuBasePhys == iommuBase)
                            {
                                if (blockType > existing->BlockType)
                                {
                                    unit = existing;
                                }
                                else
                                {
                                    unit = (IvrsIvhdUnit*)1;
                                }
                                break;
                            }
                        }
                        if (unit == (IvrsIvhdUnit*)1)
                        {
                            offset += blockLen;
                            continue;
                        }
                        if (unit == null)
                        {
                            unit = GetIvhdUnit(IvhdCount++);
                        }
                        *unit = default;
                        unit->IommuBasePhys = iommuBase;
                        unit->Segment = segment;
                        unit->DeviceId = devId;
                        unit->CapabilityOffset = capOff;
                        unit->IommuInfo = info;
                        unit->FeatureInfo = feature;
                        unit->BlockType = blockType;
                        unit->Flags = flags;

                        uint devEntryOff = 24u;
                        if ((blockType == 0x11u || blockType == 0x40u) && blockLen >= 40u)
                        {
                            unit->EfrImage = *(ulong*)(table + offset + 24u);
                            devEntryOff = 40u;
                        }

                        uint cursor = offset + devEntryOff;
                        uint blockEnd = offset + blockLen;
                        bool haveRangeStart = false;
                        ushort rangeStartBdf = 0;
                        while (cursor + 4u <= blockEnd)
                        {
                            byte entryType = table[cursor];
                            uint entryLen;
                            if (entryType < 64u)
                            {
                                entryLen = 4u;
                            }
                            else if (entryType < 128u)
                            {
                                entryLen = 8u;
                            }
                            else if (entryType == 0xF0u)
                            {
                                if (cursor + 22u > blockEnd)
                                {
                                    break;
                                }
                                entryLen = 22u + (uint)table[cursor + 21u];
                            }
                            else
                            {
                                break;
                            }
                            if (entryLen == 0u || cursor + entryLen > blockEnd)
                            {
                                break;
                            }

                            ushort entryBdf = *(ushort*)(table + cursor + 1u);
                            if (entryType == 1u)
                            {
                                unit->IncludeAll = 1;
                                haveRangeStart = false;
                            }
                            else if (entryType == 2u || entryType == 66u || entryType == 70u)
                            {
                                if (unit->ScopeCount < 8)
                                {
                                    unit->ExplicitScopeBdfs[unit->ScopeCount++] = entryBdf;
                                }
                                haveRangeStart = false;
                            }
                            else if (entryType == 3u || entryType == 67u || entryType == 71u)
                            {
                                rangeStartBdf = entryBdf;
                                haveRangeStart = true;
                            }
                            else if (entryType == 4u && haveRangeStart)
                            {
                                if (rangeStartBdf == 0u && entryBdf == 0xFFFFu)
                                {
                                    unit->IncludeAll = 1;
                                }
                                else if (unit->RangeCount < 8 && entryBdf >= rangeStartBdf)
                                {
                                    unit->BdfRanges[unit->RangeCount++] = ((uint)entryBdf << 16) | rangeStartBdf;
                                }
                                haveRangeStart = false;
                            }

                            cursor += entryLen;
                        }
                    }
                }
                else if ((blockType == 0x20u || blockType == 0x21u || blockType == 0x22u) &&
                    blockLen >= 32u &&
                    (flags & 0x01u) != 0u &&
                    rmrrReady)
                {
                    ushort devId = *(ushort*)(table + offset + 4u);
                    ushort auxData = *(ushort*)(table + offset + 6u);
                    ulong startPhys = *(ulong*)(table + offset + 16u);
                    ulong byteLen = *(ulong*)(table + offset + 24u);
                    ushort seg = IvhdCount > 0 ? GetIvhdUnit(IvhdCount - 1u)->Segment : (ushort)0;
                    if (byteLen != 0UL && startPhys <= (0xFFFF_FFFF_FFFF_FFFFUL - (byteLen - 1UL)))
                    {
                        bool validScope = blockType != 0x22u || auxData >= devId;
                        if (validScope)
                        {
                            DmarRmrrRegion* region = GetRmrrRegion(RmrrRegionCount++);
                            *region = default;
                            region->BasePhys = startPhys & ~0xFFFUL;
                            region->LimitPhys = (startPhys + byteLen - 1UL) | 0xFFFUL;
                            region->Segment = seg;
                            if (blockType == 0x20u)
                            {
                                region->IncludeAll = 1;
                            }
                            else if (blockType == 0x21u)
                            {
                                region->ExplicitScopeBdfs[0] = devId;
                                region->ScopeCount = 1;
                            }
                            else
                            {
                                region->HasBdfRange = 1;
                                region->BdfRangeStart = devId;
                                region->BdfRangeEnd = auxData;
                            }
                        }
                    }
                }

                offset += blockLen;
            }

            IvrsFound = IvhdCount > 0;
        }

        /// <summary>Validates that <paramref name="targetOffset"/> identifies an IORT ITS Group node inside <paramref name="table"/> and returns its primary ITS ID without any fixed cap.</summary>
        /// <param name="table">Pointer to the validated IORT table.</param>
        /// <param name="length">Total IORT table byte length.</param>
        /// <param name="firstNodeOff">Byte offset of the first IORT node.</param>
        /// <param name="nodeCount">Declared IORT node count.</param>
        /// <param name="targetOffset">Referenced byte offset of the target ITS Group node.</param>
        /// <param name="primaryItsId">Receives the first ITS identifier inside the target group.</param>
        /// <returns>True when <paramref name="targetOffset"/> points to a valid non-empty ITS Group node.</returns>
        private static bool TryResolveIortItsGroupByOffset(
            byte* table,
            uint length,
            uint firstNodeOff,
            uint nodeCount,
            uint targetOffset,
            out uint primaryItsId)
        {
            primaryItsId = 0xFFFF_FFFFu;
            if (targetOffset < firstNodeOff || targetOffset + 24u > length)
            {
                return false;
            }
            uint cursor = firstNodeOff;
            for (uint n = 0u; n < nodeCount && cursor + 16u <= length; n++)
            {
                byte nodeType = table[cursor + 0u];
                ushort nodeLen = *(ushort*)(table + cursor + 1u);
                if (nodeLen < 16u || cursor + nodeLen > length)
                {
                    break;
                }
                if (cursor == targetOffset)
                {
                    if (nodeType != 0u || nodeLen < 24u)
                    {
                        return false;
                    }
                    uint itsCount = *(uint*)(table + cursor + 16u);
                    if (itsCount == 0u)
                    {
                        return false;
                    }
                    primaryItsId = *(uint*)(table + cursor + 20u);
                    return true;
                }
                cursor += nodeLen;
            }
            return false;
        }

        /// <summary>Parses a validated ACPI IORT table body into dynamic SMMUv3 units and PCI Root Complex ID mappings, resolving ITS targets directly by validated node offset.</summary>
        /// <param name="table">Pointer to the IORT header.</param>
        /// <param name="length">Total IORT table byte length.</param>
        internal static void ParseIortTable(byte* table, uint length)
        {
            if (length < 48u || !AcpiSdt.VerifyChecksum(table, length))
            {
                return;
            }

            uint nodeCount = *(uint*)(table + 36u);
            uint firstNodeOff = *(uint*)(table + 40u);
            if (nodeCount == 0u || firstNodeOff < 48u || firstNodeOff >= length)
            {
                return;
            }

            uint validSmmu = 0u;
            uint validPciMaps = 0u;
            uint cursor = firstNodeOff;
            for (uint n = 0; n < nodeCount && cursor + 16u <= length; n++)
            {
                byte nodeType = table[cursor + 0u];
                ushort nodeLen = *(ushort*)(table + cursor + 1u);
                if (nodeLen < 16u || cursor + nodeLen > length)
                {
                    break;
                }
                if (nodeType == 4u && nodeLen >= 60u)
                {
                    ulong basePhys = *(ulong*)(table + cursor + 16u);
                    if (basePhys != 0UL && (basePhys & 0xFFFUL) == 0UL)
                    {
                        validSmmu++;
                    }
                }
                else if (nodeType == 2u && nodeLen >= 32u)
                {
                    uint mapCount = *(uint*)(table + cursor + 8u);
                    uint mapOff = *(uint*)(table + cursor + 12u);
                    for (uint m = 0; m < mapCount; m++)
                    {
                        uint entryOff = cursor + mapOff + (m * 20u);
                        if (entryOff + 20u > cursor + nodeLen || entryOff + 20u > length)
                        {
                            break;
                        }
                        validPciMaps++;
                    }
                }
                cursor += nodeLen;
            }

            bool smmuReady = EnsureDynamicCapacity(ref _smmuV3Phys, ref _smmuV3Cap, SmmuV3Count, SmmuV3Count + validSmmu, (ulong)sizeof(IortSmmuV3Unit), ref SmmuV3Overflowed);
            bool mapReady = EnsureDynamicCapacity(ref _iortPciMappingsPhys, ref _iortPciMappingsCap, IortPciMappingCount, IortPciMappingCount + validPciMaps, (ulong)sizeof(IortPciMapping), ref IortPciMappingOverflowed);

            cursor = firstNodeOff;
            for (uint n = 0; n < nodeCount && cursor + 16u <= length; n++)
            {
                byte nodeType = table[cursor + 0u];
                ushort nodeLen = *(ushort*)(table + cursor + 1u);
                if (nodeLen < 16u || cursor + nodeLen > length)
                {
                    break;
                }

                if (nodeType == 4u && nodeLen >= 60u && smmuReady)
                {
                    ulong basePhys = *(ulong*)(table + cursor + 16u);
                    if (basePhys != 0UL && (basePhys & 0xFFFUL) == 0UL)
                    {
                        IortSmmuV3Unit* unit = GetSmmuV3Unit(SmmuV3Count++);
                        *unit = default;
                        unit->BasePhys = basePhys;
                        unit->NodeOffset = cursor;
                        unit->Flags = *(uint*)(table + cursor + 24u);
                        unit->EventGsiv = *(uint*)(table + cursor + 44u);
                        unit->PriGsiv = *(uint*)(table + cursor + 48u);
                        unit->GerrGsiv = *(uint*)(table + cursor + 52u);
                        unit->SyncGsiv = *(uint*)(table + cursor + 56u);
                        unit->TargetItsId = 0xFFFF_FFFFu;
                    }
                }

                cursor += nodeLen;
            }

            for (uint s = 0; s < SmmuV3Count; s++)
            {
                IortSmmuV3Unit* unit = GetSmmuV3Unit(s);
                uint nodeOff = unit->NodeOffset;
                ushort nodeLen = *(ushort*)(table + nodeOff + 1u);
                uint mapCount = *(uint*)(table + nodeOff + 8u);
                uint mapOff = *(uint*)(table + nodeOff + 12u);
                for (uint m = 0; m < mapCount; m++)
                {
                    uint entryOff = nodeOff + mapOff + (m * 20u);
                    if (entryOff + 20u > nodeOff + nodeLen || entryOff + 20u > length)
                    {
                        break;
                    }
                    uint outRef = *(uint*)(table + entryOff + 12u);
                    uint mapFlags = *(uint*)(table + entryOff + 16u);
                    if (TryResolveIortItsGroupByOffset(table, length, firstNodeOff, nodeCount, outRef, out uint itsId))
                    {
                        bool isRange = (mapFlags & IortMapFlagSingle) == 0u;
                        if (unit->TargetItsId == 0xFFFF_FFFFu || (isRange && (unit->ItsMappingFlags & IortMapFlagSingle) != 0u))
                        {
                            unit->TargetItsId = itsId;
                            unit->ItsInputBase = *(uint*)(table + entryOff + 0u);
                            unit->ItsIdCount = *(uint*)(table + entryOff + 4u);
                            unit->ItsOutputBase = *(uint*)(table + entryOff + 8u);
                            unit->ItsMappingFlags = mapFlags;
                        }
                    }
                    if (unit->TargetItsId != 0xFFFF_FFFFu && (unit->ItsMappingFlags & IortMapFlagSingle) == 0u)
                    {
                        break;
                    }
                }
            }

            cursor = firstNodeOff;
            for (uint n = 0; n < nodeCount && cursor + 16u <= length; n++)
            {
                byte nodeType = table[cursor + 0u];
                ushort nodeLen = *(ushort*)(table + cursor + 1u);
                if (nodeLen < 16u || cursor + nodeLen > length)
                {
                    break;
                }

                if (nodeType == 2u && nodeLen >= 32u && mapReady)
                {
                    uint mapCount = *(uint*)(table + cursor + 8u);
                    uint mapOff = *(uint*)(table + cursor + 12u);
                    ushort pciSegment = (ushort)*(uint*)(table + cursor + 28u);
                    for (uint m = 0; m < mapCount; m++)
                    {
                        uint entryOff = cursor + mapOff + (m * 20u);
                        if (entryOff + 20u > cursor + nodeLen || entryOff + 20u > length)
                        {
                            break;
                        }
                        uint inputBase = *(uint*)(table + entryOff + 0u);
                        uint idCount = *(uint*)(table + entryOff + 4u);
                        uint outputBase = *(uint*)(table + entryOff + 8u);
                        uint outRef = *(uint*)(table + entryOff + 12u);
                        uint mapFlags = *(uint*)(table + entryOff + 16u);

                        byte targetKind = 0;
                        byte targetIndex = 0;
                        uint directIts = 0xFFFF_FFFFu;
                        for (uint s = 0; s < SmmuV3Count; s++)
                        {
                            if (GetSmmuV3Unit(s)->NodeOffset == outRef)
                            {
                                if (s >= 256u)
                                {
                                    IortPciMappingOverflowed = true;
                                    break;
                                }
                                targetKind = 1;
                                targetIndex = (byte)s;
                                break;
                            }
                        }
                        if (targetKind == 0 && TryResolveIortItsGroupByOffset(table, length, firstNodeOff, nodeCount, outRef, out uint itsId))
                        {
                            targetKind = 2;
                            directIts = itsId;
                        }

                        if (targetKind != 0)
                        {
                            IortPciMapping* dst = GetIortPciMapping(IortPciMappingCount++);
                            dst->InputBase = inputBase;
                            dst->IdCount = idCount;
                            dst->OutputBase = outputBase;
                            dst->OutputReference = outRef;
                            dst->Flags = mapFlags;
                            dst->Segment = pciSegment;
                            dst->TargetKind = targetKind;
                            dst->TargetIndex = targetIndex;
                            dst->DirectItsId = directIts;
                            dst->Pad0 = 0;
                        }
                    }
                }

                cursor += nodeLen;
            }

            IortFound = SmmuV3Count > 0u || IortPciMappingCount > 0u;
        }
    }
}
