using Basalt.Kernel.Arch;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Io
{
    /// <summary>Dual-target PCIe ECAM configuration scanner, BAR sizer, and MSI-X capability mediation helper.</summary>
    internal static unsafe class PciConfig
    {
        /// <summary>PCI Configuration Space Vendor ID register offset.</summary>
        internal const uint RegVendorId = 0x00u;

        /// <summary>PCI Configuration Space Command register offset.</summary>
        internal const uint RegCommand = 0x04u;

        /// <summary>PCI Configuration Space Status register offset.</summary>
        internal const uint RegStatus = 0x06u;

        /// <summary>PCI Configuration Space Revision and Class Code register offset.</summary>
        internal const uint RegClassRev = 0x08u;

        /// <summary>PCI Configuration Space Header Type register offset.</summary>
        internal const uint RegHeaderType = 0x0Eu;

        /// <summary>PCI Configuration Space BAR0 base register offset.</summary>
        internal const uint RegBar0 = 0x10u;

        /// <summary>PCI Configuration Space Capabilities Pointer register offset.</summary>
        internal const uint RegCapPtr = 0x34u;

        /// <summary>PCI Command bit enabling I/O space decoding.</summary>
        internal const ushort CmdIoSpace = 1 << 0;

        /// <summary>PCI Command bit enabling MMIO space decoding.</summary>
        internal const ushort CmdMemorySpace = 1 << 1;

        /// <summary>PCI Command bit enabling PCIe bus-master DMA transactions.</summary>
        internal const ushort CmdBusMaster = 1 << 2;

        /// <summary>PCI Command bit masking legacy INTx pin interrupts.</summary>
        internal const ushort CmdIntxDisable = 1 << 10;

        /// <summary>PCI Status bit indicating presence of a Capabilities List.</summary>
        internal const ushort StatusCapList = 1 << 4;

        /// <summary>PCI Capability ID for PCI Bus Power Management.</summary>
        internal const byte CapIdPm = 0x01;

        /// <summary>PCI Capability ID for legacy MSI.</summary>
        internal const byte CapIdMsi = 0x05;

        /// <summary>PCI Capability ID for Vendor-Specific structures (including VirtIO PCIe capabilities).</summary>
        internal const byte CapIdVendorSpecific = 0x09;

        /// <summary>PCI Vendor ID assigned to VirtIO PCIe devices.</summary>
        internal const ushort PciVendorVirtio = 0x1AF4;

        /// <summary>VirtIO PCIe capability cfg_type for common configuration.</summary>
        internal const byte VirtioPciCapCommonCfg = 1;

        /// <summary>VirtIO PCIe capability cfg_type for queue notifications.</summary>
        internal const byte VirtioPciCapNotifyCfg = 2;

        /// <summary>VirtIO PCIe capability cfg_type for device-specific configuration.</summary>
        internal const byte VirtioPciCapDeviceCfg = 4;

        /// <summary>PCI Capability ID for PCI Express capability structure.</summary>
        internal const byte CapIdPcie = 0x10;

        /// <summary>PCI Capability ID for MSI-X.</summary>
        internal const byte CapIdMsix = 0x11;

        /// <summary>Byte offset of the PCIe Device Capabilities register within the PCIe capability structure.</summary>
        internal const uint PcieRegDevCap = 0x04u;

        /// <summary>Byte offset of the PCIe Device Control register within the PCIe capability structure.</summary>
        internal const uint PcieRegDevCtl = 0x08u;

        /// <summary>Byte offset of the PCIe Device Status register within the PCIe capability structure.</summary>
        internal const uint PcieRegDevSta = 0x0Au;

        /// <summary>PCIe Device Capabilities bit advertising Function Level Reset support (bit 28).</summary>
        internal const uint PcieDevCapFlr = 1u << 28;

        /// <summary>PCIe Device Control bit initiating a Function Level Reset (bit 15).</summary>
        internal const ushort PcieDevCtlInitiateFlr = 1 << 15;

        /// <summary>PCIe Device Status bit indicating pending non-posted transactions (bit 5).</summary>
        internal const ushort PcieDevStaTransactionsPending = 1 << 5;

        /// <summary>PCIe Extended Capability configuration space base offset.</summary>
        internal const uint ExtCapBaseOffset = 0x100u;

        /// <summary>PCIe Extended Capability ID for Address Translation Services (ATS).</summary>
        internal const ushort ExtCapIdAts = 0x000F;

        /// <summary>ATS Control register Enable bit (bit 15 at offset +0x06 inside the ATS capability).</summary>
        internal const ushort AtsCtrlEnableBit = 0x8000;

        /// <summary>Maximum PCIe Extended Capability chain hops permitted to guard against malformed firmware cycles.</summary>
        private const int MaxExtCapHops = 64;

        /// <summary>PCI Class Code for Mass Storage Controllers.</summary>
        internal const byte ClassMassStorage = 0x01;

        /// <summary>PCI Subclass Code for Non-Volatile Memory Controllers (NVMe).</summary>
        internal const byte SubclassNvm = 0x08;

        /// <summary>PCI Programming Interface for NVM Express (NVMe).</summary>
        internal const byte ProgIfNvme = 0x02;

        /// <summary>PCI Class Code for Display and GPU Controllers.</summary>
        internal const byte ClassDisplay = 0x03;

        /// <summary>PCI Class Code for Base System Peripherals.</summary>
        internal const byte ClassSystemPeripheral = 0x08;

        /// <summary>PCI Subclass Code for IOMMU System Peripheral functions.</summary>
        internal const byte SubclassIommu = 0x06;

        /// <summary>Maximum capability pointer hops permitted to prevent infinite loops on malformed devices.</summary>
        private const int MaxCapHops = 48;

        /// <summary>Maximum physical PCIe address accepted for higher-half kernel direct mapping.</summary>
        internal const ulong MaxDirectMapMmioPhys = 0x0000_7FFF_0000_0000UL;

        /// <summary>Maximum physical PCIe BAR address accepted for 64-bit Ring-3 MMIO mapping (64 TB).</summary>
        internal const ulong MaxRing3BarPhys = 1UL << 46;

        /// <summary>Maximum PCIe BAR aperture size accepted during discovery (64 GB resizable BAR floor).</summary>
        internal const ulong MaxBarByteSize = 64UL * 1024UL * 1024UL * 1024UL;

        /// <summary>Builds a 16-bit PCI Bus/Device/Function requester identifier.</summary>
        /// <param name="bus">PCI bus number (0..255).</param>
        /// <param name="dev">PCI device number (0..31).</param>
        /// <param name="func">PCI function number (0..7).</param>
        /// <returns>Packed 16-bit BDF value.</returns>
        internal static ushort PackBdf(byte bus, byte dev, byte func)
        {
            return (ushort)(((uint)bus << 8) | (((uint)dev & 0x1Fu) << 3) | ((uint)func & 0x7u));
        }

        /// <summary>Scans PCIe ECAM buses covered by <see cref="AcpiIommu"/> and registers non-bridge endpoints (including Class 0x03 GPUs) in <see cref="IommuDomainStore"/>.</summary>
        /// <param name="maxBusToScan">Inclusive maximum bus number to scan per MCFG segment.</param>
        /// <returns>Number of PCIe endpoint devices registered.</returns>
        internal static uint DiscoverEndpoints(byte maxBusToScan)
        {
            uint discovered = 0;
            for (uint s = 0; s < AcpiIommu.McfgSegmentCount; s++)
            {
                McfgSegmentEntry* seg = AcpiIommu.GetMcfgSegment(s);
                byte endBus = seg->EndBus < maxBusToScan ? seg->EndBus : maxBusToScan;
                for (uint bus = seg->StartBus; bus <= endBus; bus++)
                {
                    for (byte dev = 0; dev < 32; dev++)
                    {
                        if (!AcpiIommu.TryResolveEcamAddress(seg->Segment, (byte)bus, dev, 0, 0u, out ulong func0Phys))
                        {
                            continue;
                        }
                        ushort vendor0 = KernelPlatform.ReadMmioU16(func0Phys + RegVendorId);
                        if (vendor0 == 0xFFFF || vendor0 == 0)
                        {
                            continue;
                        }
                        byte hdr0 = KernelPlatform.ReadMmioU8(func0Phys + RegHeaderType);
                        byte maxFunc = (hdr0 & 0x80) != 0 ? (byte)8 : (byte)1;

                        for (byte func = 0; func < maxFunc; func++)
                        {
                            if (!AcpiIommu.TryResolveEcamAddress(seg->Segment, (byte)bus, dev, func, 0u, out ulong funcPhys))
                            {
                                continue;
                            }
                            uint vendDev = KernelPlatform.ReadMmioU32(funcPhys + RegVendorId);
                            ushort vendor = (ushort)(vendDev & 0xFFFFu);
                            if (vendor == 0xFFFF || vendor == 0)
                            {
                                continue;
                            }
                            byte headerType = (byte)(KernelPlatform.ReadMmioU8(funcPhys + RegHeaderType) & 0x7F);
                            uint classRev = KernelPlatform.ReadMmioU32(funcPhys + RegClassRev);
                            byte classCode = (byte)(classRev >> 24);
                            byte subclass = (byte)((classRev >> 16) & 0xFFu);

                            if (headerType != 0 || classCode == 0x06 || (classCode == ClassSystemPeripheral && subclass == SubclassIommu))
                            {
                                continue;
                            }

                            ushort bdf = PackBdf((byte)bus, dev, func);
                            byte unitIdx = 0;
                            if (AcpiIommu.DmarFound)
                            {
                                if (!AcpiIommu.TryMatchDrhdUnit(seg->Segment, bdf, out unitIdx))
                                {
                                    continue;
                                }
                            }
                            else if (AcpiIommu.IvrsFound)
                            {
                                if (!AcpiIommu.TryMatchIvhdUnit(seg->Segment, bdf, out unitIdx))
                                {
                                    continue;
                                }
                            }

                            DeviceDescriptor desc = default;
                            desc.Active = 1;
                            desc.Segment = seg->Segment;
                            desc.Bdf = bdf;
                            desc.VendorDeviceId = vendDev;
                            desc.ClassRev = classRev;
                            desc.EcamPhys = funcPhys;
                            desc.UnitIndex = unitIdx;

                            ProbeBarsAndCapabilities(funcPhys, ref desc);
                            if (IommuDomainStore.RegisterDiscoveredDevice(in desc) != 0)
                            {
                                discovered++;
                            }
                        }
                    }
                }
                AssignUnallocatedRootBusBars(seg);
            }
            ClearUnassignedBarSizes();
            return discovered;
        }

        /// <summary>Transitions a PCIe function from PCI Power Management states D1, D2, or D3hot back to D0 before BAR probing.</summary>
        /// <param name="ecamFuncPhys">Physical base address of the endpoint's 4 KB ECAM function space.</param>
        internal static void EnsureDevicePowerD0(ulong ecamFuncPhys)
        {
            byte pmCapOff = FindCapability(ecamFuncPhys, CapIdPm);
            if (pmCapOff < 0x40)
            {
                return;
            }
            ushort pmcsr = KernelPlatform.ReadMmioU16(ecamFuncPhys + pmCapOff + 4u);
            if (pmcsr == 0xFFFFu || (pmcsr & 0x0003u) == 0u)
            {
                return;
            }
            ushort d0Pmcsr = (ushort)((pmcsr & ~0x0103u) | 0x8000u);
            KernelPlatform.WriteMmioU16(ecamFuncPhys + pmCapOff + 4u, d0Pmcsr);
            _ = KernelPlatform.ReadMmioU16(ecamFuncPhys + pmCapOff + 4u);
            KernelPlatform.DelayMilliseconds(10u);
        }

        /// <summary>Assigns naturally aligned non-overlapping physical apertures to Root-Bus endpoint BARs left zeroed by firmware or D3 power-down.</summary>
        /// <param name="seg">ACPI MCFG segment entry covering the root bus.</param>
        private static void AssignUnallocatedRootBusBars(McfgSegmentEntry* seg)
        {
            if (seg == null)
            {
                return;
            }
            ushort segment = seg->Segment;
            byte rootBus = seg->StartBus;

            for (uint id = 1u; id <= (uint)IommuDomainStore.MaxDevices; id++)
            {
                DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(id);
                if (dev == null || dev->Active == 0 || dev->Segment != segment || dev->EcamPhys == 0UL || (byte)(dev->Bdf >> 8) != rootBus)
                {
                    continue;
                }
                for (int bar = 0; bar < 6; bar++)
                {
                    ulong barSize = dev->BarByteSize[bar];
                    if (dev->BarBasePhys[bar] != 0UL || barSize < PageTables.Page4K || barSize > MaxBarByteSize)
                    {
                        continue;
                    }
                    bool is64 = (dev->Bar64BitMask & (byte)(1u << bar)) != 0;
                    ulong assigned = 0UL;
                    if (is64)
                    {
                        assigned = FindRootBusBarSlot(seg, barSize, above4G: true);
                    }
                    if (assigned == 0UL)
                    {
                        assigned = FindRootBusBarSlot(seg, barSize, above4G: false);
                    }
                    if (assigned == 0UL)
                    {
                        continue;
                    }

                    uint barOff = RegBar0 + ((uint)bar * 4u);
                    ushort safeOffCmd = (ushort)(dev->CachedPciCommand & ~CmdMemorySpace);
                    KernelPlatform.WriteMmioU16(dev->EcamPhys + RegCommand, safeOffCmd);
                    uint origLow = KernelPlatform.ReadMmioU32(dev->EcamPhys + barOff);
                    uint attrBits = origLow & 0xFu;
                    uint newLow = (uint)(assigned & 0xFFFF_FFF0UL) | attrBits;
                    KernelPlatform.WriteMmioU32(dev->EcamPhys + barOff, newLow);
                    if (is64 && bar < 5)
                    {
                        uint newHigh = (uint)(assigned >> 32);
                        KernelPlatform.WriteMmioU32(dev->EcamPhys + barOff + 4u, newHigh);
                    }

                    uint rbLow = KernelPlatform.ReadMmioU32(dev->EcamPhys + barOff);
                    uint rbHigh = (is64 && bar < 5) ? KernelPlatform.ReadMmioU32(dev->EcamPhys + barOff + 4u) : 0u;
                    ulong readBack = ((ulong)rbHigh << 32) | (ulong)(rbLow & ~0xFu);
                    if (readBack == assigned)
                    {
                        dev->BarBasePhys[bar] = assigned;
                    }
                    else
                    {
                        KernelPlatform.WriteMmioU32(dev->EcamPhys + barOff, attrBits);
                        if (is64 && bar < 5)
                        {
                            KernelPlatform.WriteMmioU32(dev->EcamPhys + barOff + 4u, 0u);
                        }
                    }
                    KernelPlatform.WriteMmioU16(dev->EcamPhys + RegCommand, dev->CachedPciCommand);
                }
            }
        }

        /// <summary>Clears advertised BAR byte sizes for any endpoint BAR whose physical base address remains zero after root-bus assignment.</summary>
        private static void ClearUnassignedBarSizes()
        {
            for (uint id = 1u; id <= (uint)IommuDomainStore.MaxDevices; id++)
            {
                DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(id);
                if (dev == null || dev->Active == 0)
                {
                    continue;
                }
                for (int bar = 0; bar < 6; bar++)
                {
                    if (dev->BarBasePhys[bar] == 0UL && dev->BarByteSize[bar] != 0UL)
                    {
                        dev->BarByteSize[bar] = 0UL;
                    }
                }
            }
        }

        /// <summary>Finds a naturally aligned, conflict-free physical MMIO slot searching top-down from the highest existing firmware-assigned Root-Bus BAR.</summary>
        /// <param name="seg">ACPI MCFG segment entry covering the root bus.</param>
        /// <param name="barSize">Power-of-two BAR byte length (at least 4 KB).</param>
        /// <param name="above4G">True to search the above-4-GB 64-bit Root-Bus MMIO window, or false for the below-4-GB 32-bit window.</param>
        /// <returns>Assigned physical base address, or 0 if no safe slot is available.</returns>
        private static ulong FindRootBusBarSlot(McfgSegmentEntry* seg, ulong barSize, bool above4G)
        {
            ushort segment = seg->Segment;
            byte rootBus = seg->StartBus;
            ulong maxNonPref = 0UL;
            ulong maxAny = 0UL;
            ulong floorLimit = above4G ? 0x1_0000_0000UL : 0x4000_0000UL;
            ulong ceilLimit = above4G ? MaxRing3BarPhys : 0xFE00_0000UL;

            for (uint id = 1u; id <= (uint)IommuDomainStore.MaxDevices; id++)
            {
                DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(id);
                if (dev == null || dev->Active == 0 || dev->Segment != segment || (byte)(dev->Bdf >> 8) != rootBus)
                {
                    continue;
                }
                for (int b = 0; b < 6; b++)
                {
                    ulong bp = dev->BarBasePhys[b];
                    ulong bs = dev->BarByteSize[b];
                    if (bp < floorLimit || bp >= ceilLimit || bs == 0UL)
                    {
                        continue;
                    }
                    if (bp > maxAny)
                    {
                        maxAny = bp;
                    }
                    if ((dev->BarPrefetchableMask & (byte)(1u << b)) == 0 && bp > maxNonPref)
                    {
                        maxNonPref = bp;
                    }
                }
            }

            ulong anchor = maxNonPref != 0UL ? maxNonPref : maxAny;
            if (!above4G && anchor == 0UL)
            {
                anchor = 0xFE00_0000UL;
            }
            if (anchor == 0UL || anchor <= floorLimit || anchor < barSize)
            {
                return 0UL;
            }

            ulong cand = (anchor - barSize) & ~(barSize - 1UL);
            for (int step = 0; step < 128; step++)
            {
                if (cand < floorLimit)
                {
                    break;
                }
                if (TryVerifySafeBarAperture(seg, cand, barSize, above4G, out ulong conflictBase))
                {
                    return cand;
                }
                if (conflictBase <= floorLimit || conflictBase < barSize)
                {
                    break;
                }
                ulong nextCand = (conflictBase - barSize) & ~(barSize - 1UL);
                if (nextCand >= cand)
                {
                    if (cand < barSize)
                    {
                        break;
                    }
                    nextCand = (cand - barSize) & ~(barSize - 1UL);
                }
                cand = nextCand;
            }
            return 0UL;
        }

        /// <summary>Verifies that [<paramref name="cand"/>, <paramref name="cand"/> + <paramref name="barSize"/>) is clear of RAM, MSI windows, ECAM, IOMMUs, RMRRs, bridge windows, and active BARs.</summary>
        /// <param name="seg">ACPI MCFG segment entry covering the root bus.</param>
        /// <param name="cand">Naturally aligned candidate physical base address.</param>
        /// <param name="barSize">Candidate BAR byte size.</param>
        /// <param name="above4G">True when allocating above 4 GB, or false when allocating below 4 GB.</param>
        /// <param name="conflictBase">Receives the lowest physical base address among overlapping reserved or assigned ranges, or 0 on hard bounds rejection.</param>
        /// <returns>True when the range does not overlap any reserved or assigned aperture.</returns>
        private static bool TryVerifySafeBarAperture(McfgSegmentEntry* seg, ulong cand, ulong barSize, bool above4G, out ulong conflictBase)
        {
            conflictBase = 0UL;
            ulong candEnd = cand + barSize;
            if (candEnd <= cand)
            {
                return false;
            }
            ulong ramCeiling = PhysicalAllocator.MaxManagedFrames << 12;
            ulong minConflict = 0xFFFF_FFFF_FFFF_FFFFUL;
            if (above4G)
            {
                if (cand < 0x1_0000_0000UL || candEnd > MaxRing3BarPhys || cand < ramCeiling)
                {
                    return false;
                }
                if (RangesOverlap(cand, candEnd, 0x00FD_0000_0000UL, 0x0100_0000_0000UL) && 0x00FD_0000_0000UL < minConflict)
                {
                    minConflict = 0x00FD_0000_0000UL;
                }
            }
            else
            {
                if (cand < 0x4000_0000UL || candEnd > 0xFE00_0000UL)
                {
                    return false;
                }
                if (ramCeiling <= 0x1_0000_0000UL && cand < ramCeiling)
                {
                    return false;
                }
            }

            for (uint s = 0; s < AcpiIommu.McfgSegmentCount; s++)
            {
                McfgSegmentEntry* m = AcpiIommu.GetMcfgSegment(s);
                ulong ecamStart = m->EcamBasePhys + ((ulong)m->StartBus << 20);
                ulong ecamEnd = m->EcamBasePhys + (((ulong)m->EndBus + 1UL) << 20);
                if (RangesOverlap(cand, candEnd, ecamStart, ecamEnd) && ecamStart < minConflict)
                {
                    minConflict = ecamStart;
                }
            }

            for (uint u = 0; u < AcpiIommu.DrhdCount; u++)
            {
                ulong regBase = AcpiIommu.GetDrhdUnit(u)->RegisterBasePhys;
                if (regBase != 0UL && RangesOverlap(cand, candEnd, regBase, regBase + 0x10000UL) && regBase < minConflict)
                {
                    minConflict = regBase;
                }
            }
            for (uint u = 0; u < AcpiIommu.IvhdCount; u++)
            {
                ulong regBase = AcpiIommu.GetIvhdUnit(u)->IommuBasePhys;
                if (regBase != 0UL && RangesOverlap(cand, candEnd, regBase, regBase + 0x10000UL) && regBase < minConflict)
                {
                    minConflict = regBase;
                }
            }
            for (uint u = 0; u < AcpiIommu.SmmuV3Count; u++)
            {
                ulong regBase = AcpiIommu.GetSmmuV3Unit(u)->BasePhys;
                if (regBase != 0UL && RangesOverlap(cand, candEnd, regBase, regBase + 0x20000UL) && regBase < minConflict)
                {
                    minConflict = regBase;
                }
            }
            for (uint r = 0; r < AcpiIommu.RmrrRegionCount; r++)
            {
                DmarRmrrRegion* rmrr = AcpiIommu.GetRmrrRegion(r);
                ulong rEnd = rmrr->LimitPhys < 0xFFFF_FFFF_FFFF_FFFFUL ? (rmrr->LimitPhys + 1UL) : 0xFFFF_FFFF_FFFF_FFFFUL;
                if (RangesOverlap(cand, candEnd, rmrr->BasePhys, rEnd) && rmrr->BasePhys < minConflict)
                {
                    minConflict = rmrr->BasePhys;
                }
            }

            for (uint id = 1u; id <= (uint)IommuDomainStore.MaxDevices; id++)
            {
                DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(id);
                if (dev == null || dev->Active == 0)
                {
                    continue;
                }
                for (int b = 0; b < 6; b++)
                {
                    ulong bp = dev->BarBasePhys[b];
                    ulong bs = dev->BarByteSize[b];
                    if (bp != 0UL && bs != 0UL && RangesOverlap(cand, candEnd, bp, bp + bs) && bp < minConflict)
                    {
                        minConflict = bp;
                    }
                }
            }

            if (OverlapsRootBusBridgeWindow(seg, cand, candEnd, out ulong bridgeConflictBase) && bridgeConflictBase < minConflict)
            {
                minConflict = bridgeConflictBase;
            }
            if (minConflict != 0xFFFF_FFFF_FFFF_FFFFUL)
            {
                conflictBase = minConflict;
                return false;
            }
            return true;
        }

        /// <summary>Checks whether [<paramref name="cand"/>, <paramref name="candEnd"/>) overlaps any PCI-to-PCI bridge Memory or Prefetchable Memory window on <paramref name="seg"/>'s root bus.</summary>
        /// <param name="seg">ACPI MCFG segment entry covering the root bus.</param>
        /// <param name="cand">Inclusive candidate start address.</param>
        /// <param name="candEnd">Exclusive candidate end address.</param>
        /// <param name="bridgeConflictBase">Receives the lowest physical base address among overlapping root-bus bridge windows, or 0 when clear.</param>
        /// <returns>True when any root-bus PCI-to-PCI bridge claims an overlapping MMIO window.</returns>
        private static bool OverlapsRootBusBridgeWindow(McfgSegmentEntry* seg, ulong cand, ulong candEnd, out ulong bridgeConflictBase)
        {
            ulong minBase = 0xFFFF_FFFF_FFFF_FFFFUL;
            for (byte dev = 0; dev < 32; dev++)
            {
                if (!AcpiIommu.TryResolveEcamAddress(seg->Segment, seg->StartBus, dev, 0, 0u, out ulong func0Phys))
                {
                    continue;
                }
                ushort vendor0 = KernelPlatform.ReadMmioU16(func0Phys + RegVendorId);
                if (vendor0 == 0xFFFF || vendor0 == 0)
                {
                    continue;
                }
                byte hdr0 = KernelPlatform.ReadMmioU8(func0Phys + RegHeaderType);
                byte maxFunc = (hdr0 & 0x80) != 0 ? (byte)8 : (byte)1;
                for (byte func = 0; func < maxFunc; func++)
                {
                    if (!AcpiIommu.TryResolveEcamAddress(seg->Segment, seg->StartBus, dev, func, 0u, out ulong funcPhys))
                    {
                        continue;
                    }
                    ushort vendor = KernelPlatform.ReadMmioU16(funcPhys + RegVendorId);
                    if (vendor == 0xFFFF || vendor == 0)
                    {
                        continue;
                    }
                    byte headerType = (byte)(KernelPlatform.ReadMmioU8(funcPhys + RegHeaderType) & 0x7F);
                    if (headerType != 1)
                    {
                        continue;
                    }
                    uint memReg = KernelPlatform.ReadMmioU32(funcPhys + 0x20u);
                    ulong mBase = (ulong)(memReg & 0xFFF0u) << 16;
                    ulong mLimit = ((ulong)((memReg >> 16) & 0xFFF0u) << 16) | 0x000F_FFFFUL;
                    if (mBase != 0UL && mBase <= mLimit && RangesOverlap(cand, candEnd, mBase, mLimit + 1UL) && mBase < minBase)
                    {
                        minBase = mBase;
                    }
                    uint prefReg = KernelPlatform.ReadMmioU32(funcPhys + 0x24u);
                    ulong pBase = (ulong)(prefReg & 0xFFF0u) << 16;
                    ulong pLimit = ((ulong)((prefReg >> 16) & 0xFFF0u) << 16) | 0x000F_FFFFUL;
                    if ((prefReg & 0xFu) == 1u)
                    {
                        pBase |= (ulong)KernelPlatform.ReadMmioU32(funcPhys + 0x28u) << 32;
                        pLimit |= (ulong)KernelPlatform.ReadMmioU32(funcPhys + 0x2Cu) << 32;
                    }
                    if (pBase != 0UL && pBase <= pLimit)
                    {
                        ulong pEnd = pLimit < 0xFFFF_FFFF_FFFF_FFFFUL ? (pLimit + 1UL) : 0xFFFF_FFFF_FFFF_FFFFUL;
                        if (RangesOverlap(cand, candEnd, pBase, pEnd) && pBase < minBase)
                        {
                            minBase = pBase;
                        }
                    }
                }
            }
            if (minBase != 0xFFFF_FFFF_FFFF_FFFFUL)
            {
                bridgeConflictBase = minBase;
                return true;
            }
            bridgeConflictBase = 0UL;
            return false;
        }

        /// <summary>Returns true when half-open physical ranges [<paramref name="aStart"/>, <paramref name="aEnd"/>) and [<paramref name="bStart"/>, <paramref name="bEnd"/>) intersect.</summary>
        /// <param name="aStart">First range inclusive start.</param>
        /// <param name="aEnd">First range exclusive end.</param>
        /// <param name="bStart">Second range inclusive start.</param>
        /// <param name="bEnd">Second range exclusive end.</param>
        /// <returns>True when the ranges share at least one byte.</returns>
        private static bool RangesOverlap(ulong aStart, ulong aEnd, ulong bStart, ulong bEnd)
        {
            return aStart < bEnd && bStart < aEnd;
        }

        /// <summary>Sizes 32-bit and 64-bit Memory BARs, parses MSI and MSI-X capabilities, and disables bus-master DMA on an endpoint.</summary>
        /// <param name="ecamFuncPhys">Physical base address of the endpoint's 4 KB ECAM function space.</param>
        /// <param name="desc">Device descriptor populated with BAR geometry and MSI-X metadata.</param>
        internal static void ProbeBarsAndCapabilities(ulong ecamFuncPhys, ref DeviceDescriptor desc)
        {
            EnsureDevicePowerD0(ecamFuncPhys);
            DisableAtsIfPresent(ecamFuncPhys);

            bool hasRmrr = (AcpiIommu.DmarFound || AcpiIommu.IvrsFound) && AcpiIommu.HasRmrrForBdf(desc.Segment, desc.Bdf);
            byte classCode = (byte)(desc.ClassRev >> 24);
            ushort vendorId = (ushort)(desc.VendorDeviceId & 0xFFFFu);
            if (!hasRmrr &&
                AcpiIommu.DmarFound &&
                desc.Segment == 0 &&
                desc.Bdf == PackBdf(0, 2, 0) &&
                vendorId == 0x8086 &&
                classCode == ClassDisplay)
            {
                uint bdsm = KernelPlatform.ReadMmioU32(ecamFuncPhys + 0x5Cu);
                ulong stolenBase = (ulong)(bdsm & 0xFFF0_0000u);
                ushort ggc = KernelPlatform.ReadMmioU16(ecamFuncPhys + 0x50u);
                uint gms = (uint)((ggc >> 8) & 0xFFu);
                ulong stolenBytes = 0UL;
                if (gms >= 0x01u && gms <= 0x10u)
                {
                    stolenBytes = (ulong)gms * (32UL * 1024UL * 1024UL);
                }
                else if (gms >= 0xF0u && gms <= 0xFEu)
                {
                    stolenBytes = (ulong)(gms - 0xEFu) * (4UL * 1024UL * 1024UL);
                }
                if (stolenBase != 0UL &&
                    stolenBytes >= 4UL * 1024UL * 1024UL &&
                    stolenBytes <= 256UL * 1024UL * 1024UL &&
                    AcpiIommu.TryRegisterSyntheticRmrr(desc.Segment, desc.Bdf, stolenBase, stolenBase + stolenBytes - 1UL))
                {
                    hasRmrr = true;
                }
            }
            desc.HasRmrr = hasRmrr ? (byte)1 : (byte)0;
            desc.VirtioCapFlags = 0;
            desc.VirtioCommonBar = 0xFF;
            desc.VirtioNotifyBar = 0xFF;
            desc.VirtioDeviceCfgBar = 0xFF;
            desc.VirtioCommonOffset = 0u;
            desc.VirtioNotifyOffset = 0u;
            desc.VirtioNotifyMultiplier = 0u;
            desc.VirtioDeviceCfgOffset = 0u;

            ushort origCmd = KernelPlatform.ReadMmioU16(ecamFuncPhys + RegCommand);
            ushort safeOffCmd = hasRmrr
                ? (ushort)((origCmd & ~(CmdIoSpace | CmdMemorySpace)) | CmdIntxDisable)
                : (ushort)((origCmd & ~(CmdIoSpace | CmdMemorySpace | CmdBusMaster)) | CmdIntxDisable);
            KernelPlatform.WriteMmioU16(ecamFuncPhys + RegCommand, safeOffCmd);

            for (int bar = 0; bar < 6; bar++)
            {
                uint barOff = RegBar0 + ((uint)bar * 4u);
                uint lowOrig = KernelPlatform.ReadMmioU32(ecamFuncPhys + barOff);
                if ((lowOrig & 1u) != 0u)
                {
                    continue;
                }

                uint memType = (lowOrig >> 1) & 0x3u;
                bool isPrefetchable = (lowOrig & 0x08u) != 0u;
                if (memType == 2u && bar < 5)
                {
                    uint highOrig = KernelPlatform.ReadMmioU32(ecamFuncPhys + barOff + 4u);
                    ulong basePhys = ((ulong)highOrig << 32) | (ulong)(lowOrig & ~0xFu);
                    if (basePhys < MaxRing3BarPhys)
                    {
                        KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff, 0xFFFF_FFFFu);
                        KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff + 4u, 0xFFFF_FFFFu);
                        uint lowMask = KernelPlatform.ReadMmioU32(ecamFuncPhys + barOff);
                        uint highMask = KernelPlatform.ReadMmioU32(ecamFuncPhys + barOff + 4u);
                        KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff, lowOrig);
                        KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff + 4u, highOrig);

                        ulong mask64 = ((ulong)highMask << 32) | (ulong)(lowMask & ~0xFu);
                        if ((lowMask & 1u) == 0u && mask64 != 0UL)
                        {
                            ulong size = (~mask64) + 1UL;
                            if ((size & (size - 1UL)) == 0UL)
                            {
                                ulong alignedSize = (size + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL);
                                if (alignedSize >= PageTables.Page4K && alignedSize <= MaxBarByteSize)
                                {
                                    desc.BarBasePhys[bar] = basePhys;
                                    desc.BarByteSize[bar] = alignedSize;
                                    desc.Bar64BitMask |= (byte)(1u << bar);
                                    if (isPrefetchable)
                                    {
                                        desc.BarPrefetchableMask |= (byte)(1u << bar);
                                    }
                                }
                            }
                        }
                    }
                    bar++;
                }
                else if (memType == 0u)
                {
                    ulong basePhys = lowOrig & ~0xFu;
                    KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff, 0xFFFF_FFFFu);
                    uint lowMask = KernelPlatform.ReadMmioU32(ecamFuncPhys + barOff);
                    KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff, lowOrig);

                    if ((lowMask & 1u) == 0u && (lowMask & ~0xFu) != 0u)
                    {
                        ulong mask64 = 0xFFFF_FFFF_0000_0000UL | (ulong)(lowMask & ~0xFu);
                        ulong size = (~mask64) + 1UL;
                        if ((size & (size - 1UL)) == 0UL)
                        {
                            ulong alignedSize = (size + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL);
                            if (alignedSize >= PageTables.Page4K && alignedSize <= MaxBarByteSize)
                            {
                                desc.BarBasePhys[bar] = basePhys;
                                desc.BarByteSize[bar] = alignedSize;
                                if (isPrefetchable)
                                {
                                    desc.BarPrefetchableMask |= (byte)(1u << bar);
                                }
                            }
                        }
                    }
                }
            }

            ushort status = KernelPlatform.ReadMmioU16(ecamFuncPhys + RegStatus);
            if ((status & StatusCapList) != 0)
            {
                byte capOff = (byte)(KernelPlatform.ReadMmioU8(ecamFuncPhys + RegCapPtr) & 0xFC);
                int hops = 0;
                while (capOff >= 0x40 && hops < MaxCapHops)
                {
                    byte capId = KernelPlatform.ReadMmioU8(ecamFuncPhys + capOff);
                    byte nextOff = (byte)(KernelPlatform.ReadMmioU8(ecamFuncPhys + capOff + 1u) & 0xFC);

                    if (capId == CapIdMsi && desc.MsiCapOffset == 0)
                    {
                        desc.MsiCapOffset = capOff;
                        ushort msiCtrl = KernelPlatform.ReadMmioU16(ecamFuncPhys + capOff + 2u);
                        KernelPlatform.WriteMmioU16(ecamFuncPhys + capOff + 2u, (ushort)(msiCtrl & ~0x0001));
                    }
                    else if (capId == CapIdPcie && desc.PcieCapOffset == 0)
                    {
                        desc.PcieCapOffset = capOff;
                        uint devCap = KernelPlatform.ReadMmioU32(ecamFuncPhys + capOff + PcieRegDevCap);
                        if ((devCap & PcieDevCapFlr) != 0u)
                        {
                            desc.HasPcieFlr = 1;
                        }
                    }
                    else if (capId == CapIdMsix && desc.MsixCapOffset == 0)
                    {
                        ushort msgCtrl = KernelPlatform.ReadMmioU16(ecamFuncPhys + capOff + 2u);
                        uint tableBir = KernelPlatform.ReadMmioU32(ecamFuncPhys + capOff + 4u);
                        uint pbaBir = KernelPlatform.ReadMmioU32(ecamFuncPhys + capOff + 8u);

                        desc.MsixCapOffset = capOff;
                        desc.MsixTableCount = (ushort)((msgCtrl & 0x07FFu) + 1u);
                        desc.MsixTableBir = (byte)(tableBir & 0x7u);
                        desc.MsixTableOffset = tableBir & ~0x7u;
                        desc.MsixPbaBir = (byte)(pbaBir & 0x7u);
                        desc.MsixPbaOffset = pbaBir & ~0x7u;

                        KernelPlatform.WriteMmioU16(ecamFuncPhys + capOff + 2u, (ushort)((msgCtrl & ~0x8000) | 0x4000));
                    }
                    else if (vendorId == PciVendorVirtio && capId == CapIdVendorSpecific)
                    {
                        byte capLen = KernelPlatform.ReadMmioU8(ecamFuncPhys + capOff + 2u);
                        if (capLen >= 16)
                        {
                            byte cfgType = KernelPlatform.ReadMmioU8(ecamFuncPhys + capOff + 3u);
                            byte bar = KernelPlatform.ReadMmioU8(ecamFuncPhys + capOff + 4u);
                            uint offset = KernelPlatform.ReadMmioU32(ecamFuncPhys + capOff + 8u);
                            if (bar < 6 && desc.BarByteSize[bar] > 0UL && (ulong)offset < desc.BarByteSize[bar])
                            {
                                if (cfgType == VirtioPciCapCommonCfg && (desc.VirtioCapFlags & 0x01) == 0)
                                {
                                    desc.VirtioCommonBar = bar;
                                    desc.VirtioCommonOffset = offset;
                                    desc.VirtioCapFlags |= 0x01;
                                }
                                else if (cfgType == VirtioPciCapNotifyCfg && capLen >= 20 && (desc.VirtioCapFlags & 0x02) == 0)
                                {
                                    desc.VirtioNotifyBar = bar;
                                    desc.VirtioNotifyOffset = offset;
                                    desc.VirtioNotifyMultiplier = KernelPlatform.ReadMmioU32(ecamFuncPhys + capOff + 16u);
                                    desc.VirtioCapFlags |= 0x02;
                                }
                                else if (cfgType == VirtioPciCapDeviceCfg && (desc.VirtioCapFlags & 0x04) == 0)
                                {
                                    desc.VirtioDeviceCfgBar = bar;
                                    desc.VirtioDeviceCfgOffset = offset;
                                    desc.VirtioCapFlags |= 0x04;
                                }
                            }
                        }
                    }

                    if (nextOff == capOff)
                    {
                        break;
                    }
                    capOff = nextOff;
                    hops++;
                }
            }

            ushort defaultDenyCmd = hasRmrr
                ? (ushort)(origCmd | CmdMemorySpace | CmdBusMaster | CmdIntxDisable)
                : (ushort)((origCmd & ~CmdBusMaster) | CmdMemorySpace | CmdIntxDisable);
            KernelPlatform.WriteMmioU16(ecamFuncPhys + RegCommand, defaultDenyCmd);
            desc.CachedPciCommand = defaultDenyCmd;
            desc.CachedCommandState = hasRmrr ? (byte)0x1F : (byte)0x1B;
        }

        /// <summary>Executes a PCIe Function Level Reset on <paramref name="dev"/> to drain all in-flight device DMA before restoring BARs and masked control state.</summary>
        /// <param name="dev">Target endpoint descriptor advertising <see cref="DeviceDescriptor.HasPcieFlr"/> without firmware RMRR continuity.</param>
        /// <returns>True when Function Level Reset ran and the endpoint returned ready with restored BARs.</returns>
        internal static bool PerformFunctionLevelReset(DeviceDescriptor* dev)
        {
            if (dev == null || dev->EcamPhys == 0UL || dev->PcieCapOffset < 0x40 || dev->HasPcieFlr == 0 || dev->HasRmrr != 0)
            {
                return false;
            }

            ulong ecam = dev->EcamPhys;
            uint pcieCap = dev->PcieCapOffset;
            ushort expectedVendor = (ushort)(dev->VendorDeviceId & 0xFFFFu);
            ushort origCmd = KernelPlatform.ReadMmioU16(ecam + RegCommand);
            ushort quiesceCmd = (ushort)((origCmd & ~CmdBusMaster) | CmdIntxDisable);
            KernelPlatform.WriteMmioU16(ecam + RegCommand, quiesceCmd);

            uint* savedBars = stackalloc uint[6];
            for (int i = 0; i < 6; i++)
            {
                savedBars[i] = KernelPlatform.ReadMmioU32(ecam + RegBar0 + ((uint)i * 4u));
            }

            for (uint spin = 0u; spin < 10_000u; spin++)
            {
                if ((KernelPlatform.ReadMmioU16(ecam + pcieCap + PcieRegDevSta) & PcieDevStaTransactionsPending) == 0u)
                {
                    break;
                }
                if ((spin & 0xFFu) == 0xFFu)
                {
                    KernelPlatform.PollIpiWhileSpinning();
                }
                KernelPlatform.SpinPause();
            }

            ushort devCtl = KernelPlatform.ReadMmioU16(ecam + pcieCap + PcieRegDevCtl);
            KernelPlatform.WriteMmioU16(ecam + pcieCap + PcieRegDevCtl, (ushort)(devCtl | PcieDevCtlInitiateFlr));

            bool ready = false;
            for (uint waitMs = 0u; waitMs <= 100u; waitMs++)
            {
                ushort vendor = KernelPlatform.ReadMmioU16(ecam + RegVendorId);
                if (vendor == expectedVendor && vendor != 0xFFFFu && vendor != 0x0001u)
                {
                    ushort sta = KernelPlatform.ReadMmioU16(ecam + pcieCap + PcieRegDevSta);
                    ushort ctl = KernelPlatform.ReadMmioU16(ecam + pcieCap + PcieRegDevCtl);
                    if ((sta & PcieDevStaTransactionsPending) == 0u && (ctl & PcieDevCtlInitiateFlr) == 0u)
                    {
                        ready = true;
                        break;
                    }
                }
                if (waitMs < 100u)
                {
                    KernelPlatform.PollIpiWhileSpinning();
                    KernelPlatform.DelayMilliseconds(1u);
                }
            }

            for (int i = 0; i < 6; i++)
            {
                KernelPlatform.WriteMmioU32(ecam + RegBar0 + ((uint)i * 4u), savedBars[i]);
            }

            KernelPlatform.WriteMmioU16(ecam + pcieCap + PcieRegDevCtl, (ushort)(devCtl & ~PcieDevCtlInitiateFlr));
            _ = DisableAtsIfPresent(ecam);
            SetMsixState(ecam, dev->MsixCapOffset, dev->MsiCapOffset, enable: false);

            ushort restoredCmd = (ushort)((origCmd & ~CmdBusMaster) | CmdMemorySpace | CmdIntxDisable);
            KernelPlatform.WriteMmioU16(ecam + RegCommand, restoredCmd);
            dev->CachedPciCommand = restoredCmd;
            dev->CachedCommandState = 0;
            return ready;
        }

        /// <summary>Updates PCI Command Memory Space, Bus Master Enable, and legacy INTx disable bits via ECAM, reusing a cached register image when available.</summary>
        /// <param name="ecamFuncPhys">Physical ECAM base address of the PCIe function, or 0 for synthetic devices.</param>
        /// <param name="cachedCmd">Cached 16-bit PCI Command register value updated in place.</param>
        /// <param name="hasCachedCmd">True when <paramref name="cachedCmd"/> holds the current register image and ECAM read can be skipped.</param>
        /// <param name="enableMemory">True to enable MMIO BAR decoding.</param>
        /// <param name="enableBusMaster">True to enable PCIe bus-master DMA.</param>
        /// <param name="disableIntx">True to mask legacy INTx pin interrupts.</param>
        internal static void UpdateCommandFlags(
            ulong ecamFuncPhys,
            ref ushort cachedCmd,
            bool hasCachedCmd,
            bool enableMemory,
            bool enableBusMaster,
            bool disableIntx)
        {
            if (ecamFuncPhys == 0)
            {
                return;
            }
            ushort cmd = hasCachedCmd ? cachedCmd : KernelPlatform.ReadMmioU16(ecamFuncPhys + RegCommand);
            if (enableMemory)
            {
                cmd |= CmdMemorySpace;
            }
            else
            {
                cmd &= unchecked((ushort)~CmdMemorySpace);
            }
            if (enableBusMaster)
            {
                cmd |= CmdBusMaster;
            }
            else
            {
                cmd &= unchecked((ushort)~CmdBusMaster);
            }
            if (disableIntx)
            {
                cmd |= CmdIntxDisable;
            }
            cachedCmd = cmd;
            KernelPlatform.WriteMmioU16(ecamFuncPhys + RegCommand, cmd);
        }

        /// <summary>Updates PCI Command Memory Space, Bus Master Enable, and legacy INTx disable bits via ECAM.</summary>
        /// <param name="ecamFuncPhys">Physical ECAM base address of the PCIe function, or 0 for synthetic devices.</param>
        /// <param name="enableMemory">True to enable MMIO BAR decoding.</param>
        /// <param name="enableBusMaster">True to enable PCIe bus-master DMA.</param>
        /// <param name="disableIntx">True to mask legacy INTx pin interrupts.</param>
        internal static void SetCommandFlags(ulong ecamFuncPhys, bool enableMemory, bool enableBusMaster, bool disableIntx)
        {
            ushort cmd = 0;
            UpdateCommandFlags(ecamFuncPhys, ref cmd, hasCachedCmd: false, enableMemory, enableBusMaster, disableIntx);
        }

        /// <summary>Enables PCIe MSI-X with Function Mask asserted while disabling legacy MSI so hardware MSI-X Table SRAM accepts writes safely.</summary>
        /// <param name="ecamFuncPhys">Physical ECAM base address of the PCIe function, or 0 for synthetic devices.</param>
        /// <param name="msixCapOffset">Byte offset of the MSI-X capability structure.</param>
        /// <param name="msiCapOffset">Optional byte offset of legacy MSI capability to keep disabled.</param>
        internal static void ArmMsixFunctionMasked(ulong ecamFuncPhys, byte msixCapOffset, byte msiCapOffset)
        {
            if (ecamFuncPhys == 0)
            {
                return;
            }
            if (msiCapOffset >= 0x40)
            {
                ushort msiCtrl = KernelPlatform.ReadMmioU16(ecamFuncPhys + msiCapOffset + 2u);
                KernelPlatform.WriteMmioU16(ecamFuncPhys + msiCapOffset + 2u, (ushort)(msiCtrl & ~0x0001));
            }
            if (msixCapOffset >= 0x40)
            {
                ushort ctrl = KernelPlatform.ReadMmioU16(ecamFuncPhys + msixCapOffset + 2u);
                KernelPlatform.WriteMmioU16(ecamFuncPhys + msixCapOffset + 2u, (ushort)((ctrl | 0x8000u) | 0x4000u));
            }
        }

        /// <summary>Enables or disables PCIe MSI-X delivery in the endpoint's MSI-X capability register.</summary>
        /// <param name="ecamFuncPhys">Physical ECAM base address of the PCIe function, or 0 for synthetic devices.</param>
        /// <param name="msixCapOffset">Byte offset of the MSI-X capability structure.</param>
        /// <param name="msiCapOffset">Optional byte offset of legacy MSI capability to keep disabled.</param>
        /// <param name="enable">True to enable unmasked MSI-X delivery, or false to disable and mask MSI-X.</param>
        internal static void SetMsixState(ulong ecamFuncPhys, byte msixCapOffset, byte msiCapOffset, bool enable)
        {
            if (ecamFuncPhys == 0)
            {
                return;
            }
            if (msiCapOffset >= 0x40)
            {
                ushort msiCtrl = KernelPlatform.ReadMmioU16(ecamFuncPhys + msiCapOffset + 2u);
                KernelPlatform.WriteMmioU16(ecamFuncPhys + msiCapOffset + 2u, (ushort)(msiCtrl & ~0x0001));
            }
            if (msixCapOffset >= 0x40)
            {
                ushort ctrl = KernelPlatform.ReadMmioU16(ecamFuncPhys + msixCapOffset + 2u);
                if (enable)
                {
                    ctrl = (ushort)((ctrl | 0x8000u) & ~0x4000u);
                }
                else
                {
                    ctrl = (ushort)((ctrl & ~0x8000u) | 0x4000u);
                }
                KernelPlatform.WriteMmioU16(ecamFuncPhys + msixCapOffset + 2u, ctrl);
            }
        }

        /// <summary>Locates the first PCI capability with <paramref name="targetCapId"/> on an ECAM function.</summary>
        /// <param name="ecamFuncPhys">Physical ECAM base address of the PCIe function.</param>
        /// <param name="targetCapId">PCI Capability ID (for example <see cref="CapIdMsi"/>).</param>
        /// <returns>Byte offset of the matching capability header, or 0 if absent.</returns>
        internal static byte FindCapability(ulong ecamFuncPhys, byte targetCapId)
        {
            if (ecamFuncPhys == 0)
            {
                return 0;
            }
            ushort status = KernelPlatform.ReadMmioU16(ecamFuncPhys + RegStatus);
            if ((status & StatusCapList) == 0)
            {
                return 0;
            }
            byte capOff = (byte)(KernelPlatform.ReadMmioU8(ecamFuncPhys + RegCapPtr) & 0xFC);
            int hops = 0;
            while (capOff >= 0x40 && hops < MaxCapHops)
            {
                byte capId = KernelPlatform.ReadMmioU8(ecamFuncPhys + capOff);
                if (capId == targetCapId)
                {
                    return capOff;
                }
                byte nextOff = (byte)(KernelPlatform.ReadMmioU8(ecamFuncPhys + capOff + 1u) & 0xFC);
                if (nextOff == capOff)
                {
                    break;
                }
                capOff = nextOff;
                hops++;
            }
            return 0;
        }

        /// <summary>Walks the PCIe Extended Capability chain on <paramref name="ecamFuncPhys"/> and explicitly clears ATS Enable if an Address Translation Services capability exists.</summary>
        /// <param name="ecamFuncPhys">Physical base address of the endpoint's 4 KB ECAM function space.</param>
        /// <returns>True when an ATS Extended Capability was discovered and forced disabled.</returns>
        internal static bool DisableAtsIfPresent(ulong ecamFuncPhys)
        {
            if (ecamFuncPhys == 0UL)
            {
                return false;
            }
            uint extOff = ExtCapBaseOffset;
            int hops = 0;
            while (extOff >= ExtCapBaseOffset && extOff <= 0xFF8u && (extOff & 3u) == 0u && hops < MaxExtCapHops)
            {
                uint header = KernelPlatform.ReadMmioU32(ecamFuncPhys + extOff);
                if (header == 0u || header == 0xFFFF_FFFFu)
                {
                    return false;
                }
                ushort capId = (ushort)(header & 0xFFFFu);
                if (capId == ExtCapIdAts)
                {
                    ushort atsCtrl = KernelPlatform.ReadMmioU16(ecamFuncPhys + extOff + 6u);
                    if ((atsCtrl & AtsCtrlEnableBit) != 0u)
                    {
                        KernelPlatform.WriteMmioU16(ecamFuncPhys + extOff + 6u, (ushort)(atsCtrl & ~AtsCtrlEnableBit));
                        _ = KernelPlatform.ReadMmioU16(ecamFuncPhys + extOff + 6u);
                    }
                    return true;
                }
                uint nextOff = (header >> 20) & 0xFFCu;
                if (nextOff == 0u || nextOff == extOff)
                {
                    return false;
                }
                extOff = nextOff;
                hops++;
            }
            return false;
        }

        /// <summary>Programs a 32-bit or 64-bit PCI MSI capability structure via ECAM for remapped or IOMMU event interrupts.</summary>
        /// <param name="ecamFuncPhys">Physical ECAM base address of the PCIe function.</param>
        /// <param name="msiCapOffset">Byte offset of the MSI capability header.</param>
        /// <param name="msgAddrLow">Lower 32-bit MSI target address.</param>
        /// <param name="msgAddrHigh">Upper 32-bit MSI target address when 64-bit addressing is supported.</param>
        /// <param name="msgData">16-bit MSI message data payload.</param>
        /// <param name="enable">True to unmask and enable MSI delivery, or false to disable MSI.</param>
        internal static void ProgramMsiCapability(
            ulong ecamFuncPhys,
            byte msiCapOffset,
            uint msgAddrLow,
            uint msgAddrHigh,
            ushort msgData,
            bool enable)
        {
            if (ecamFuncPhys == 0 || msiCapOffset < 0x40)
            {
                return;
            }
            ushort ctrl = KernelPlatform.ReadMmioU16(ecamFuncPhys + msiCapOffset + 2u);
            bool is64Bit = (ctrl & 0x0080u) != 0u;
            bool hasPerVectorMask = (ctrl & 0x0100u) != 0u;
            ushort disabledCtrl = (ushort)(ctrl & ~0x0071u);
            KernelPlatform.WriteMmioU16(ecamFuncPhys + msiCapOffset + 2u, disabledCtrl);

            if (!enable)
            {
                if (hasPerVectorMask)
                {
                    KernelPlatform.WriteMmioU32(ecamFuncPhys + msiCapOffset + (is64Bit ? 16u : 12u), 0xFFFF_FFFFu);
                }
                return;
            }

            KernelPlatform.WriteMmioU32(ecamFuncPhys + msiCapOffset + 4u, msgAddrLow);
            if (is64Bit)
            {
                KernelPlatform.WriteMmioU32(ecamFuncPhys + msiCapOffset + 8u, msgAddrHigh);
                KernelPlatform.WriteMmioU16(ecamFuncPhys + msiCapOffset + 12u, msgData);
                if (hasPerVectorMask)
                {
                    KernelPlatform.WriteMmioU32(ecamFuncPhys + msiCapOffset + 16u, 0u);
                }
            }
            else
            {
                KernelPlatform.WriteMmioU16(ecamFuncPhys + msiCapOffset + 8u, msgData);
                if (hasPerVectorMask)
                {
                    KernelPlatform.WriteMmioU32(ecamFuncPhys + msiCapOffset + 12u, 0u);
                }
            }
            KernelPlatform.WriteMmioU16(ecamFuncPhys + msiCapOffset + 2u, (ushort)(disabledCtrl | 0x0001u));
        }

        /// <summary>Determines whether a 4 KB page at <paramref name="pageOffsetInBar"/> overlaps the device MSI-X Table or PBA.</summary>
        /// <param name="dev">Device descriptor containing parsed MSI-X BAR indices and offsets.</param>
        /// <param name="barIndex">PCI BAR index (0..5) being mapped.</param>
        /// <param name="pageOffsetInBar">4 KB-aligned byte offset inside <paramref name="barIndex"/>.</param>
        /// <returns>True when the page overlaps kernel-mediated MSI-X Table or PBA storage and must stay unmapped in Ring 3.</returns>
        internal static bool DoesPageOverlapMsix(in DeviceDescriptor dev, uint barIndex, ulong pageOffsetInBar)
        {
            if (dev.MsixCapOffset == 0 || dev.MsixTableCount == 0)
            {
                return false;
            }

            ulong pageStart = pageOffsetInBar;
            ulong pageEnd = pageStart + PageTables.Page4K;

            if (dev.MsixTableBir == barIndex)
            {
                ulong tableStart = dev.MsixTableOffset;
                ulong tableEnd = tableStart + ((ulong)dev.MsixTableCount * 16UL);
                if (pageStart < tableEnd && tableStart < pageEnd)
                {
                    return true;
                }
            }

            if (dev.MsixPbaBir == barIndex)
            {
                ulong pbaStart = dev.MsixPbaOffset;
                ulong pbaBytes = (((ulong)dev.MsixTableCount + 63UL) >> 6) * 8UL;
                if (pbaBytes < 8UL)
                {
                    pbaBytes = 8UL;
                }
                ulong pbaEnd = pbaStart + pbaBytes;
                if (pageStart < pbaEnd && pbaStart < pageEnd)
                {
                    return true;
                }
            }

            return false;
        }
    }
}
