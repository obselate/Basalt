using Basalt.Kernel.Arch.X86_64;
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

        /// <summary>PCI Capability ID for legacy MSI.</summary>
        internal const byte CapIdMsi = 0x05;

        /// <summary>PCI Capability ID for MSI-X.</summary>
        internal const byte CapIdMsix = 0x11;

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

        /// <summary>Maximum physical PCIe BAR address accepted for 64-bit Ring-3 MMIO mapping (64 TiB).</summary>
        internal const ulong MaxRing3BarPhys = 1UL << 46;

        /// <summary>Maximum PCIe BAR aperture size accepted during discovery (64 GiB resizable BAR floor).</summary>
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
            }
            return discovered;
        }

        /// <summary>Sizes 32-bit and 64-bit Memory BARs, parses MSI and MSI-X capabilities, and disables bus-master DMA on an endpoint.</summary>
        /// <param name="ecamFuncPhys">Physical base address of the endpoint's 4 KiB ECAM function space.</param>
        /// <param name="desc">Device descriptor populated with BAR geometry and MSI-X metadata.</param>
        internal static void ProbeBarsAndCapabilities(ulong ecamFuncPhys, ref DeviceDescriptor desc)
        {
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
                    if (basePhys != 0 && basePhys < MaxRing3BarPhys)
                    {
                        KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff, 0xFFFF_FFFFu);
                        KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff + 4u, 0xFFFF_FFFFu);
                        uint lowMask = KernelPlatform.ReadMmioU32(ecamFuncPhys + barOff);
                        uint highMask = KernelPlatform.ReadMmioU32(ecamFuncPhys + barOff + 4u);
                        KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff, lowOrig);
                        KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff + 4u, highOrig);

                        ulong mask64 = ((ulong)highMask << 32) | (ulong)(lowMask & ~0xFu);
                        if (mask64 != 0)
                        {
                            ulong size = (~mask64) + 1UL;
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
                    bar++;
                }
                else if (memType == 0u)
                {
                    ulong basePhys = lowOrig & ~0xFu;
                    if (basePhys != 0)
                    {
                        KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff, 0xFFFF_FFFFu);
                        uint lowMask = KernelPlatform.ReadMmioU32(ecamFuncPhys + barOff);
                        KernelPlatform.WriteMmioU32(ecamFuncPhys + barOff, lowOrig);

                        ulong mask64 = 0xFFFF_FFFF_0000_0000UL | (ulong)(lowMask & ~0xFu);
                        if ((lowMask & ~0xFu) != 0u)
                        {
                            ulong size = (~mask64) + 1UL;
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

        /// <summary>Determines whether a 4 KiB page at <paramref name="pageOffsetInBar"/> overlaps the device MSI-X Table or PBA.</summary>
        /// <param name="dev">Device descriptor containing parsed MSI-X BAR indices and offsets.</param>
        /// <param name="barIndex">PCI BAR index (0..5) being mapped.</param>
        /// <param name="pageOffsetInBar">4 KiB-aligned byte offset inside <paramref name="barIndex"/>.</param>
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
