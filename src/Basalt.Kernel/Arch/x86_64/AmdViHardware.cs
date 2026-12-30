using Basalt.Kernel.Io;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Implements AMD-Vi (IVRS) hardware MMIO initialization, default-deny DTEs, Command Buffer invalidation, per-BDF IRTEs, and Event Log fault handling.</summary>
    internal static unsafe class AmdViHardware
    {
        /// <summary>AMD-Vi Device Table Base Address Register MMIO offset.</summary>
        private const uint RegDevTabBase = 0x0000u;

        /// <summary>AMD-Vi Command Buffer Base Address Register MMIO offset.</summary>
        private const uint RegCmdBufBase = 0x0008u;

        /// <summary>AMD-Vi Event Log Base Address Register MMIO offset.</summary>
        private const uint RegEvtLogBase = 0x0010u;

        /// <summary>AMD-Vi Control Register MMIO offset.</summary>
        private const uint RegControl = 0x0018u;

        /// <summary>AMD-Vi Extended Feature Register MMIO offset.</summary>
        private const uint RegExtFeatures = 0x0030u;

        /// <summary>AMD-Vi Command Buffer Head Pointer Register MMIO offset.</summary>
        private const uint RegCmdBufHead = 0x2000u;

        /// <summary>AMD-Vi Command Buffer Tail Pointer Register MMIO offset.</summary>
        private const uint RegCmdBufTail = 0x2008u;

        /// <summary>AMD-Vi Event Log Head Pointer Register MMIO offset.</summary>
        private const uint RegEvtLogHead = 0x2010u;

        /// <summary>AMD-Vi Event Log Tail Pointer Register MMIO offset.</summary>
        private const uint RegEvtLogTail = 0x2018u;

        /// <summary>AMD-Vi Status Register MMIO offset.</summary>
        private const uint RegStatus = 0x2020u;

        /// <summary>AMD-Vi Control Register IOMMU Enable bit (bit 0).</summary>
        private const ulong CtrlIommuEn = 1UL << 0;

        /// <summary>AMD-Vi Control Register Event Log Enable bit (bit 2).</summary>
        private const ulong CtrlEventLogEn = 1UL << 2;

        /// <summary>AMD-Vi Control Register Event Log Interrupt Enable bit (bit 3).</summary>
        private const ulong CtrlEventIntEn = 1UL << 3;

        /// <summary>AMD-Vi Control Register Command Buffer Enable bit (bit 12).</summary>
        private const ulong CtrlCmdBufEn = 1UL << 12;

        /// <summary>AMD-Vi Control Register Guest APIC 128-bit IRTE Enable bit (bit 17).</summary>
        private const ulong CtrlGaEn = 1UL << 17;

        /// <summary>AMD-Vi Control Register x2APIC Extended Interrupt Mode Enable bit (bit 50).</summary>
        private const ulong CtrlXtEn = 1UL << 50;

        /// <summary>AMD-Vi Control Register Extended Interrupt Capability Enable bit (bit 51).</summary>
        private const ulong CtrlIntCapXtEn = 1UL << 51;

        /// <summary>AMD-Vi Extended Interrupt Capability Event Log Interrupt Control Register MMIO offset.</summary>
        private const uint RegIntCapXtEvt = 0x0170u;

        /// <summary>AMD-Vi Extended Feature Register x2APIC Support bit (bit 2).</summary>
        private const ulong EfrXtSup = 1UL << 2;

        /// <summary>AMD-Vi Extended Feature Register Invalidate All Command Support bit (bit 6).</summary>
        private const ulong EfrIaSup = 1UL << 6;

        /// <summary>AMD-Vi Extended Feature Register Guest APIC 128-bit IRTE Support bit (bit 7).</summary>
        private const ulong EfrGaSup = 1UL << 7;

        /// <summary>AMD-Vi Command opcode for COMPLETION_WAIT (0x1).</summary>
        private const ulong CmdCompletionWait = 1UL << 60;

        /// <summary>AMD-Vi Command opcode for INVALIDATE_DEVTAB_ENTRY (0x2).</summary>
        private const ulong CmdInvalDevTab = 2UL << 60;

        /// <summary>AMD-Vi Command opcode for INVALIDATE_IOMMU_PAGES (0x3).</summary>
        private const ulong CmdInvalIommuPages = 3UL << 60;

        /// <summary>AMD-Vi Command opcode for INVALIDATE_INTERRUPT_TABLE (0x5).</summary>
        private const ulong CmdInvalIntTable = 5UL << 60;

        /// <summary>AMD-Vi Command opcode for INVALIDATE_IOMMU_ALL (0x8).</summary>
        private const ulong CmdInvalIommuAll = 8UL << 60;

        /// <summary>AMD-Vi DTE Interrupt Control field value 10b enabling Interrupt Remapping via IntTabRootPtr.</summary>
        private const ulong DteIntCtlRemap = 2UL << 60;

        /// <summary>AMD-Vi DTE IntTabLen encoding 6 for 64 interrupt remapping table entries per device.</summary>
        private const ulong DteIntTabLen64 = 6UL << 1;

        /// <summary>AMD-Vi DTE 64-byte aligned Interrupt Table Root Pointer mask (bits [51:6]).</summary>
        private const ulong DteIntTabAddrMask = 0x000F_FFFF_FFFF_FFC0UL;

        /// <summary>Reserved AMD-Vi domain identifier assigned to default-deny DTEs so it never aliases active device domain IDs.</summary>
        private const ulong DefaultDenyDomainId = 0xFFFFUL;

        /// <summary>AMD-Vi INVALIDATE_IOMMU_PAGES full-domain address operand (S=1, PDE=1, all pages).</summary>
        private const ulong FullDomainInvalAddr = 0x7FFF_FFFF_FFFF_F000UL | 3UL;

        /// <summary>Initializes all discovered AMD-Vi IVHD hardware units with default-deny DTEs, Command Buffer, Event Log MSI, and per-device IRTE tables.</summary>
        /// <returns>True when at least one AMD-Vi unit activated DMA Translation and Interrupt Remapping cleanly.</returns>
        internal static bool InitializeUnits()
        {
            uint unitLimit = AcpiIommu.IvhdCount < IommuHardware.MaxUnits ? AcpiIommu.IvhdCount : (uint)IommuHardware.MaxUnits;
            uint bspApic = AcpiMadt.BspApicId;

            for (uint u = 0; u < unitLimit; u++)
            {
                IvrsIvhdUnit* ivhd = AcpiIommu.GetIvhdUnit(u);
                ulong mmio = ivhd->IommuBasePhys;
                if (mmio == 0 || (mmio & 0xFFFUL) != 0)
                {
                    continue;
                }

                for (ulong pageOff = 0; pageOff < 0x4000UL; pageOff += PageTables.Page4K)
                {
                    PageTables.MapKernelMmio4K(mmio + pageOff);
                }
                KernelPlatform.FlushTlbGlobal();

                ulong efr = KernelPlatform.ReadMmioU64(mmio + RegExtFeatures);
                bool useXt = LocalApic.UseX2Apic && (efr & EfrXtSup) != 0UL;
                bool useGaXt = useXt && (efr & EfrGaSup) != 0UL;
                if (bspApic >= 0x100u && !useXt)
                {
                    return false;
                }

                ulong devTabPhys = PhysicalAllocator.AllocZeroFrame2M();
                ulong dummyRootPhys = PhysicalAllocator.AllocZeroFrame4K();
                ulong cmdBufPhys = PhysicalAllocator.AllocZeroFrame4K();
                ulong evtLogPhys = PhysicalAllocator.AllocZeroFrame4K();
                ulong waitStatPhys = PhysicalAllocator.AllocZeroFrame4K();
                if (devTabPhys == 0 || dummyRootPhys == 0 || cmdBufPhys == 0 || evtLogPhys == 0 || waitStatPhys == 0)
                {
                    return false;
                }

                for (uint p = 0; p < 512u; p++)
                {
                    if (!IommuDomainStore.RegisterPermanentHardwareFrame(devTabPhys + ((ulong)p * PageTables.Page4K)))
                    {
                        return false;
                    }
                }
                if (!IommuDomainStore.RegisterPermanentHardwareFrame(dummyRootPhys) ||
                    !IommuDomainStore.RegisterPermanentHardwareFrame(cmdBufPhys) ||
                    !IommuDomainStore.RegisterPermanentHardwareFrame(evtLogPhys) ||
                    !IommuDomainStore.RegisterPermanentHardwareFrame(waitStatPhys))
                {
                    return false;
                }

                HardwareIommuUnitState* st = IommuHardware.GetUnitPtr(IommuHardware.ActiveUnitCount);
                *st = default;
                st->Active = 1u;
                st->Segment = ivhd->Segment;
                st->IommuPciBdf = ivhd->DeviceId;
                st->Coherent = 1;
                st->UseEim = useGaXt ? (byte)1 : (byte)0;
                st->MmioBasePhys = mmio;
                st->RootTablePhys = devTabPhys;
                st->DummyRootPhys = dummyRootPhys;
                st->QiRingPhys = cmdBufPhys;
                st->QiStatusPhys = waitStatPhys;
                st->EventLogPhys = evtLogPhys;

                ulong defaultDenyDte0 = 0x3UL | (4UL << 9) | (dummyRootPhys & PageTables.AddrMask);
                ulong* dteBase = (ulong*)KernelPlatform.PhysToVirt(devTabPhys);
                for (uint bdf = 0; bdf < 65536u; bdf++)
                {
                    ulong* dte = dteBase + (bdf * 4u);
                    if (bdf == ivhd->DeviceId)
                    {
                        dte[0] = 0UL;
                        dte[1] = 0UL;
                        dte[2] = 0UL;
                        dte[3] = 0UL;
                    }
                    else
                    {
                        dte[0] = defaultDenyDte0;
                        dte[1] = DefaultDenyDomainId;
                        dte[2] = 1UL;
                        dte[3] = 0UL;
                    }
                }

                uint curUnitIdx = IommuHardware.ActiveUnitCount;
                for (uint d = 1u; d <= (uint)IommuDomainStore.MaxDevices; d++)
                {
                    DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(d);
                    if (dev->Active == 0 || dev->UnitIndex != curUnitIdx || dev->Bdf == ivhd->DeviceId)
                    {
                        continue;
                    }
                    if (dev->MsixCapOffset != 0 || dev->MsiCapOffset != 0)
                    {
                        ulong intTabPage = PhysicalAllocator.AllocZeroFrame4K();
                        if (intTabPage == 0UL)
                        {
                            return false;
                        }
                        if (!IommuDomainStore.RegisterPermanentHardwareFrame(intTabPage))
                        {
                            PhysicalAllocator.FreeFrame4K(intTabPage);
                            return false;
                        }
                        dev->AmdIntTabPhys = intTabPage;
                    }
                    if (dev->HasRmrr != 0)
                    {
                        if (!IommuDomainStore.TryBuildPermanentRmrrSlpt(dev, IommuBackendKind.AmdVi, slptLevels: 4, coherent: true, out ulong rmrrRoot))
                        {
                            return false;
                        }
                        ulong* dte = dteBase + ((uint)dev->Bdf * 4u);
                        dte[0] = 0x3UL | (4UL << 9) | (rmrrRoot & PageTables.AddrMask) | (3UL << 61);
                        dte[1] = dev->DomainId;
                    }
                }

                bool useIntCapXtEvt = bspApic >= 0x100u && useXt;
                if (AcpiIommu.TryResolveEcamAddress(
                    ivhd->Segment,
                    (byte)(ivhd->DeviceId >> 8),
                    (byte)((ivhd->DeviceId >> 3) & 0x1F),
                    (byte)(ivhd->DeviceId & 0x7),
                    0u,
                    out ulong iommuEcamPhys))
                {
                    PciConfig.SetCommandFlags(iommuEcamPhys, enableMemory: true, enableBusMaster: true, disableIntx: true);
                    byte msiCap = PciConfig.FindCapability(iommuEcamPhys, PciConfig.CapIdMsi);
                    if (msiCap >= 0x40)
                    {
                        if (useIntCapXtEvt)
                        {
                            PciConfig.ProgramMsiCapability(iommuEcamPhys, msiCap, 0u, 0u, 0, enable: false);
                        }
                        else
                        {
                            uint msiAddrLow = 0xFEE0_0000u | ((bspApic & 0xFFu) << 12);
                            PciConfig.ProgramMsiCapability(iommuEcamPhys, msiCap, msiAddrLow, 0u, LocalApic.VectorIommuFault, enable: true);
                        }
                    }
                    else if (!useIntCapXtEvt && bspApic >= 0x100u)
                    {
                        return false;
                    }
                }

                KernelPlatform.WriteMmioU64(mmio + RegControl, 0UL);
                KernelPlatform.WriteMmioU64(mmio + RegDevTabBase, (devTabPhys & PageTables.AddrMask) | 0x1FFUL);
                KernelPlatform.WriteMmioU64(mmio + RegCmdBufBase, (cmdBufPhys & PageTables.AddrMask) | (8UL << 56));
                KernelPlatform.WriteMmioU64(mmio + RegEvtLogBase, (evtLogPhys & PageTables.AddrMask) | (8UL << 56));
                KernelPlatform.WriteMmioU64(mmio + RegCmdBufHead, 0UL);
                KernelPlatform.WriteMmioU64(mmio + RegCmdBufTail, 0UL);
                KernelPlatform.WriteMmioU64(mmio + RegEvtLogHead, 0UL);
                KernelPlatform.WriteMmioU64(mmio + RegEvtLogTail, 0UL);
                KernelPlatform.WriteMmioU64(mmio + RegStatus, 0xFFFF_FFFF_FFFF_FFFFUL);

                ulong ctrl = CtrlIommuEn | CtrlEventLogEn | CtrlEventIntEn | CtrlCmdBufEn;
                if (useIntCapXtEvt)
                {
                    ulong evtIntCap = ((ulong)(bspApic & 0x00FF_FFFFu) << 2)
                        | ((ulong)LocalApic.VectorIommuFault << 32)
                        | ((ulong)(bspApic >> 24) << 56);
                    KernelPlatform.WriteMmioU64(mmio + RegIntCapXtEvt, evtIntCap);
                    ctrl |= CtrlXtEn | CtrlIntCapXtEn;
                }
                if (useGaXt)
                {
                    ctrl |= CtrlGaEn | CtrlXtEn;
                }
                KernelPlatform.WriteMmioU64(mmio + RegControl, ctrl);

                if ((efr & EfrIaSup) != 0UL)
                {
                    EnqueueCommand(st, CmdInvalIommuAll, 0UL);
                }
                else
                {
                    EnqueueCommand(st, CmdInvalDevTab, 0UL);
                }
                if (!CommitAndWait(st))
                {
                    return false;
                }

                IommuHardware.ActiveUnitCount++;
            }

            if (IommuHardware.ActiveUnitCount == 0)
            {
                return false;
            }

            IommuDomainStore.ActivateHardware(IommuBackendKind.AmdVi, slptLevels: 4, agawCode: 2, coherent: true);
            return true;
        }

        /// <summary>Updates the AMD-Vi DTE for <paramref name="bdf"/> and executes synchronous DTE and IOTLB invalidation under IommuHwLock.</summary>
        /// <param name="unit">Target AMD-Vi unit state.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="domainId">Non-zero hardware domain identifier (1..32), or 0 when clearing.</param>
        /// <param name="slptRootPhys">4 KB physical address of the AMD-Vi 4-level host page table root, or 0 when clearing.</param>
        /// <param name="present">True to enable DMA translation for <paramref name="slptRootPhys"/>, false to revert to default-deny or IVMD unity fallback.</param>
        /// <param name="allowRmrrFallback">True to restore a non-quarantined device's permanent IVMD unity SLPT when <paramref name="present"/> is false.</param>
        /// <returns>True once COMPLETION_WAIT confirmed hardware completion.</returns>
        internal static bool WriteDteAndFlushLocked(
            HardwareIommuUnitState* unit,
            ushort bdf,
            ushort domainId,
            ulong slptRootPhys,
            bool present,
            bool allowRmrrFallback)
        {
            if (bdf == unit->IommuPciBdf)
            {
                return false;
            }

            ulong* dte = GetDtePtr(unit, bdf);
            DeviceDescriptor* dev = (domainId >= 1 && domainId <= (uint)IommuDomainStore.MaxDevices)
                ? IommuDomainStore.GetDevicePtr(domainId)
                : null;
            ulong dte0;
            ulong dte1;
            if (present && slptRootPhys != 0 && domainId != 0)
            {
                dte0 = 0x3UL | (4UL << 9) | (slptRootPhys & PageTables.AddrMask) | (3UL << 61);
                dte1 = domainId;
                if (dev != null && dev->AmdIntTabPhys != 0UL)
                {
                    dte[2] = 1UL | DteIntTabLen64 | (dev->AmdIntTabPhys & DteIntTabAddrMask) | DteIntCtlRemap;
                    dev->AmdIntTabLinked = 1;
                }
            }
            else
            {
                if (allowRmrrFallback && IommuDomainStore.TryGetDeviceRmrrFallback(unit->Segment, bdf, out ushort rmrrDom, out ulong rmrrRoot))
                {
                    dte0 = 0x3UL | (4UL << 9) | (rmrrRoot & PageTables.AddrMask) | (3UL << 61);
                    dte1 = rmrrDom;
                }
                else
                {
                    dte0 = 0x3UL | (4UL << 9) | (unit->DummyRootPhys & PageTables.AddrMask);
                    dte1 = DefaultDenyDomainId;
                }
                if (!allowRmrrFallback)
                {
                    dte[2] = 1UL;
                    if (dev != null)
                    {
                        dev->AmdIntTabLinked = 0;
                    }
                }
            }

            if (present && slptRootPhys != 0 && domainId != 0)
            {
                dte[1] = dte1;
                dte[0] = dte0;
            }
            else
            {
                dte[0] = dte0;
                dte[1] = dte1;
            }
            KernelPlatform.FlushCacheLineIfNeeded((ulong)dte, unit->Coherent != 0);

            EnqueueCommand(unit, CmdInvalDevTab | bdf, 0UL);
            if (domainId != 0)
            {
                EnqueueCommand(unit, CmdInvalIommuPages | ((ulong)domainId << 32), FullDomainInvalAddr);
            }
            bool ok = CommitAndWait(unit);
            if (!ok && present)
            {
                dte[0] = 0x3UL | (4UL << 9) | (unit->DummyRootPhys & PageTables.AddrMask);
                dte[1] = DefaultDenyDomainId;
                KernelPlatform.FlushCacheLineIfNeeded((ulong)dte, unit->Coherent != 0);
            }
            return ok;
        }

        /// <summary>Executes a synchronous AMD-Vi page-selective or domain-selective IOTLB flush under IommuHwLock.</summary>
        /// <param name="unit">Target AMD-Vi unit state.</param>
        /// <param name="domainId">Non-zero domain identifier.</param>
        /// <param name="iova">4 KB-aligned starting IOVA when invalidating a single page.</param>
        /// <param name="pageCount">Contiguous 4 KB page count (1 uses single-page flush, otherwise full-domain flush).</param>
        /// <returns>True once COMPLETION_WAIT confirmed hardware completion.</returns>
        internal static bool FlushIotlbRangeLocked(HardwareIommuUnitState* unit, ushort domainId, ulong iova, uint pageCount)
        {
            ulong addrOp = (domainId != 0 && pageCount == 1u)
                ? (iova & PageTables.AddrMask)
                : FullDomainInvalAddr;
            EnqueueCommand(unit, CmdInvalIommuPages | ((ulong)domainId << 32), addrOp);
            return CommitAndWait(unit);
        }

        /// <summary>Programs a per-BDF AMD-Vi IRTE entry, flushes the interrupt table synchronously, and updates PCIe MSI-X or MSI.</summary>
        /// <param name="unit">Target AMD-Vi unit state.</param>
        /// <param name="irteIndex">Zero-based IRTE slot index (0..63 per device).</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="cpuVector">Target CPU IDT interrupt vector.</param>
        /// <param name="msixEntryPhys">Physical address of the 16-byte MSI-X table entry, or ECAM MSI marker with bit 0 set.</param>
        /// <param name="enable">True to enable remapped delivery, false to mask and clear the IRTE.</param>
        /// <returns>True once COMPLETION_WAIT confirmed hardware completion.</returns>
        internal static bool ProgramIrteAndMsixLocked(
            HardwareIommuUnitState* unit,
            uint irteIndex,
            ushort bdf,
            byte cpuVector,
            ulong msixEntryPhys,
            bool enable)
        {
            uint devId = IommuDomainStore.FindDeviceByBdf(unit->Segment, bdf);
            if (devId == 0 || devId > (uint)IommuDomainStore.MaxDevices)
            {
                return false;
            }
            DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(devId);
            if (dev == null)
            {
                return false;
            }
            ulong intTabPhys = dev->AmdIntTabPhys;
            if (intTabPhys == 0UL)
            {
                return !enable;
            }

            IrqEventEntry* ev = IommuDomainStore.GetIrqEventPtr(irteIndex + 1u);
            uint devSlot = irteIndex & 63u;
            bool isLegacyMsi = (msixEntryPhys & 1UL) != 0UL;
            ulong ecamPhys = isLegacyMsi ? (msixEntryPhys & 0x0000_FFFF_FFFF_FFFEUL) : 0UL;
            byte msiCapOff = isLegacyMsi ? (byte)((msixEntryPhys >> 48) & 0xFFUL) : (byte)0;

            if (enable && dev->AmdIntTabLinked == 0)
            {
                ulong* dte = GetDtePtr(unit, bdf);
                dte[2] = 1UL | DteIntTabLen64 | (intTabPhys & DteIntTabAddrMask) | DteIntCtlRemap;
                KernelPlatform.FlushCacheLineIfNeeded((ulong)dte, unit->Coherent != 0);
                dev->AmdIntTabLinked = 1;
                EnqueueCommand(unit, CmdInvalDevTab | bdf, 0UL);
            }

            ulong intTabVirt = KernelPlatform.PhysToVirt(intTabPhys);
            if (!enable)
            {
                if (isLegacyMsi)
                {
                    PciConfig.ProgramMsiCapability(ecamPhys, msiCapOff, 0u, 0u, 0, enable: false);
                }
                else if (msixEntryPhys != 0 && (ev == null || ev->LastMsixEntryPhys != msixEntryPhys || ev->MsixUnmasked != 0))
                {
                    KernelPlatform.WriteMmioU32(msixEntryPhys + 12UL, 1u);
                }
                if (ev != null)
                {
                    ev->MsixUnmasked = 0;
                    if (isLegacyMsi)
                    {
                        ev->LastMsixEntryPhys = 0UL;
                    }
                }

                if (unit->UseEim != 0)
                {
                    ulong* irteGa = (ulong*)(intTabVirt + ((ulong)devSlot * 16UL));
                    irteGa[0] = 0UL;
                    irteGa[1] = 0UL;
                    KernelPlatform.FlushCacheLineIfNeeded((ulong)irteGa, unit->Coherent != 0);
                }
                else
                {
                    uint* irteBasic = (uint*)(intTabVirt + ((ulong)devSlot * 4UL));
                    *irteBasic = 0u;
                    KernelPlatform.FlushCacheLineIfNeeded((ulong)irteBasic, unit->Coherent != 0);
                }
                EnqueueCommand(unit, CmdInvalIntTable | bdf, 0UL);
                return CommitAndWait(unit);
            }

            uint onlineCpus = (CpuLocal.IsInitialized && CpuLocal.OnlineCpuCount > 0u) ? CpuLocal.OnlineCpuCount : 1u;
            uint targetCpu = irteIndex % onlineCpus;
            CpuLocalData* targetSlot = CpuLocal.IsInitialized ? CpuLocal.GetCpuSlot(targetCpu) : null;
            uint apicId = targetSlot != null ? targetSlot->ApicId : AcpiMadt.BspApicId;
            if (unit->UseEim == 0 && apicId > 0xFEu)
            {
                apicId = AcpiMadt.BspApicId;
            }
            if (!isLegacyMsi && msixEntryPhys != 0)
            {
                KernelPlatform.WriteMmioU32(msixEntryPhys + 12UL, 1u);
                if (ev != null)
                {
                    ev->MsixUnmasked = 0;
                }
            }

            if (unit->UseEim != 0)
            {
                ulong* irteGa = (ulong*)(intTabVirt + ((ulong)devSlot * 16UL));
                irteGa[1] = (ulong)cpuVector | ((ulong)(apicId >> 24) << 56);
                irteGa[0] = 1UL | ((ulong)(apicId & 0x00FF_FFFFu) << 8);
                KernelPlatform.FlushCacheLineIfNeeded((ulong)irteGa, unit->Coherent != 0);
            }
            else
            {
                uint* irteBasic = (uint*)(intTabVirt + ((ulong)devSlot * 4UL));
                *irteBasic = 1u | ((apicId & 0xFFu) << 8) | ((uint)cpuVector << 16);
                KernelPlatform.FlushCacheLineIfNeeded((ulong)irteBasic, unit->Coherent != 0);
            }

            EnqueueCommand(unit, CmdInvalIntTable | bdf, 0UL);
            bool ok = CommitAndWait(unit);
            if (!ok)
            {
                if (unit->UseEim != 0)
                {
                    ulong* irteGa = (ulong*)(intTabVirt + ((ulong)devSlot * 16UL));
                    irteGa[0] = 0UL;
                    irteGa[1] = 0UL;
                }
                else
                {
                    *(uint*)(intTabVirt + ((ulong)devSlot * 4UL)) = 0u;
                }
                return false;
            }

            uint msgAddrLow = 0xFEE0_0000u | ((apicId & 0xFFu) << 12);
            if (isLegacyMsi)
            {
                PciConfig.ProgramMsiCapability(ecamPhys, msiCapOff, msgAddrLow, 0u, (ushort)devSlot, enable: true);
            }
            else if (msixEntryPhys != 0)
            {
                KernelPlatform.WriteMmioU32(msixEntryPhys + 0UL, msgAddrLow);
                KernelPlatform.WriteMmioU32(msixEntryPhys + 4UL, 0u);
                KernelPlatform.WriteMmioU32(msixEntryPhys + 8UL, devSlot);
                if (ev != null)
                {
                    ev->LastMsixEntryPhys = msixEntryPhys;
                }
                KernelPlatform.WriteMmioU32(msixEntryPhys + 12UL, 0u);
                if (ev != null)
                {
                    ev->MsixUnmasked = 1;
                }
            }
            return true;
        }

        /// <summary>Drains AMD-Vi Event Log DMA faults in the 0xE3 ISR, quarantining faulting BDFs and queuing scheduler teardown.</summary>
        /// <param name="unit">Target AMD-Vi unit state.</param>
        internal static void DrainEventLogFaultsLocked(HardwareIommuUnitState* unit)
        {
            ulong mmio = unit->MmioBasePhys;
            uint head = (uint)(KernelPlatform.ReadMmioU64(mmio + RegEvtLogHead) & 0xFF0UL);
            uint tail = (uint)(KernelPlatform.ReadMmioU64(mmio + RegEvtLogTail) & 0xFF0UL);
            ulong evtVirt = KernelPlatform.PhysToVirt(unit->EventLogPhys);

            uint processed = 0;
            ushort lastQuarantinedSid = 0xFFFF;
            while (head != tail && processed < 256u)
            {
                ulong* ev = (ulong*)(evtVirt + head);
                ulong ev0 = ev[0];
                ulong ev1 = ev[1];
                head = (head + 16u) & 0xFF0u;
                processed++;

                byte eventCode = (byte)((ev0 >> 60) & 0x0FUL);
                byte isRead = (ev0 & (1UL << 52)) == 0UL ? (byte)1 : (byte)0;
                ulong faultIova = ev1 & ~0xFFFUL;

                if (eventCode == 0)
                {
                    continue;
                }

                ushort sid = IommuDomainStore.ResolveAmdViFaultSourceBdf(unit->Segment, eventCode, ev0);

                IommuHardware.TotalHardwareFaults++;
                IommuHardware.LastFaultBdf = sid;
                IommuHardware.LastFaultReason = eventCode;
                IommuHardware.LastFaultIova = faultIova;

                if (sid == lastQuarantinedSid)
                {
                    continue;
                }
                lastQuarantinedSid = sid;

                if (AcpiIommu.TryResolveEcamAddress(
                    unit->Segment,
                    (byte)(sid >> 8),
                    (byte)((sid >> 3) & 0x1F),
                    (byte)(sid & 0x7),
                    0u,
                    out ulong ecamPhys))
                {
                    PciConfig.SetCommandFlags(ecamPhys, enableMemory: true, enableBusMaster: false, disableIntx: true);
                }

                uint devId = IommuDomainStore.FindDeviceByBdf(unit->Segment, sid);
                ushort domId = devId != 0 && devId <= (uint)IommuDomainStore.MaxDevices ? (ushort)devId : (ushort)0;
                bool flushOk = WriteDteAndFlushLocked(unit, sid, domId, slptRootPhys: 0, present: false, allowRmrrFallback: false);
                IommuHardware.RecordPendingFaultLocked(unit->Segment, sid, eventCode, isRead, flushOk, faultIova);
            }

            if (processed > 0)
            {
                KernelPlatform.WriteMmioU64(mmio + RegEvtLogHead, head);
            }
            KernelPlatform.WriteMmioU64(mmio + RegStatus, 0x03UL);
        }

        /// <summary>Resolves the 32-byte DTE pointer for <paramref name="bdf"/> in <paramref name="unit"/>.</summary>
        /// <param name="unit">Target AMD-Vi unit state.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier.</param>
        /// <returns>Pointer to the 4-qword DTE entry.</returns>
        private static ulong* GetDtePtr(HardwareIommuUnitState* unit, ushort bdf)
        {
            return (ulong*)(KernelPlatform.PhysToVirt(unit->RootTablePhys) + ((ulong)bdf * 32UL));
        }

        /// <summary>Appends one 128-bit command descriptor into the AMD-Vi Command Buffer ring.</summary>
        /// <param name="unit">Target AMD-Vi unit state.</param>
        /// <param name="low">Low 64-bit command word (dwords 0..1).</param>
        /// <param name="high">High 64-bit command word (dwords 2..3).</param>
        private static void EnqueueCommand(HardwareIommuUnitState* unit, ulong low, ulong high)
        {
            ulong* slot = (ulong*)(KernelPlatform.PhysToVirt(unit->QiRingPhys) + ((ulong)unit->QiTail << 4));
            slot[0] = low;
            slot[1] = high;
            unit->QiTail = (unit->QiTail + 1u) & 255u;
        }

        /// <summary>Appends a COMPLETION_WAIT store descriptor, rings CmdBufTail, and spins until hardware writes the sequence number.</summary>
        /// <param name="unit">Target AMD-Vi unit state.</param>
        /// <returns>True once hardware confirmed completion of all preceding AMD-Vi commands.</returns>
        private static bool CommitAndWait(HardwareIommuUnitState* unit)
        {
            uint seq = unit->QiWaitSeq + 1u;
            if (seq == 0u)
            {
                seq = 1u;
            }
            unit->QiWaitSeq = seq;

            ulong waitLow = CmdCompletionWait | (unit->QiStatusPhys & 0x000F_FFFF_FFFF_FFF8UL) | 5UL;
            EnqueueCommand(unit, waitLow, seq);

            KernelPlatform.WriteMmioU64(unit->MmioBasePhys + RegCmdBufTail, (ulong)unit->QiTail << 4);

            uint* statusWord = (uint*)KernelPlatform.PhysToVirt(unit->QiStatusPhys);
            for (uint i = 0; i < 10_000_000u; i++)
            {
                if (KernelPlatform.AtomicLoadAcquireU32(statusWord) == seq)
                {
                    return true;
                }
                if (i != 0u && (i & 0x3FFu) == 0u)
                {
                    TlbShootdown.ServicePendingIfTargeted();
                }
                CpuNative.SpinPause();
            }
            return false;
        }
    }
}
