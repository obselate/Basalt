using System.Runtime.InteropServices;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Arch.Arm64
{
    /// <summary>Holds hardware MMIO base and permanent 2-level Stream Table, CMDQ, EVENTQ, and Context Descriptor pool state for one ARM SMMUv3 unit.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct SmmuV3UnitState
    {
        /// <summary>Non-zero while this SMMUv3 hardware unit is active.</summary>
        internal uint Active;

        /// <summary>GIC SPI interrupt identifier for this unit's Event Queue.</summary>
        internal uint EventGsiv;

        /// <summary>Non-zero when ACPI IORT COHACC indicates hardware cache-coherent page-table walks.</summary>
        internal byte Coherent;

        /// <summary>Hardware OAS/IPS code supported by this SMMUv3 unit (clamped to 5 = 48-bit).</summary>
        internal byte IpsCode;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort Pad0;

        /// <summary>Current 32-bit producer index written to SMMU_CMDQ_PROD.</summary>
        internal uint CmdqProd;

        /// <summary>4 KB-aligned physical MMIO base address of the 128 KB SMMUv3 register aperture.</summary>
        internal ulong MmioBasePhys;

        /// <summary>Physical address of the 4 KB L1 Stream Table (256 8-byte L1 descriptors covering 65,536 StreamIDs with SPLIT=8).</summary>
        internal ulong StrtabL1Phys;

        /// <summary>Physical address of the 4 KB Command Queue (256 16-byte commands, LOG2SIZE=8).</summary>
        internal ulong CmdqPhys;

        /// <summary>Physical address of the 4 KB Event Queue (128 32-byte events, LOG2SIZE=7).</summary>
        internal ulong EvtqPhys;

        /// <summary>Physical address of the pre-allocated 4 KB Context Descriptor pool holding 64 64-byte CDs.</summary>
        internal ulong CdPoolPhys;

        /// <summary>Physical address of a permanently zeroed 4 KB default-deny translation root so unbound endpoints record F_TRANSLATION faults.</summary>
        internal ulong DummyRootPhys;
    }

    /// <summary>Represents one SMMUv3 translation fault captured asynchronously inside the Event Queue ISR.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct PendingSmmuFault
    {
        /// <summary>PCI segment group of the faulting endpoint.</summary>
        internal ushort Segment;

        /// <summary>16-bit PCI Bus/Device/Function requester identifier.</summary>
        internal ushort SourceBdf;

        /// <summary>SMMUv3 event code byte.</summary>
        internal byte FaultReason;

        /// <summary>Non-zero when the faulting DMA access was a read rather than a write.</summary>
        internal byte IsRead;

        /// <summary>Non-zero when synchronous STE/TLB invalidation timed out inside the fault handler.</summary>
        internal byte FlushTimedOut;

        /// <summary>Explicit alignment padding.</summary>
        internal byte Pad;

        /// <summary>Page-aligned faulting I/O virtual address captured from Event Queue word 2.</summary>
        internal ulong FaultIova;
    }

    /// <summary>Fixed static storage holding up to 8 <see cref="SmmuV3UnitState"/> descriptors.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct SmmuV3UnitStorage
    {
        /// <summary>Raw byte backing store for SMMUv3 units.</summary>
        internal fixed byte Bytes[8 * 72];
    }

    /// <summary>Fixed static storage holding up to 64 <see cref="PendingSmmuFault"/> ISR-to-scheduler records.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct PendingSmmuFaultStorage
    {
        /// <summary>Raw byte backing store for queued SMMUv3 faults.</summary>
        internal fixed byte Bytes[64 * 16];
    }

    /// <summary>Drives ARM SMMUv3 hardware translation units with 2-level default-deny Stream Tables, first-level VMSAv8-64 Context Descriptors, and Event Queue fault quarantine.</summary>
    internal static unsafe class SmmuV3Hardware
    {
        /// <summary>Maximum number of SMMUv3 units supported concurrently.</summary>
        private const int MaxUnits = AcpiIommu.MaxSmmuV3Units;

        /// <summary>Maximum number of queued asynchronous SMMUv3 faults buffered between ISR and scheduler drain.</summary>
        private const int MaxPendingFaults = 64;

        /// <summary>SMMUv3 register offset for IDR0.</summary>
        private const ulong RegIdr0 = 0x0000UL;

        /// <summary>SMMUv3 register offset for IDR1.</summary>
        private const ulong RegIdr1 = 0x0004UL;

        /// <summary>SMMUv3 register offset for IDR5.</summary>
        private const ulong RegIdr5 = 0x0014UL;

        /// <summary>SMMUv3 register offset for CR0.</summary>
        private const ulong RegCr0 = 0x0020UL;

        /// <summary>SMMUv3 register offset for CR0ACK.</summary>
        private const ulong RegCr0Ack = 0x0024UL;

        /// <summary>SMMUv3 register offset for CR1.</summary>
        private const ulong RegCr1 = 0x0028UL;

        /// <summary>SMMUv3 register offset for CR2.</summary>
        private const ulong RegCr2 = 0x002CUL;

        /// <summary>SMMUv3 register offset for GBPA (Global Bypass Attribute).</summary>
        private const ulong RegGbpa = 0x0044UL;

        /// <summary>SMMUv3 register offset for IRQ_CTRL.</summary>
        private const ulong RegIrqCtrl = 0x0050UL;

        /// <summary>SMMUv3 register offset for IRQ_CTRLACK.</summary>
        private const ulong RegIrqCtrlAck = 0x0054UL;

        /// <summary>SMMUv3 register offset for GERROR.</summary>
        private const ulong RegGerror = 0x0060UL;

        /// <summary>SMMUv3 register offset for GERRORN.</summary>
        private const ulong RegGerrorN = 0x0064UL;

        /// <summary>SMMUv3 register offset for STRTAB_BASE.</summary>
        private const ulong RegStrtabBase = 0x0080UL;

        /// <summary>SMMUv3 register offset for STRTAB_BASE_CFG.</summary>
        private const ulong RegStrtabBaseCfg = 0x0088UL;

        /// <summary>SMMUv3 register offset for CMDQ_BASE.</summary>
        private const ulong RegCmdqBase = 0x0090UL;

        /// <summary>SMMUv3 register offset for CMDQ_PROD.</summary>
        private const ulong RegCmdqProd = 0x0098UL;

        /// <summary>SMMUv3 register offset for CMDQ_CONS.</summary>
        private const ulong RegCmdqCons = 0x009CUL;

        /// <summary>SMMUv3 register offset for EVENTQ_BASE.</summary>
        private const ulong RegEvtqBase = 0x00A0UL;

        /// <summary>SMMUv3 Page-1 register offset for EVENTQ_PROD.</summary>
        private const ulong RegEvtqProd = 0x100A8UL;

        /// <summary>SMMUv3 Page-1 register offset for EVENTQ_CONS.</summary>
        private const ulong RegEvtqCons = 0x100ACUL;

        /// <summary>Cumulative count of hardware SMMUv3 translation faults captured across all units.</summary>
        internal static ulong TotalHardwareFaults;

        /// <summary>Cumulative count of SMMUv3 faults dropped because the pending ISR-to-scheduler ring was full.</summary>
        internal static ulong DroppedHardwareFaults;

        /// <summary>Number of active SMMUv3 hardware units initialized.</summary>
        internal static uint ActiveUnitCount;

        /// <summary>Primary Event Queue GIC SPI interrupt identifier, or 0 when inactive.</summary>
        internal static uint PrimaryEventGsiv;

        /// <summary>Spinlock serializing SMMUv3 CMDQ and STE mutations.</summary>
        private static TicketSpinLock _hwLock;

        /// <summary>Static storage for active SMMUv3 unit descriptors.</summary>
        private static SmmuV3UnitStorage _units;

        /// <summary>Static ring buffer holding faults captured in ISR context.</summary>
        private static PendingSmmuFaultStorage _pendingFaults;

        /// <summary>Ring read cursor for <see cref="_pendingFaults"/>.</summary>
        private static uint _pendingHead;

        /// <summary>Ring write cursor for <see cref="_pendingFaults"/>.</summary>
        private static uint _pendingTail;

        /// <summary>Returns a pointer to the SMMUv3 unit descriptor at <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based unit index.</param>
        /// <returns>Pointer to <see cref="SmmuV3UnitState"/>.</returns>
        private static SmmuV3UnitState* GetUnit(uint index)
        {
            fixed (SmmuV3UnitStorage* s = &_units)
            {
                return ((SmmuV3UnitState*)s->Bytes) + index;
            }
        }

        /// <summary>Returns a pointer to pending fault slot <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based slot index (0..63).</param>
        /// <returns>Pointer to <see cref="PendingSmmuFault"/>.</returns>
        private static PendingSmmuFault* GetPendingFault(uint index)
        {
            fixed (PendingSmmuFaultStorage* s = &_pendingFaults)
            {
                return ((PendingSmmuFault*)s->Bytes) + index;
            }
        }

        /// <summary>Discovers PCIe endpoints via ACPI MCFG, parses ACPI IORT, initializes GICv3 ITS and SMMUv3 units, and installs default-deny STEs.</summary>
        internal static void InitializeAfterSmp()
        {
            IommuDomainStore.ResetAllForTests();
            TotalHardwareFaults = 0UL;
            DroppedHardwareFaults = 0UL;
            ActiveUnitCount = 0u;
            PrimaryEventGsiv = 0u;
            _pendingHead = 0u;
            _pendingTail = 0u;

            for (uint i = 0; i < (uint)MaxUnits; i++)
            {
                *GetUnit(i) = default;
            }

            if (Arm64CpuFloor.AcpiRsdpPhys != 0UL)
            {
                AcpiIommu.ParseMcfgFromRsdp(Arm64CpuFloor.AcpiRsdpPhys);
                for (uint m = 0; m < AcpiIommu.McfgSegmentCount; m++)
                {
                    McfgSegmentEntry* seg = AcpiIommu.GetMcfgSegment(m);
                    uint busSpan = (uint)(seg->EndBus - seg->StartBus) + 1u;
                    if (busSpan > 256u)
                    {
                        busSpan = 256u;
                    }
                    ulong ecamBytes = (ulong)busSpan * 0x10_0000UL;
                    MapMmioRange(seg->EcamBasePhys, ecamBytes);
                }
                KernelPlatform.FlushTlbGlobal();
                AcpiIommu.ParseIommuTablesFromRsdp(Arm64CpuFloor.AcpiRsdpPhys);
            }

            PciConfig.DiscoverEndpoints(255);
            for (uint d = 1u; d <= IommuDomainStore.DeviceCount; d++)
            {
                DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(d);
                if (dev == null || dev->MsixCapOffset == 0 || dev->MsixTableCount == 0 || dev->MsixTableBir >= 6)
                {
                    continue;
                }
                ulong barBase = dev->BarBasePhys[dev->MsixTableBir];
                if (barBase != 0UL)
                {
                    ulong tablePhys = barBase + dev->MsixTableOffset;
                    ulong tableBytes = (ulong)dev->MsixTableCount * 16UL;
                    MapMmioRange(tablePhys, tableBytes);
                }
            }
            KernelPlatform.FlushTlbGlobal();

            if (GicV3.GitsBasePhys != 0UL)
            {
                GicV3.InitializeItsAndLpis(IommuDomainStore.DeviceCount > 0u ? IommuDomainStore.DeviceCount : 4u);
            }

            bool activated = false;
            if (AcpiIommu.IortFound && AcpiIommu.SmmuV3Count > 0u)
            {
                activated = InitializeSmmuV3Units();
            }

            string kindStr = IommuDomainStore.BackendKind == IommuBackendKind.ArmSmmuV3 ? "smmuv3" : "none";
            bool intRemapActive = activated && GicV3.ItsActive;

            Telemetry.Begin("iommu", "init", "pass");
            Telemetry.FieldDec("active", activated ? 1UL : 0UL);
            Telemetry.FieldStr("kind", kindStr);
            Telemetry.FieldDec("mcfg", AcpiIommu.McfgFound ? 1UL : 0UL);
            Telemetry.FieldDec("dmar", 0UL);
            Telemetry.FieldDec("ivrs", 0UL);
            Telemetry.FieldDec("iort", AcpiIommu.IortFound ? 1UL : 0UL);
            Telemetry.FieldDec("intremap", intRemapActive ? 1UL : 0UL);
            Telemetry.FieldDec("devices", IommuDomainStore.DeviceCount);
            Telemetry.FieldDec("iommu_frames", IommuDomainStore.AllocatedFrameCount);
            Telemetry.End();

            SerialPl011.Write("[BASALT] ARM64 IOMMU init (active=");
            SerialPl011.WriteDec(activated ? 1UL : 0UL);
            SerialPl011.Write(" kind=");
            SerialPl011.Write(kindStr);
            SerialPl011.Write(" devices=");
            SerialPl011.WriteDec(IommuDomainStore.DeviceCount);
            SerialPl011.Write(" iommu_frames=");
            SerialPl011.WriteDec(IommuDomainStore.AllocatedFrameCount);
            SerialPl011.WriteLine(")");
        }

        /// <summary>Initializes all ACPI IORT SMMUv3 units with 2-level default-deny Stream Tables and GITS_TRANSLATER RMRRs.</summary>
        /// <returns>True when at least one SMMUv3 hardware unit entered active translation mode.</returns>
        private static bool InitializeSmmuV3Units()
        {
            uint unitCount = AcpiIommu.SmmuV3Count;
            if (unitCount > (uint)MaxUnits)
            {
                unitCount = (uint)MaxUnits;
            }

            bool allCoherent = true;
            uint startedUnits = 0u;

            for (uint u = 0; u < unitCount; u++)
            {
                IortSmmuV3Unit* acpiUnit = AcpiIommu.GetSmmuV3Unit(u);
                if (acpiUnit->BasePhys == 0UL)
                {
                    continue;
                }

                MapMmioRange(acpiUnit->BasePhys, 0x20000UL);
                KernelPlatform.FlushTlbGlobal();

                uint idr0 = KernelPlatform.ReadMmioU32(acpiUnit->BasePhys + RegIdr0);
                uint stLevel = (idr0 >> 27) & 0x3u;
                bool hasS1P = (idr0 & (1u << 1)) != 0u;
                bool hasAArch64Ttf = (idr0 & (1u << 3)) != 0u;
                if (!hasS1P || !hasAArch64Ttf || stLevel != 1u)
                {
                    continue;
                }
                uint idr1 = KernelPlatform.ReadMmioU32(acpiUnit->BasePhys + RegIdr1);
                uint sidSize = idr1 & 0x3Fu;
                uint cmdqs = (idr1 >> 21) & 0x1Fu;
                uint evtqs = (idr1 >> 16) & 0x1Fu;
                if (sidSize < 8u || cmdqs < 8u || evtqs < 7u)
                {
                    continue;
                }
                uint strtabLog2Size = sidSize < 16u ? sidSize : 16u;
                uint idr5 = KernelPlatform.ReadMmioU32(acpiUnit->BasePhys + RegIdr5);
                byte ipsCode = (byte)(idr5 & 0x7u);
                if (ipsCode > 5)
                {
                    ipsCode = 5;
                }
                bool coherent = (acpiUnit->Flags & AcpiIommu.IortSmmuFlagCoherent) != 0u || ((idr0 & (1u << 4)) != 0u);
                if (!coherent)
                {
                    allCoherent = false;
                }

                ulong strtabL1Phys = PhysicalAllocator.AllocZeroFrame4K();
                ulong cmdqPhys = PhysicalAllocator.AllocZeroFrame4K();
                ulong evtqPhys = PhysicalAllocator.AllocZeroFrame4K();
                ulong cdPoolPhys = PhysicalAllocator.AllocZeroFrame4K();
                ulong dummyRootPhys = PhysicalAllocator.AllocZeroFrame4K();
                if (strtabL1Phys == 0UL || cmdqPhys == 0UL || evtqPhys == 0UL || cdPoolPhys == 0UL || dummyRootPhys == 0UL)
                {
                    return false;
                }
                if (!IommuDomainStore.RegisterPermanentHardwareFrame(strtabL1Phys) ||
                    !IommuDomainStore.RegisterPermanentHardwareFrame(cmdqPhys) ||
                    !IommuDomainStore.RegisterPermanentHardwareFrame(evtqPhys) ||
                    !IommuDomainStore.RegisterPermanentHardwareFrame(cdPoolPhys) ||
                    !IommuDomainStore.RegisterPermanentHardwareFrame(dummyRootPhys))
                {
                    return false;
                }

                SmmuV3UnitState* state = GetUnit(u);
                *state = default;
                state->Active = 1u;
                state->EventGsiv = acpiUnit->EventGsiv;
                state->Coherent = coherent ? (byte)1 : (byte)0;
                state->IpsCode = ipsCode;
                state->MmioBasePhys = acpiUnit->BasePhys;
                state->StrtabL1Phys = strtabL1Phys;
                state->CmdqPhys = cmdqPhys;
                state->EvtqPhys = evtqPhys;
                state->CdPoolPhys = cdPoolPhys;
                state->DummyRootPhys = dummyRootPhys;

                if (!WriteCr0AndWait(state->MmioBasePhys, 0u))
                {
                    state->Active = 0u;
                    continue;
                }

                KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegGbpa, (1u << 31) | (1u << 20));
                bool gbpaOk = false;
                for (int spin = 0; spin < 1_000_000; spin++)
                {
                    if ((KernelPlatform.ReadMmioU32(state->MmioBasePhys + RegGbpa) & (1u << 31)) == 0u)
                    {
                        gbpaOk = true;
                        break;
                    }
                    CpuNative.SpinPause();
                }
                if (!gbpaOk)
                {
                    state->Active = 0u;
                    continue;
                }

                uint cr1 = (1u << 10) | (1u << 8) | (3u << 6) | (1u << 4) | (1u << 2) | 3u;
                KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegCr1, cr1);
                KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegCr2, 0u);

                ulong strtabCfg = (1UL << 16) | (8UL << 6) | (ulong)strtabLog2Size;
                KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegStrtabBaseCfg, (uint)strtabCfg);
                ulong strtabBase = (1UL << 62) | (strtabL1Phys & 0x000F_FFFF_FFFF_FFC0UL);
                KernelPlatform.WriteMmioU64(state->MmioBasePhys + RegStrtabBase, strtabBase);

                ulong cmdqBase = (1UL << 62) | (cmdqPhys & 0x000F_FFFF_FFFF_FFE0UL) | 8UL;
                KernelPlatform.WriteMmioU64(state->MmioBasePhys + RegCmdqBase, cmdqBase);
                KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegCmdqProd, 0u);
                KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegCmdqCons, 0u);

                ulong evtqBase = (1UL << 62) | (evtqPhys & 0x000F_FFFF_FFFF_FFE0UL) | 7UL;
                KernelPlatform.WriteMmioU64(state->MmioBasePhys + RegEvtqBase, evtqBase);
                KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegEvtqProd, 0u);
                KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegEvtqCons, 0u);

                uint gerr = KernelPlatform.ReadMmioU32(state->MmioBasePhys + RegGerror);
                KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegGerrorN, gerr);

                if (state->EventGsiv >= 32u && state->EventGsiv < 1020u)
                {
                    KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegIrqCtrl, 0x05u);
                    for (int spin = 0; spin < 100_000; spin++)
                    {
                        if ((KernelPlatform.ReadMmioU32(state->MmioBasePhys + RegIrqCtrlAck) & 0x05u) == 0x05u)
                        {
                            break;
                        }
                        CpuNative.SpinPause();
                    }
                    GicV3.EnableSpi(state->EventGsiv);
                    if (PrimaryEventGsiv == 0u)
                    {
                        PrimaryEventGsiv = state->EventGsiv;
                    }
                }

                if (!WriteCr0AndWait(state->MmioBasePhys, 0x0Du))
                {
                    state->Active = 0u;
                    continue;
                }

                SubmitCommandUnlocked(state, 0x04UL, 0UL);
                SubmitCommandUnlocked(state, 0x10UL, 0UL);
                SubmitSyncUnlocked(state);
                startedUnits++;
            }

            if (startedUnits == 0u)
            {
                return false;
            }

            ActiveUnitCount = unitCount;

            for (uint d = 1u; d <= (uint)IommuDomainStore.MaxDevices; d++)
            {
                DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(d);
                if (dev == null || dev->Active == 0)
                {
                    continue;
                }
                if (!AcpiIommu.TryMatchSmmuV3Unit(dev->Segment, dev->Bdf, out byte unitIdx, out uint streamId, out _))
                {
                    continue;
                }
                SmmuV3UnitState* state = GetUnit(unitIdx);
                if (state->Active == 0)
                {
                    continue;
                }
                dev->UnitIndex = unitIdx;
                dev->DomainId = (ushort)d;

                if (!EnsureL2StreamTableAllocated(state, streamId))
                {
                    continue;
                }

                if (GicV3.ItsActive && GicV3.GitsBasePhys != 0UL)
                {
                    AcpiIommu.TryResolvePciToItsDeviceId(dev->Segment, dev->Bdf, out uint itsDevId);
                    _ = GicV3.EnsureItsDeviceL2TableAllocated(itsDevId);
                    ulong gitsPage = (GicV3.GitsBasePhys + 0x10000UL) & ~0xFFFUL;
                    if (AcpiIommu.TryRegisterSyntheticRmrr(dev->Segment, dev->Bdf, gitsPage, gitsPage | 0xFFFUL))
                    {
                        dev->HasRmrr = 1;
                    }
                }

                if (dev->HasRmrr != 0 &&
                    IommuDomainStore.TryBuildPermanentRmrrSlpt(dev, IommuBackendKind.ArmSmmuV3, 4, state->Coherent != 0, out ulong rmrrRoot))
                {
                    InstallSteUnlocked(state, streamId, d - 1u, (ushort)d, rmrrRoot, present: true);
                }
                else
                {
                    InstallSteUnlocked(state, streamId, d - 1u, (ushort)d, 0UL, present: false);
                }
                InvalidateSteAndTlbUnlocked(state, streamId, (ushort)d);
            }

            IommuDomainStore.ActivateHardware(
                IommuBackendKind.ArmSmmuV3,
                slptLevels: 4,
                agawCode: 2,
                coherent: allCoherent);

            return true;
        }

        /// <summary>Updates the SMMUv3 Stream Table Entry and Context Descriptor for <paramref name="bdf"/> and flushes STE/TLB synchronously.</summary>
        /// <param name="unitIndex">Owning SMMUv3 unit index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="domainId">Non-zero hardware ASID/domain identifier.</param>
        /// <param name="slptRootPhys">4 KB physical root address of the first-level VMSAv8-64 table, or 0 when clearing.</param>
        /// <param name="agawCode">Unused on ARM64 (4-level 48-bit table always active).</param>
        /// <param name="present">True to install the active domain translation, or false to revert to RMRR or default-deny.</param>
        /// <returns>True once SMMUv3 CMD_SYNC completed.</returns>
        internal static bool SyncDeviceContextAndFlush(
            byte unitIndex,
            ushort bdf,
            ushort domainId,
            ulong slptRootPhys,
            byte agawCode,
            bool present)
        {
            _ = agawCode;
            if (unitIndex >= ActiveUnitCount)
            {
                return false;
            }
            SmmuV3UnitState* state = GetUnit(unitIndex);
            if (state->Active == 0)
            {
                return false;
            }

            ushort seg = 0;
            uint devSlot = 0;
            bool foundSlot = false;
            for (uint d = 1u; d <= (uint)IommuDomainStore.MaxDevices; d++)
            {
                DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(d);
                if (dev != null && dev->Active != 0 && dev->Bdf == bdf && dev->UnitIndex == unitIndex)
                {
                    seg = dev->Segment;
                    devSlot = d - 1u;
                    foundSlot = true;
                    break;
                }
            }
            if (!foundSlot || devSlot >= 64u)
            {
                return false;
            }

            if (!AcpiIommu.TryMatchSmmuV3Unit(seg, bdf, out _, out uint streamId, out _))
            {
                streamId = bdf;
            }

            bool effPresent = present && slptRootPhys != 0UL;
            ulong effRoot = slptRootPhys;
            ushort effDom = domainId;
            if (!effPresent && IommuDomainStore.TryGetDeviceRmrrFallback(seg, bdf, out ushort fbDom, out ulong fbRoot))
            {
                effPresent = true;
                effRoot = fbRoot;
                effDom = fbDom;
            }

            fixed (TicketSpinLock* lk = &_hwLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
                InstallSteUnlocked(state, streamId, devSlot, effDom, effRoot, effPresent);
                bool ok = InvalidateSteAndTlbUnlocked(state, streamId, domainId);
                IrqSpinLock.Release(lk, tok);
                return ok;
            }
        }

        /// <summary>Executes a synchronous SMMUv3 ASID TLB invalidation for <paramref name="domainId"/>.</summary>
        /// <param name="unitIndex">Owning SMMUv3 unit index.</param>
        /// <param name="domainId">Non-zero ASID/domain identifier.</param>
        /// <returns>True once CMD_SYNC completed.</returns>
        internal static bool FlushIotlbSynchronous(byte unitIndex, ushort domainId)
        {
            if (unitIndex >= ActiveUnitCount)
            {
                return false;
            }
            SmmuV3UnitState* state = GetUnit(unitIndex);
            if (state->Active == 0)
            {
                return false;
            }
            fixed (TicketSpinLock* lk = &_hwLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
                ulong dw0 = 0x11UL | ((ulong)domainId << 48);
                SubmitCommandUnlocked(state, dw0, 0UL);
                bool ok = SubmitSyncUnlocked(state);
                IrqSpinLock.Release(lk, tok);
                return ok;
            }
        }

        /// <summary>Executes a page-selective or ASID-selective SMMUv3 TLB invalidation.</summary>
        /// <param name="unitIndex">Owning SMMUv3 unit index.</param>
        /// <param name="domainId">Non-zero ASID/domain identifier.</param>
        /// <param name="iova">4 KB-aligned starting IOVA.</param>
        /// <param name="pageCount">Number of contiguous 4 KB pages affected.</param>
        /// <param name="wasPresent">True when unmapping or replacing existing pages.</param>
        /// <returns>True once CMD_SYNC completed or no flush was required.</returns>
        internal static bool FlushIotlbRangeSynchronous(byte unitIndex, ushort domainId, ulong iova, uint pageCount, bool wasPresent)
        {
            if (!wasPresent)
            {
                return true;
            }
            if (unitIndex >= ActiveUnitCount)
            {
                return false;
            }
            SmmuV3UnitState* state = GetUnit(unitIndex);
            if (state->Active == 0)
            {
                return false;
            }
            fixed (TicketSpinLock* lk = &_hwLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
                if (pageCount <= 16u)
                {
                    for (uint p = 0; p < pageCount; p++)
                    {
                        ulong pageIova = (iova + ((ulong)p * PageTables.Page4K)) & ~0xFFFUL;
                        ulong dw0 = 0x12UL | ((ulong)domainId << 48);
                        ulong dw1 = pageIova | 1UL;
                        SubmitCommandUnlocked(state, dw0, dw1);
                    }
                }
                else
                {
                    ulong dw0 = 0x11UL | ((ulong)domainId << 48);
                    SubmitCommandUnlocked(state, dw0, 0UL);
                }
                bool ok = SubmitSyncUnlocked(state);
                IrqSpinLock.Release(lk, tok);
                return ok;
            }
        }

        /// <summary>Programs a GICv3 ITS LPI mapping and PCIe MSI-X table entry for <paramref name="bdf"/>.</summary>
        /// <param name="unitIndex">Owning SMMUv3 unit index.</param>
        /// <param name="irteIndex">Zero-based interrupt slot index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="cpuVector">Target Basalt device vector byte.</param>
        /// <param name="msixEntryPhys">Physical address of the 16-byte PCIe MSI-X table entry.</param>
        /// <param name="enable">True to bind and unmask, or false to mask and discard.</param>
        /// <returns>True once ITS synchronization completed.</returns>
        internal static bool ProgramIrteAndMsix(
            byte unitIndex,
            uint irteIndex,
            ushort bdf,
            byte cpuVector,
            ulong msixEntryPhys,
            bool enable)
        {
            _ = unitIndex;
            if (!GicV3.ItsActive)
            {
                return false;
            }
            AcpiIommu.TryResolvePciToItsDeviceId(0, bdf, out uint itsDevId);
            if (enable && !GicV3.EnsureItsDeviceL2TableAllocated(itsDevId))
            {
                return false;
            }
            fixed (TicketSpinLock* lk = &_hwLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
                bool ok = GicV3.ProgramDeviceLpiAndMsix(itsDevId, irteIndex, cpuVector, msixEntryPhys, enable);
                IrqSpinLock.Release(lk, tok);
                return ok;
            }
        }

        /// <summary>Services an SMMUv3 Event Queue SPI inside interrupt context by immediately reverting the faulting STE to abort and queuing the fault record.</summary>
        internal static void HandleEventIrq()
        {
            fixed (TicketSpinLock* lk = &_hwLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
                for (uint u = 0; u < ActiveUnitCount; u++)
                {
                    SmmuV3UnitState* state = GetUnit(u);
                    if (state->Active == 0)
                    {
                        continue;
                    }
                    uint gerr = KernelPlatform.ReadMmioU32(state->MmioBasePhys + RegGerror);
                    uint gerrN = KernelPlatform.ReadMmioU32(state->MmioBasePhys + RegGerrorN);
                    uint activeErr = gerr ^ gerrN;
                    if (activeErr != 0u)
                    {
                        if ((activeErr & 1u) != 0u)
                        {
                            uint cmdCons = KernelPlatform.ReadMmioU32(state->MmioBasePhys + RegCmdqCons) & 0x1FFu;
                            if (cmdCons != (state->CmdqProd & 0x1FFu))
                            {
                                KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegCmdqCons, (cmdCons + 1u) & 0x1FFu);
                            }
                        }
                        KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegGerrorN, gerr);
                    }

                    uint prodRaw = KernelPlatform.ReadMmioU32(state->MmioBasePhys + RegEvtqProd);
                    uint consRaw = KernelPlatform.ReadMmioU32(state->MmioBasePhys + RegEvtqCons);
                    uint prod = prodRaw & 0xFFu;
                    uint cons = consRaw & 0xFFu;
                    uint ovAckBit = prodRaw & 0x8000_0000u;
                    while (cons != prod)
                    {
                        uint idx = cons & 0x7Fu;
                        ulong* evt = (ulong*)(PhysicalAllocator.PhysToVirt(state->EvtqPhys) + ((ulong)idx * 32UL));
                        if (state->Coherent == 0)
                        {
                            CpuNative.CleanInvalidateCacheLine((ulong)evt);
                        }
                        ulong dw0 = evt[0];
                        ulong dw1 = evt[1];
                        ulong dw2 = evt[2];
                        byte code = (byte)(dw0 & 0xFFUL);
                        uint streamId = (uint)(dw0 >> 32);
                        bool isWrite = ((dw1 >> 1) & 1UL) != 0UL;
                        ulong iova = dw2 & ~0xFFFUL;

                        TotalHardwareFaults++;

                        bool flushOk = true;
                        ulong* ste = TryGetStePtr(state, streamId);
                        if (ste != null)
                        {
                            ste[0] = 1UL;
                            ste[1] = 0UL;
                            KernelPlatform.FlushCacheLineIfNeeded((ulong)ste, state->Coherent != 0);
                            SubmitCommandUnlocked(state, 0x03UL | ((ulong)streamId << 32), 0UL);
                            SubmitCommandUnlocked(state, 0x10UL, 0UL);
                            flushOk = SubmitSyncUnlocked(state);
                        }

                        uint nextTail = (_pendingTail + 1u) & (uint)(MaxPendingFaults - 1);
                        if (nextTail != _pendingHead)
                        {
                            TryResolveStreamIdToBdf((byte)u, streamId, out ushort faultSeg, out ushort faultBdf);
                            PendingSmmuFault* rec = GetPendingFault(_pendingTail);
                            rec->Segment = faultSeg;
                            rec->SourceBdf = faultBdf;
                            rec->FaultReason = code;
                            rec->IsRead = isWrite ? (byte)0 : (byte)1;
                            rec->FlushTimedOut = flushOk ? (byte)0 : (byte)1;
                            rec->Pad = 0;
                            rec->FaultIova = iova;
                            _pendingTail = nextTail;
                        }
                        else
                        {
                            DroppedHardwareFaults++;
                        }

                        cons = (cons + 1u) & 0xFFu;
                        KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegEvtqCons, ovAckBit | cons);
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Drains queued SMMUv3 faults outside interrupt context, quarantining the owning task and delivering structured FaultRecords.</summary>
        internal static void DrainPendingFaults()
        {
            while (true)
            {
                PendingSmmuFault rec = default;
                bool hasOne = false;
                fixed (TicketSpinLock* lk = &_hwLock)
                {
                    SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
                    if (_pendingHead != _pendingTail)
                    {
                        rec = *GetPendingFault(_pendingHead);
                        _pendingHead = (_pendingHead + 1u) & (uint)(MaxPendingFaults - 1);
                        hasOne = true;
                    }
                    IrqSpinLock.Release(lk, tok);
                }
                if (!hasOne)
                {
                    break;
                }

                uint ownerTaskId = 0;
                uint ownerTaskGen = 0;
                bool foundOwner;
                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                {
                    SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                    foundOwner = IommuDomainStore.QuarantineFaultingDeviceByBdfLocked(
                        rec.Segment,
                        rec.SourceBdf,
                        out ownerTaskId,
                        out ownerTaskGen,
                        rec.FlushTimedOut != 0);
                    IrqSpinLock.Release(vlk, vTok);
                    if (foundOwner)
                    {
                        ChannelStore.WakeSatisfiedWaitersLocked(CpuNative.Rdtsc());
                    }
                    IrqSpinLock.Release(tlk, tTok);
                }

                if (foundOwner && ownerTaskId != 0u)
                {
                    TaskControlBlock* owner = TaskManager.GetTaskById(ownerTaskId);
                    if (owner != null && owner->ObjectGeneration == ownerTaskGen)
                    {
                        bool freeze = (owner->Flags & TaskFlags.FreezeOnFault) != 0;
                        FaultRecord fault = new FaultRecord
                        {
                            FaultingTask = owner->FaultCorrelationId != 0 ? owner->FaultCorrelationId : owner->TaskId,
                            FaultKind = FaultKinds.IommuDma,
                            ExtraCode = ((uint)rec.SourceBdf << 16) | rec.FaultReason,
                            FaultRip = 0UL,
                            FaultAddress = rec.FaultIova,
                            FrozenStateHandle = 0UL
                        };
                        TaskManager.StopOrFreezeTask(owner, ownerTaskGen, freeze, null, 0u, in fault);
                    }
                }
            }
        }

        /// <summary>Maps an SMMUv3 StreamID back to its ACPI IORT PCI segment and BDF requester ID.</summary>
        /// <param name="unitIndex">Owning SMMUv3 unit index.</param>
        /// <param name="streamId">Hardware StreamID reported by the SMMUv3 Event Queue.</param>
        /// <param name="segment">Receives the resolved PCI segment group number.</param>
        /// <param name="bdf">Receives the resolved 16-bit PCI Bus/Device/Function identifier.</param>
        private static void TryResolveStreamIdToBdf(byte unitIndex, uint streamId, out ushort segment, out ushort bdf)
        {
            for (uint i = 0; i < AcpiIommu.IortPciMappingCount; i++)
            {
                IortPciMapping* map = AcpiIommu.GetIortPciMapping(i);
                if (map->TargetKind != 1 || map->TargetIndex != unitIndex)
                {
                    continue;
                }
                if ((map->Flags & AcpiIommu.IortMapFlagSingle) != 0u)
                {
                    if (streamId == map->OutputBase)
                    {
                        segment = map->Segment;
                        bdf = (ushort)(map->InputBase & 0xFFFFu);
                        return;
                    }
                }
                else
                {
                    ulong outEnd = (ulong)map->OutputBase + (ulong)map->IdCount;
                    if (streamId >= map->OutputBase && streamId <= outEnd)
                    {
                        uint rid = map->InputBase + (streamId - map->OutputBase);
                        segment = map->Segment;
                        bdf = (ushort)(rid & 0xFFFFu);
                        return;
                    }
                }
            }
            segment = 0;
            bdf = (ushort)(streamId & 0xFFFFu);
        }

        /// <summary>Allocates a permanent 16 KB (256-STE) L2 Stream Table for the bus containing <paramref name="streamId"/> if absent.</summary>
        /// <param name="state">Target SMMUv3 unit state.</param>
        /// <param name="streamId">16-bit StreamID.</param>
        /// <returns>True when the L2 Stream Table exists.</returns>
        private static bool EnsureL2StreamTableAllocated(SmmuV3UnitState* state, uint streamId)
        {
            uint l1Idx = (streamId >> 8) & 0xFFu;
            ulong* l1 = (ulong*)PhysicalAllocator.PhysToVirt(state->StrtabL1Phys);
            if ((l1[l1Idx] & 0x1FUL) != 0UL)
            {
                return true;
            }
            ulong l2Phys = GicV3.AllocAlignedZeroContiguous4K(4u, 4u);
            if (l2Phys == 0UL)
            {
                return false;
            }
            for (uint p = 0; p < 4u; p++)
            {
                if (!IommuDomainStore.RegisterPermanentHardwareFrame(l2Phys + ((ulong)p * PageTables.Page4K)))
                {
                    return false;
                }
            }
            ulong* l2 = (ulong*)PhysicalAllocator.PhysToVirt(l2Phys);
            for (int i = 0; i < 256; i++)
            {
                l2[i * 8] = 1UL;
            }
            if (state->Coherent == 0)
            {
                for (ulong off = 0; off < 16384UL; off += 64UL)
                {
                    CpuNative.CleanInvalidateCacheLine((ulong)l2 + off);
                }
            }
            l1[l1Idx] = (l2Phys & 0x000F_FFFF_FFFF_FFC0UL) | 9UL;
            KernelPlatform.FlushCacheLineIfNeeded((ulong)(l1 + l1Idx), state->Coherent != 0);
            return true;
        }

        /// <summary>Resolves the 64-byte L2 Stream Table Entry pointer for <paramref name="streamId"/>.</summary>
        /// <param name="state">Owning SMMUv3 unit state.</param>
        /// <param name="streamId">16-bit StreamID.</param>
        /// <returns>Pointer to the 8-qword STE, or null when the L1 bus descriptor is unpopulated.</returns>
        private static ulong* TryGetStePtr(SmmuV3UnitState* state, uint streamId)
        {
            uint l1Idx = (streamId >> 8) & 0xFFu;
            uint l2Idx = streamId & 0xFFu;
            ulong* l1 = (ulong*)PhysicalAllocator.PhysToVirt(state->StrtabL1Phys);
            ulong l1Desc = l1[l1Idx];
            if ((l1Desc & 0x1FUL) == 0UL)
            {
                return null;
            }
            ulong l2Phys = l1Desc & 0x000F_FFFF_FFFF_FFC0UL;
            return ((ulong*)PhysicalAllocator.PhysToVirt(l2Phys)) + (l2Idx * 8u);
        }

        /// <summary>Writes the 64-byte Context Descriptor and 64-byte Stream Table Entry for <paramref name="streamId"/> while holding <see cref="_hwLock"/>.</summary>
        /// <param name="state">Owning SMMUv3 unit state.</param>
        /// <param name="streamId">16-bit StreamID.</param>
        /// <param name="cdSlot">Zero-based slot index (0..63) inside <see cref="SmmuV3UnitState.CdPoolPhys"/>.</param>
        /// <param name="domainId">Non-zero ASID/domain identifier.</param>
        /// <param name="slptRootPhys">4 KB physical root address of the VMSAv8-64 first-level table.</param>
        /// <param name="present">True to enable translation via CD, or false to install default-deny Abort STE.</param>
        private static void InstallSteUnlocked(
            SmmuV3UnitState* state,
            uint streamId,
            uint cdSlot,
            ushort domainId,
            ulong slptRootPhys,
            bool present)
        {
            ulong* ste = TryGetStePtr(state, streamId);
            if (ste == null)
            {
                return;
            }

            if (cdSlot >= 64u)
            {
                ste[0] = 1UL;
                ste[1] = 0UL;
                ste[2] = 0UL;
                ste[3] = 0UL;
                KernelPlatform.FlushCacheLineIfNeeded((ulong)ste, state->Coherent != 0);
                return;
            }

            ulong targetRoot = (present && slptRootPhys != 0UL) ? slptRootPhys : state->DummyRootPhys;
            ushort targetAsid = domainId != 0 ? domainId : (ushort)(cdSlot + 1u);
            if (targetRoot == 0UL)
            {
                ste[0] = 1UL;
                ste[1] = 0UL;
                KernelPlatform.FlushCacheLineIfNeeded((ulong)ste, state->Coherent != 0);
                return;
            }

            ulong cdPhys = state->CdPoolPhys + ((ulong)cdSlot * 64UL);
            ulong* cd = (ulong*)PhysicalAllocator.PhysToVirt(cdPhys);

            ulong cdDw0 = 16UL
                | (0UL << 6)
                | (1UL << 8)
                | (1UL << 10)
                | (3UL << 12)
                | (16UL << 16)
                | (2UL << 22)
                | (1UL << 30)
                | (1UL << 31)
                | (((ulong)state->IpsCode) << 32)
                | (1UL << 35)
                | (1UL << 41)
                | (1UL << 45)
                | (1UL << 46)
                | (1UL << 47)
                | (((ulong)targetAsid) << 48);

            cd[0] = cdDw0;
            cd[1] = targetRoot & 0x000F_FFFF_FFFF_F000UL;
            cd[2] = 0UL;
            cd[3] = PageTables.MairEl1Value;
            cd[4] = 0UL;
            cd[5] = 0UL;
            cd[6] = 0UL;
            cd[7] = 0UL;
            KernelPlatform.FlushCacheLineIfNeeded((ulong)cd, state->Coherent != 0);

            ulong steDw0 = 1UL
                | (5UL << 1)
                | (cdPhys & 0x000F_FFFF_FFFF_FFC0UL);
            ulong steDw1 = 2UL
                | (1UL << 2)
                | (1UL << 4)
                | (3UL << 6)
                | (1UL << 44);

            ste[1] = steDw1;
            ste[2] = 0UL;
            ste[3] = 0UL;
            ste[4] = 0UL;
            ste[5] = 0UL;
            ste[6] = 0UL;
            ste[7] = 0UL;
            CpuNative.VolatileWriteU64(ste, steDw0);
            KernelPlatform.FlushCacheLineIfNeeded((ulong)ste, state->Coherent != 0);
        }

        /// <summary>Invalidates STE, CD, and ASID TLB entries on <paramref name="state"/> and waits for CMD_SYNC.</summary>
        /// <param name="state">Target SMMUv3 unit.</param>
        /// <param name="streamId">Target StreamID.</param>
        /// <param name="domainId">Target ASID/domain identifier.</param>
        /// <returns>True once hardware consumed CMD_SYNC.</returns>
        private static bool InvalidateSteAndTlbUnlocked(SmmuV3UnitState* state, uint streamId, ushort domainId)
        {
            SubmitCommandUnlocked(state, 0x03UL | ((ulong)streamId << 32), 1UL);
            SubmitCommandUnlocked(state, 0x05UL | ((ulong)streamId << 32), 0UL);
            SubmitCommandUnlocked(state, 0x11UL | ((ulong)domainId << 48), 0UL);
            return SubmitSyncUnlocked(state);
        }

        /// <summary>Appends one 16-byte command to <paramref name="state"/> CMDQ and advances SMMU_CMDQ_PROD.</summary>
        /// <param name="state">Target SMMUv3 unit.</param>
        /// <param name="dw0">Command lower 64 bits.</param>
        /// <param name="dw1">Command upper 64 bits.</param>
        private static void SubmitCommandUnlocked(SmmuV3UnitState* state, ulong dw0, ulong dw1)
        {
            uint idx = state->CmdqProd & 0xFFu;
            ulong* slot = (ulong*)(PhysicalAllocator.PhysToVirt(state->CmdqPhys) + ((ulong)idx * 16UL));
            slot[0] = dw0;
            slot[1] = dw1;
            KernelPlatform.FlushCacheLineIfNeeded((ulong)slot, state->Coherent != 0);
            state->CmdqProd = (state->CmdqProd + 1u) & 0x1FFu;
            KernelPlatform.WriteMmioU32(state->MmioBasePhys + RegCmdqProd, state->CmdqProd);
        }

        /// <summary>Appends CMD_SYNC and polls SMMU_CMDQ_CONS until caught up with SMMU_CMDQ_PROD.</summary>
        /// <param name="state">Target SMMUv3 unit.</param>
        /// <returns>True when hardware confirmed command completion.</returns>
        private static bool SubmitSyncUnlocked(SmmuV3UnitState* state)
        {
            SubmitCommandUnlocked(state, 0x46UL, 0UL);
            for (int spin = 0; spin < 2_000_000; spin++)
            {
                uint cons = KernelPlatform.ReadMmioU32(state->MmioBasePhys + RegCmdqCons) & 0x1FFu;
                if (cons == state->CmdqProd)
                {
                    return true;
                }
                CpuNative.SpinPause();
            }
            return false;
        }

        /// <summary>Writes <paramref name="cr0Val"/> to SMMU_CR0 and waits for SMMU_CR0ACK to match.</summary>
        /// <param name="mmioBase">Physical MMIO base address of the SMMUv3 unit.</param>
        /// <param name="cr0Val">Target CR0 value.</param>
        /// <returns>True when hardware acknowledged CR0.</returns>
        private static bool WriteCr0AndWait(ulong mmioBase, uint cr0Val)
        {
            KernelPlatform.WriteMmioU32(mmioBase + RegCr0, cr0Val);
            for (int spin = 0; spin < 1_000_000; spin++)
            {
                if ((KernelPlatform.ReadMmioU32(mmioBase + RegCr0Ack) & 0x1Fu) == (cr0Val & 0x1Fu))
                {
                    return true;
                }
                CpuNative.SpinPause();
            }
            return false;
        }

        /// <summary>Maps an MMIO physical range of <paramref name="byteLength"/> bytes as Device-nGnRnE.</summary>
        /// <param name="basePhys">4 KB-aligned physical base address.</param>
        /// <param name="byteLength">Byte span to map.</param>
        private static void MapMmioRange(ulong basePhys, ulong byteLength)
        {
            ulong cur = basePhys & ~0xFFFUL;
            ulong end = (basePhys + byteLength + 0xFFFUL) & ~0xFFFUL;
            while (cur < end)
            {
                if ((cur & (PageTables.Page2M - 1UL)) == 0UL && (end - cur) >= PageTables.Page2M)
                {
                    PageTables.MapKernelMmio2M(cur);
                    cur += PageTables.Page2M;
                }
                else
                {
                    PageTables.MapKernelMmio4K(cur);
                    cur += PageTables.Page4K;
                }
            }
        }
    }
}
