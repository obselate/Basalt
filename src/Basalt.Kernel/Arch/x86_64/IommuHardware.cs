using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Holds hardware MMIO base and permanent Root, IRTA, and Queued Invalidation state for one VT-d or AMD-Vi unit.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct HardwareIommuUnitState
    {
        /// <summary>Non-zero while this hardware unit is active.</summary>
        internal uint Active;

        /// <summary>PCI segment group served by this unit.</summary>
        internal ushort Segment;

        /// <summary>Number of VT-d Fault Recording Registers (NFR + 1).</summary>
        internal ushort FaultRegCount;

        /// <summary>Byte offset of the first VT-d Fault Recording Register (FRO * 16).</summary>
        internal uint FaultRegOffset;

        /// <summary>Byte offset of the VT-d IOTLB Register (IRO * 16 + 8).</summary>
        internal uint IotlbRegOffset;

        /// <summary>Current tail entry index (0..255) into the 4 KB Queued Invalidation ring.</summary>
        internal uint QiTail;

        /// <summary>Monotonic sequence number written by hardware on each Invalidation Wait completion.</summary>
        internal uint QiWaitSeq;

        /// <summary>Non-zero when Extended Interrupt Mode (32-bit x2APIC destination IDs) is enabled in IRTA.</summary>
        internal byte UseEim;

        /// <summary>Non-zero when hardware page walks snoop CPU caches.</summary>
        internal byte Coherent;

        /// <summary>Non-zero when CAP.RWBF requires explicit write-buffer flushing.</summary>
        internal byte RequireWbf;

        /// <summary>Non-zero when CAP.CM caching mode is active.</summary>
        internal byte CachingMode;

        /// <summary>Non-zero when CAP.PSI page-selective IOTLB invalidation is supported.</summary>
        internal byte PsiSupported;

        /// <summary>Non-zero when ECAP.IR indicates this VT-d unit supports hardware Interrupt Remapping.</summary>
        internal byte HasIr;

        /// <summary>Hardware VT-d Context Entry AW encoding selected for this unit (1 for 3-level 39-bit, 2 for 4-level 48-bit, 3 for 5-level 57-bit).</summary>
        internal byte AgawCode;

        /// <summary>Non-zero when this DRHD unit has INCLUDE_PCI_ALL set in ACPI DMAR.</summary>
        internal byte IncludePciAll;

        /// <summary>PCI Bus/Device/Function of the AMD-Vi IOMMU capability function itself.</summary>
        internal ushort IommuPciBdf;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort PadUnit0;

        /// <summary>Explicit alignment padding.</summary>
        internal uint PadUnit1;

        /// <summary>MMIO physical base address of the IOMMU register aperture.</summary>
        internal ulong MmioBasePhys;

        /// <summary>4 KB physical address of the VT-d Root Table (or 2 MB AMD-Vi Device Table).</summary>
        internal ulong RootTablePhys;

        /// <summary>16 KB-contiguous physical base address of the 1,024-entry Interrupt Remapping Table.</summary>
        internal ulong IrtaTablePhys;

        /// <summary>4 KB physical address of the 256-entry Queued Invalidation ring (or AMD-Vi Command Buffer).</summary>
        internal ulong QiRingPhys;

        /// <summary>4 KB physical address of the hardware Invalidation Wait completion status page.</summary>
        internal ulong QiStatusPhys;

        /// <summary>4 KB physical address of the zeroed default-deny AMD-Vi dummy SLPT root page.</summary>
        internal ulong DummyRootPhys;

        /// <summary>4 KB physical address of the 256-entry AMD-Vi Event Log ring buffer.</summary>
        internal ulong EventLogPhys;
    }

    /// <summary>Represents one hardware IOMMU DMA or interrupt-remapping fault captured asynchronously inside the fault ISR.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct PendingIommuFault
    {
        /// <summary>PCI segment group of the faulting requester.</summary>
        internal ushort Segment;

        /// <summary>16-bit PCI Bus/Device/Function requester identifier (SID).</summary>
        internal ushort SourceBdf;

        /// <summary>Hardware VT-d Fault Reason (or AMD-Vi Event Code).</summary>
        internal byte FaultReason;

        /// <summary>Non-zero when the faulting DMA transaction was a read rather than a write.</summary>
        internal byte IsRead;

        /// <summary>Non-zero when the fault ISR context-cache or IOTLB invalidation timed out.</summary>
        internal byte FlushTimedOut;

        /// <summary>Explicit alignment padding.</summary>
        internal byte Pad;

        /// <summary>Page-aligned faulting I/O virtual address captured from FRCD.</summary>
        internal ulong FaultIova;
    }

    /// <summary>Static storage holding up to 16 <see cref="HardwareIommuUnitState"/> descriptors.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct HardwareIommuUnitStorage
    {
        /// <summary>Raw byte backing store sized for 16 hardware IOMMU units.</summary>
        internal fixed byte Bytes[16 * 128];
    }

    /// <summary>Static 16-slot FIFO buffer staging asynchronous hardware IOMMU faults between ISR and scheduler teardown.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct PendingIommuFaultStorage
    {
        /// <summary>Raw byte backing store sized for 16 <see cref="PendingIommuFault"/> entries.</summary>
        internal fixed byte Bytes[16 * 16];
    }

    /// <summary>Drives Intel VT-d and AMD-Vi hardware registers, Queued Invalidation, IRTE programming, and fault-interrupt quarantine.</summary>
    internal static unsafe class IommuHardware
    {
        /// <summary>VT-d Capability Register offset.</summary>
        private const uint VtdRegCap = 0x08u;

        /// <summary>VT-d Extended Capability Register offset.</summary>
        private const uint VtdRegEcap = 0x10u;

        /// <summary>VT-d Global Command Register offset.</summary>
        private const uint VtdRegGcmd = 0x18u;

        /// <summary>VT-d Global Status Register offset.</summary>
        private const uint VtdRegGsts = 0x1Cu;

        /// <summary>VT-d Root Table Address Register offset.</summary>
        private const uint VtdRegRtaddr = 0x20u;

        /// <summary>VT-d Fault Status Register offset.</summary>
        private const uint VtdRegFsts = 0x34u;

        /// <summary>VT-d Fault Event Control Register offset.</summary>
        private const uint VtdRegFectl = 0x38u;

        /// <summary>VT-d Fault Event Data Register offset.</summary>
        private const uint VtdRegFedata = 0x3Cu;

        /// <summary>VT-d Fault Event Address Register offset.</summary>
        private const uint VtdRegFeaddr = 0x40u;

        /// <summary>VT-d Fault Event Upper Address Register offset.</summary>
        private const uint VtdRegFeuaddr = 0x44u;

        /// <summary>VT-d Protected Memory Enable Register offset.</summary>
        private const uint VtdRegPmen = 0x64u;

        /// <summary>VT-d Invalidation Queue Tail Register offset.</summary>
        private const uint VtdRegIqt = 0x88u;

        /// <summary>VT-d Invalidation Queue Address Register offset.</summary>
        private const uint VtdRegIqa = 0x90u;

        /// <summary>VT-d Interrupt Remapping Table Address Register offset.</summary>
        private const uint VtdRegIrta = 0xB8u;

        /// <summary>VT-d GCMD/GSTS Translation Enable bit (bit 31).</summary>
        private const uint VtdGcmdTe = 1u << 31;

        /// <summary>VT-d GCMD/GSTS Set Root Table Pointer bit (bit 30).</summary>
        private const uint VtdGcmdSrtp = 1u << 30;

        /// <summary>VT-d GCMD/GSTS Write Buffer Flush bit (bit 27).</summary>
        private const uint VtdGcmdWbf = 1u << 27;

        /// <summary>VT-d GCMD/GSTS Queued Invalidation Enable bit (bit 26).</summary>
        private const uint VtdGcmdQie = 1u << 26;

        /// <summary>VT-d GCMD/GSTS Interrupt Remapping Enable bit (bit 25).</summary>
        private const uint VtdGcmdIre = 1u << 25;

        /// <summary>VT-d GCMD/GSTS Set Interrupt Remap Table Pointer bit (bit 24).</summary>
        private const uint VtdGcmdSirtp = 1u << 24;

        /// <summary>Persistent GCMD enable mask preserving TE, QIE, and IRE while keeping CFI=0 and one-shot bits cleared.</summary>
        private const uint VtdGcmdPreserveMask = VtdGcmdTe | VtdGcmdQie | VtdGcmdIre;

        /// <summary>Maximum hardware IOMMU units managed concurrently.</summary>
        internal const int MaxUnits = 16;

        /// <summary>Capacity of the pending hardware IOMMU fault FIFO.</summary>
        private const int MaxPendingFaults = 16;

        /// <summary>Rank-5 leaf IRQ-safe spinlock serializing hardware IOMMU MMIO queues, context writes, and fault records.</summary>
        internal static TicketSpinLock IommuHwLock;

        /// <summary>Atomic flag set to 1 while at least one hardware IOMMU fault awaits scheduler teardown.</summary>
        internal static uint HasPendingFaults;

        /// <summary>Cumulative count of hardware IOMMU DMA faults intercepted across this boot.</summary>
        internal static ulong TotalHardwareFaults;

        /// <summary>Most recent faulting IOVA observed by <see cref="HandleFaultInterrupt"/>.</summary>
        internal static ulong LastFaultIova;

        /// <summary>Most recent faulting PCI BDF observed by <see cref="HandleFaultInterrupt"/>.</summary>
        internal static ushort LastFaultBdf;

        /// <summary>Most recent hardware fault reason byte observed by <see cref="HandleFaultInterrupt"/>.</summary>
        internal static byte LastFaultReason;

        /// <summary>Number of initialized hardware IOMMU units.</summary>
        internal static uint ActiveUnitCount;

        /// <summary>Static storage for active hardware IOMMU unit descriptors.</summary>
        private static HardwareIommuUnitStorage _units;

        /// <summary>Static FIFO storage for pending hardware IOMMU faults.</summary>
        private static PendingIommuFaultStorage _pendingFaults;

        /// <summary>Head index of <see cref="_pendingFaults"/>.</summary>
        private static uint _faultHead;

        /// <summary>Tail index of <see cref="_pendingFaults"/>.</summary>
        private static uint _faultTail;

        /// <summary>Number of queued faults in <see cref="_pendingFaults"/>.</summary>
        private static uint _faultCount;

        /// <summary>Returns a pointer to hardware unit <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based hardware unit index (0..3).</param>
        /// <returns>Pointer to the <see cref="HardwareIommuUnitState"/> slot.</returns>
        internal static HardwareIommuUnitState* GetUnitPtr(uint index)
        {
            fixed (HardwareIommuUnitStorage* s = &_units)
            {
                return ((HardwareIommuUnitState*)s->Bytes) + index;
            }
        }

        /// <summary>Returns a pointer to pending fault slot <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based slot index (0..15).</param>
        /// <returns>Pointer to the <see cref="PendingIommuFault"/> slot.</returns>
        private static PendingIommuFault* GetPendingFaultPtr(uint index)
        {
            fixed (PendingIommuFaultStorage* s = &_pendingFaults)
            {
                return ((PendingIommuFault*)s->Bytes) + index;
            }
        }

        /// <summary>Parses ACPI MCFG/DMAR/IVRS, discovers PCIe endpoints, maps kernel MMIO pages, and boots hardware IOMMU in default-deny mode.</summary>
        internal static void InitializeAfterSmp()
        {
            IommuDomainStore.ResetAllForTests();
            ActiveUnitCount = 0;
            TotalHardwareFaults = 0;
            LastFaultIova = 0;
            LastFaultBdf = 0;
            LastFaultReason = 0;
            _faultHead = 0;
            _faultTail = 0;
            _faultCount = 0;
            fixed (uint* hp = &HasPendingFaults)
            {
                CpuNative.VolatileWriteU32(hp, 0u);
            }
            fixed (HardwareIommuUnitStorage* s = &_units)
            {
                for (int i = 0; i < sizeof(HardwareIommuUnitStorage); i++)
                {
                    s->Bytes[i] = 0;
                }
            }

            AcpiIommu.ParseMcfgFromRsdp(CpuIdFloor.RsdpPhysicalAddress);

            if (AcpiIommu.McfgFound)
            {
                for (uint s = 0; s < AcpiIommu.McfgSegmentCount; s++)
                {
                    McfgSegmentEntry* seg = AcpiIommu.GetMcfgSegment(s);
                    ulong startPhys = seg->EcamBasePhys + ((ulong)seg->StartBus << 20);
                    ulong endPhys = seg->EcamBasePhys + (((ulong)seg->EndBus + 1UL) << 20);
                    for (ulong p = startPhys & ~0x1F_FFFFUL; p < endPhys; p += PageTables.Page2M)
                    {
                        PageTables.MapKernelMmio2M(p);
                    }
                }
                KernelPlatform.ShootdownTlb(null, 0UL, fullFlush: true);
            }

            AcpiIommu.ParseIommuTablesFromRsdp(CpuIdFloor.RsdpPhysicalAddress);

            if (AcpiIommu.McfgFound)
            {
                PciConfig.DiscoverEndpoints(maxBusToScan: 255);

                for (uint id = 1u; id <= (uint)IommuDomainStore.MaxDevices; id++)
                {
                    DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(id);
                    if (dev->Active == 0 || dev->MsixCapOffset == 0 || dev->MsixTableBir >= 6)
                    {
                        continue;
                    }
                    ulong barPhys = dev->BarBasePhys[dev->MsixTableBir];
                    ulong barSize = dev->BarByteSize[dev->MsixTableBir];
                    if (barPhys == 0 || barPhys >= PciConfig.MaxDirectMapMmioPhys)
                    {
                        continue;
                    }
                    ulong tableStart = (barPhys + dev->MsixTableOffset) & PageTables.AddrMask;
                    ulong tableEnd = barPhys + dev->MsixTableOffset + ((ulong)dev->MsixTableCount * 16UL);
                    ulong barEnd = barPhys + barSize;
                    if (tableEnd > barEnd)
                    {
                        tableEnd = barEnd;
                    }
                    for (ulong pg = tableStart; pg < tableEnd; pg += PageTables.Page4K)
                    {
                        PageTables.MapKernelMmio4K(pg);
                    }
                }
            }

            bool activated = false;
            bool intRemapActive = false;
            if (AcpiIommu.DmarFound && AcpiIommu.DmarIntrRemapSupported && AcpiIommu.DrhdCount > 0)
            {
                activated = InitializeIntelVtdUnits();
                intRemapActive = activated;
            }
            else if (AcpiIommu.IvrsFound && AcpiIommu.IvhdCount > 0)
            {
                activated = AmdViHardware.InitializeUnits();
                intRemapActive = activated;
            }

            string kindStr = IommuDomainStore.BackendKind == IommuBackendKind.IntelVtd
                ? "vtd"
                : (IommuDomainStore.BackendKind == IommuBackendKind.AmdVi ? "amdvi" : "none");

            Telemetry.Begin("iommu", "init", "pass");
            Telemetry.FieldDec("active", activated ? 1UL : 0UL);
            Telemetry.FieldStr("kind", kindStr);
            Telemetry.FieldDec("mcfg", AcpiIommu.McfgFound ? 1UL : 0UL);
            Telemetry.FieldDec("dmar", AcpiIommu.DmarFound ? 1UL : 0UL);
            Telemetry.FieldDec("ivrs", AcpiIommu.IvrsFound ? 1UL : 0UL);
            Telemetry.FieldDec("intremap", intRemapActive ? 1UL : 0UL);
            Telemetry.FieldDec("devices", IommuDomainStore.DeviceCount);
            Telemetry.FieldDec("iommu_frames", IommuDomainStore.AllocatedFrameCount);
            Telemetry.End();

            SerialCom1.Write("[BASALT] IOMMU init (active=");
            SerialCom1.WriteDec(activated ? 1UL : 0UL);
            SerialCom1.Write(" kind=");
            SerialCom1.Write(kindStr);
            SerialCom1.Write(" devices=");
            SerialCom1.WriteDec(IommuDomainStore.DeviceCount);
            SerialCom1.Write(" frames=");
            SerialCom1.WriteDec(IommuDomainStore.AllocatedFrameCount);
            SerialCom1.WriteLine(")");
        }

        /// <summary>Initializes all discovered Intel VT-d DRHD units with default-deny Root/Context tables, pre-installed RMRR continuity, QI, IRTE, and fault IRQs.</summary>
        /// <returns>True when all active VT-d units initialized DMA Translation and at least one unit activated Interrupt Remapping.</returns>
        private static bool InitializeIntelVtdUnits()
        {
            uint unitLimit = AcpiIommu.DrhdCount < MaxUnits ? AcpiIommu.DrhdCount : (uint)MaxUnits;
            bool any39BitUnit = false;
            bool any57BitOnlyUnit = false;
            bool allCoherent = true;
            bool allSupport2M = true;
            bool anyUnitHasIr = false;

            for (uint u = 0; u < unitLimit; u++)
            {
                DmarDrhdUnit* drhd = AcpiIommu.GetDrhdUnit(u);
                ulong mmio = drhd->RegisterBasePhys;
                if (mmio == 0 || mmio >= PciConfig.MaxDirectMapMmioPhys)
                {
                    return false;
                }
                PageTables.MapKernelMmio4K(mmio);
                PageTables.MapKernelMmio4K(mmio + PageTables.Page4K);

                ulong cap = KernelPlatform.ReadMmioU64(mmio + VtdRegCap);
                ulong ecap = KernelPlatform.ReadMmioU64(mmio + VtdRegEcap);

                ulong faultEnd = (((cap >> 24) & 0x3FFUL) * 16UL) + ((((cap >> 40) & 0xFFUL) + 1UL) * 16UL);
                ulong iotlbEnd = ((((ecap >> 8) & 0x3FFUL) * 16UL) + 16UL);
                ulong maxDrhdOff = faultEnd > iotlbEnd ? faultEnd : iotlbEnd;
                for (ulong extraOff = 2UL * PageTables.Page4K; extraOff < maxDrhdOff; extraOff += PageTables.Page4K)
                {
                    PageTables.MapKernelMmio4K(mmio + extraOff);
                }

                bool hasIr = (ecap & (1UL << 3)) != 0;
                bool hasQi = (ecap & (1UL << 1)) != 0;
                uint sagaw = (uint)((cap >> 8) & 0x1FUL);
                if (!hasQi || (sagaw & 0x0Eu) == 0u)
                {
                    return false;
                }
                if (hasIr)
                {
                    anyUnitHasIr = true;
                }
                if ((sagaw & 0x06u) == 0u && (sagaw & 0x08u) != 0u)
                {
                    any57BitOnlyUnit = true;
                }
                else if ((sagaw & 0x04u) == 0u)
                {
                    any39BitUnit = true;
                }
                if ((ecap & 1UL) == 0UL)
                {
                    allCoherent = false;
                }
                if ((cap & (1UL << 34)) == 0UL)
                {
                    allSupport2M = false;
                }
            }

            if (!anyUnitHasIr || unitLimit == 0)
            {
                return false;
            }

            int swSlptLevels = any57BitOnlyUnit ? 5 : 4;
            byte swAgawCode = any57BitOnlyUnit ? (byte)3 : (byte)2;

            for (uint u = 0; u < unitLimit; u++)
            {
                DmarDrhdUnit* drhd = AcpiIommu.GetDrhdUnit(u);
                ulong mmio = drhd->RegisterBasePhys;
                ulong cap = KernelPlatform.ReadMmioU64(mmio + VtdRegCap);
                ulong ecap = KernelPlatform.ReadMmioU64(mmio + VtdRegEcap);
                bool hasIr = (ecap & (1UL << 3)) != 0;
                uint sagaw = (uint)((cap >> 8) & 0x1FUL);
                byte unitAgaw = (sagaw & 0x04u) != 0u ? (byte)2 : ((sagaw & 0x02u) != 0u ? (byte)1 : (byte)3);

                ulong rootPhys = PhysicalAllocator.AllocZeroFrame4K();
                ulong irtaPhys = hasIr ? PhysicalAllocator.AllocZeroContiguous4K(4u) : 0UL;
                ulong qiRingPhys = PhysicalAllocator.AllocZeroFrame4K();
                ulong qiStatPhys = PhysicalAllocator.AllocZeroFrame4K();
                if (rootPhys == 0 || (hasIr && irtaPhys == 0) || qiRingPhys == 0 || qiStatPhys == 0)
                {
                    return false;
                }
                if (!IommuDomainStore.RegisterPermanentHardwareFrame(rootPhys))
                {
                    return false;
                }
                if (hasIr)
                {
                    for (uint p = 0; p < 4u; p++)
                    {
                        if (!IommuDomainStore.RegisterPermanentHardwareFrame(irtaPhys + ((ulong)p * PageTables.Page4K)))
                        {
                            return false;
                        }
                    }
                }
                if (!IommuDomainStore.RegisterPermanentHardwareFrame(qiRingPhys) ||
                    !IommuDomainStore.RegisterPermanentHardwareFrame(qiStatPhys))
                {
                    return false;
                }

                ulong* rootVirt = (ulong*)KernelPlatform.PhysToVirt(rootPhys);
                bool coherent = (ecap & 1UL) != 0UL;

                if (!PreallocateContextTableForBus(rootVirt, 0, coherent))
                {
                    return false;
                }
                for (uint d = 1u; d <= (uint)IommuDomainStore.MaxDevices; d++)
                {
                    DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(d);
                    if (dev->Active != 0 && dev->UnitIndex == u)
                    {
                        byte bus = (byte)(dev->Bdf >> 8);
                        if (!PreallocateContextTableForBus(rootVirt, bus, coherent))
                        {
                            return false;
                        }
                        if (dev->HasRmrr != 0)
                        {
                            if (!IommuDomainStore.TryBuildPermanentRmrrSlpt(dev, IommuBackendKind.IntelVtd, swSlptLevels, coherent, out ulong rmrrRoot))
                            {
                                return false;
                            }
                            ulong hwRmrrRoot = IommuDomainStore.ResolveVtdUnitSlptRoot(rmrrRoot, unitAgaw, swSlptLevels);
                            if (hwRmrrRoot == 0UL)
                            {
                                return false;
                            }
                            byte devFn = (byte)(dev->Bdf & 0xFF);
                            ulong ctxTablePhys = rootVirt[(int)bus * 2] & PageTables.AddrMask;
                            ulong* ctxEntry = (ulong*)(KernelPlatform.PhysToVirt(ctxTablePhys) + ((ulong)devFn * 16UL));
                            ctxEntry[1] = ((ulong)dev->DomainId << 8) | ((ulong)unitAgaw & 7UL);
                            ctxEntry[0] = hwRmrrRoot | 1UL;
                            KernelPlatform.FlushCacheLineIfNeeded((ulong)ctxEntry, coherent);
                        }
                    }
                }

                HardwareIommuUnitState* st = GetUnitPtr(u);
                st->Active = 1u;
                st->Segment = drhd->Segment;
                st->FaultRegOffset = (uint)(((cap >> 24) & 0x3FFUL) * 16UL);
                st->FaultRegCount = (ushort)(((cap >> 40) & 0xFFUL) + 1UL);
                st->IotlbRegOffset = (uint)((((ecap >> 8) & 0x3FFUL) * 16UL) + 8UL);
                st->QiTail = 0;
                st->QiWaitSeq = 0;
                st->UseEim = (hasIr && LocalApic.UseX2Apic && (ecap & (1UL << 4)) != 0UL) ? (byte)1 : (byte)0;
                st->Coherent = coherent ? (byte)1 : (byte)0;
                st->RequireWbf = (cap & (1UL << 4)) != 0UL ? (byte)1 : (byte)0;
                st->CachingMode = (cap & (1UL << 7)) != 0UL ? (byte)1 : (byte)0;
                st->PsiSupported = (cap & (1UL << 39)) != 0UL ? (byte)1 : (byte)0;
                st->HasIr = hasIr ? (byte)1 : (byte)0;
                st->AgawCode = unitAgaw;
                st->IncludePciAll = (drhd->Flags & AcpiIommu.DrhdFlagIncludePciAll) != 0 ? (byte)1 : (byte)0;
                st->MmioBasePhys = mmio;
                st->RootTablePhys = rootPhys;
                st->IrtaTablePhys = irtaPhys;
                st->QiRingPhys = qiRingPhys;
                st->QiStatusPhys = qiStatPhys;

                uint pmen = KernelPlatform.ReadMmioU32(mmio + VtdRegPmen);
                if ((pmen & ((1u << 31) | 1u)) != 0u)
                {
                    KernelPlatform.WriteMmioU32(mmio + VtdRegPmen, 0u);
                    for (uint w = 0; w < 10_000_000u; w++)
                    {
                        if ((KernelPlatform.ReadMmioU32(mmio + VtdRegPmen) & 1u) == 0u)
                        {
                            break;
                        }
                        if ((w & 0x3FFu) == 0u)
                        {
                            TlbShootdown.ServicePendingIfTargeted();
                        }
                        CpuNative.SpinPause();
                    }
                }

                uint preGsts = KernelPlatform.ReadMmioU32(mmio + VtdRegGsts);
                if ((preGsts & VtdGcmdIre) != 0u && !SetVtdGcmdBit(mmio, VtdGcmdIre, enable: false))
                {
                    return false;
                }
                if ((preGsts & VtdGcmdQie) != 0u && !SetVtdGcmdBit(mmio, VtdGcmdQie, enable: false))
                {
                    return false;
                }

                if (st->RequireWbf != 0)
                {
                    TriggerVtdWriteBufferFlush(mmio);
                }

                KernelPlatform.WriteMmioU64(mmio + VtdRegIqt, 0UL);
                KernelPlatform.WriteMmioU64(mmio + VtdRegIqa, qiRingPhys & PageTables.AddrMask);
                if (!SetVtdGcmdBit(mmio, VtdGcmdQie, enable: true))
                {
                    return false;
                }

                KernelPlatform.WriteMmioU64(mmio + VtdRegRtaddr, rootPhys & PageTables.AddrMask);
                if (!PulseVtdOneShotGcmd(mmio, VtdGcmdSrtp))
                {
                    return false;
                }
                if (!SubmitVtdQiContextAndIotlbWait(st, flushContext: true, domainId: 0, bdf: 0))
                {
                    return false;
                }
                if (!SetVtdGcmdBit(mmio, VtdGcmdTe, enable: true))
                {
                    return false;
                }

                if (st->HasIr != 0)
                {
                    ulong irtaVal = (irtaPhys & PageTables.AddrMask) | (st->UseEim != 0 ? (1UL << 11) : 0UL) | 9UL;
                    KernelPlatform.WriteMmioU64(mmio + VtdRegIrta, irtaVal);
                    if (!PulseVtdOneShotGcmd(mmio, VtdGcmdSirtp))
                    {
                        return false;
                    }
                    if (!SubmitVtdQiIecWait(st, 0xFFFF_FFFFu))
                    {
                        return false;
                    }
                    if (!SetVtdGcmdBit(mmio, VtdGcmdIre, enable: true))
                    {
                        return false;
                    }
                }

                ClearAllVtdFaultRecords(st);
                uint bspApic = AcpiMadt.BspApicId;
                KernelPlatform.WriteMmioU32(mmio + VtdRegFedata, LocalApic.VectorIommuFault);
                KernelPlatform.WriteMmioU32(mmio + VtdRegFeaddr, 0xFEE0_0000u | ((bspApic & 0xFFu) << 12));
                KernelPlatform.WriteMmioU32(mmio + VtdRegFeuaddr, bspApic & 0xFFFF_FF00u);
                KernelPlatform.WriteMmioU32(mmio + VtdRegFectl, 0u);

                ActiveUnitCount++;
            }

            if (ActiveUnitCount == 0)
            {
                return false;
            }

            IommuDomainStore.ActivateHardware(
                IommuBackendKind.IntelVtd,
                swSlptLevels,
                swAgawCode,
                allCoherent,
                maxIovaOverride: any39BitUnit ? (1UL << 39) : 0UL,
                supportsSuperpage2M: allSupport2M);
            return true;
        }

        /// <summary>Updates the hardware Context Entry for <paramref name="bdf"/> and completes synchronous Context-Cache and IOTLB invalidation.</summary>
        /// <param name="unitIndex">Owning IOMMU unit index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <param name="slptRootPhys">4 KB physical root address of the SLPT, or 0 when clearing.</param>
        /// <param name="agawCode">VT-d AW encoding (1 for 39-bit, 2 for 48-bit).</param>
        /// <param name="present">True to install active translation, false to revert to default-deny.</param>
        /// <returns>True once hardware confirmed completion of context and IOTLB invalidation.</returns>
        internal static bool SyncDeviceContextAndFlush(
            byte unitIndex,
            ushort bdf,
            ushort domainId,
            ulong slptRootPhys,
            byte agawCode,
            bool present)
        {
            if (unitIndex >= ActiveUnitCount)
            {
                return false;
            }

            bool ok = false;
            fixed (TicketSpinLock* lk = &IommuHwLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
                HardwareIommuUnitState* unit = GetUnitPtr(unitIndex);
                if (unit->Active != 0)
                {
                    if (IommuDomainStore.BackendKind == IommuBackendKind.IntelVtd)
                    {
                        ok = WriteVtdContextEntryAndFlushLocked(unit, bdf, domainId, slptRootPhys, agawCode, present, allowRmrrFallback: true);
                        if (!present)
                        {
                            ClearVtdFaultRecordsForBdfLocked(unit, bdf);
                        }
                    }
                    else if (IommuDomainStore.BackendKind == IommuBackendKind.AmdVi)
                    {
                        ok = AmdViHardware.WriteDteAndFlushLocked(unit, bdf, domainId, slptRootPhys, present, allowRmrrFallback: true);
                        if (!present)
                        {
                            ClearPendingFaultsForBdfLocked(unit->Segment, bdf);
                        }
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
            return ok;
        }

        /// <summary>Executes a synchronous hardware IOTLB flush for <paramref name="domainId"/> under <see cref="IommuHwLock"/>.</summary>
        /// <param name="unitIndex">Owning IOMMU unit index.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <returns>True once hardware confirmed IOTLB invalidation completion.</returns>
        internal static bool FlushIotlbSynchronous(byte unitIndex, ushort domainId)
        {
            if (unitIndex >= ActiveUnitCount)
            {
                return false;
            }

            bool ok = false;
            fixed (TicketSpinLock* lk = &IommuHwLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
                HardwareIommuUnitState* unit = GetUnitPtr(unitIndex);
                if (unit->Active != 0)
                {
                    if (IommuDomainStore.BackendKind == IommuBackendKind.IntelVtd)
                    {
                        ok = SubmitVtdQiContextAndIotlbWait(unit, flushContext: false, domainId: domainId, bdf: 0);
                    }
                    else if (IommuDomainStore.BackendKind == IommuBackendKind.AmdVi)
                    {
                        ok = AmdViHardware.FlushIotlbRangeLocked(unit, domainId, 0UL, 0u);
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
            return ok;
        }

        /// <summary>Executes a page-selective or domain-selective synchronous hardware IOTLB flush under <see cref="IommuHwLock"/>.</summary>
        /// <param name="unitIndex">Owning IOMMU unit index.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <param name="iova">4 KB-aligned starting I/O virtual address.</param>
        /// <param name="pageCount">Number of contiguous 4 KB pages affected.</param>
        /// <param name="wasPresent">True when unmapping or replacing an existing translation, false for a new mapping.</param>
        /// <returns>True once hardware confirmed completion or no invalidation was required.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool FlushIotlbRangeSynchronous(byte unitIndex, ushort domainId, ulong iova, uint pageCount, bool wasPresent)
        {
            if (unitIndex >= ActiveUnitCount)
            {
                return false;
            }

            TicketSpinLock* lk = (TicketSpinLock*)Unsafe.AsPointer(ref IommuHwLock);
            CpuLocalData* cpu = CpuLocal.IsInitialized ? CpuLocal.Current() : null;
            bool fastNested = cpu != null && cpu->HeldLockRankMask != 0;
            byte prevRank = 0;
            SpinLockToken tok = default;
            if (fastNested)
            {
                prevRank = IrqSpinLock.AcquireWithIrqsDisabled(lk, LockRank.IommuHardware, ref cpu->HeldLockRankMask);
            }
            else
            {
                tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
            }

            bool ok = false;
            HardwareIommuUnitState* unit = GetUnitPtr(unitIndex);
            if (unit->Active != 0)
            {
                if (IommuDomainStore.BackendKind == IommuBackendKind.IntelVtd)
                {
                    if (!wasPresent && unit->CachingMode == 0)
                    {
                        ok = true;
                    }
                    else if (domainId != 0 && unit->PsiSupported != 0 && pageCount == 1u)
                    {
                        ulong iotlbLow = (3UL << 4) | (1UL << 6) | (1UL << 7) | 0x02UL | ((ulong)domainId << 16);
                        ulong iotlbHigh = iova & PageTables.AddrMask;
                        ok = EnqueueTwoVtdQiDescriptorsAndWait(unit, iotlbLow, iotlbHigh);
                    }
                    else
                    {
                        ok = SubmitVtdQiContextAndIotlbWait(unit, flushContext: false, domainId: domainId, bdf: 0);
                    }
                }
                else if (IommuDomainStore.BackendKind == IommuBackendKind.AmdVi)
                {
                    ok = AmdViHardware.FlushIotlbRangeLocked(unit, domainId, iova, pageCount);
                }
            }

            if (fastNested)
            {
                IrqSpinLock.ReleaseWithIrqsDisabled(lk, prevRank, ref cpu->HeldLockRankMask);
            }
            else
            {
                IrqSpinLock.Release(lk, tok);
            }
            return ok;
        }

        /// <summary>Programs a hardware VT-d IRTE locked to <paramref name="bdf"/>, flushes IEC synchronously, and updates the MSI-X table entry.</summary>
        /// <param name="unitIndex">Owning IOMMU unit index.</param>
        /// <param name="irteIndex">Zero-based IRTE slot index (0..1023).</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier locked in IRTE SID.</param>
        /// <param name="cpuVector">Target CPU IDT interrupt vector.</param>
        /// <param name="msixEntryPhys">Physical address of the 16-byte PCIe MSI-X table entry.</param>
        /// <param name="enable">True to unmask remapped delivery, or false to mask and clear the IRTE.</param>
        /// <returns>True once hardware confirmed IEC invalidation completion.</returns>
        internal static bool ProgramIrteAndMsix(
            byte unitIndex,
            uint irteIndex,
            ushort bdf,
            byte cpuVector,
            ulong msixEntryPhys,
            bool enable)
        {
            if (unitIndex >= ActiveUnitCount || irteIndex >= 1024u)
            {
                return false;
            }

            bool ok = false;
            fixed (TicketSpinLock* lk = &IommuHwLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
                HardwareIommuUnitState* unit = GetUnitPtr(unitIndex);
                if (unit->Active != 0 && IommuDomainStore.BackendKind == IommuBackendKind.AmdVi)
                {
                    ok = AmdViHardware.ProgramIrteAndMsixLocked(unit, irteIndex, bdf, cpuVector, msixEntryPhys, enable);
                }
                else if (unit->Active != 0 && IommuDomainStore.BackendKind == IommuBackendKind.IntelVtd)
                {
                    HardwareIommuUnitState* irUnit = unit;
                    if (irUnit->HasIr == 0)
                    {
                        irUnit = FindIrUnitForSegmentLocked(unit->Segment);
                    }
                    if (irUnit != null && irUnit->IrtaTablePhys != 0UL)
                    {
                        IrqEventEntry* ev = IommuDomainStore.GetIrqEventPtr(irteIndex + 1u);
                        bool isLegacyMsi = (msixEntryPhys & 1UL) != 0UL;
                        ulong ecamPhys = isLegacyMsi ? (msixEntryPhys & 0x0000_FFFF_FFFF_FFFEUL) : 0UL;
                        byte msiCapOff = isLegacyMsi ? (byte)((msixEntryPhys >> 48) & 0xFFUL) : (byte)0;
                        ulong* irte = (ulong*)(KernelPlatform.PhysToVirt(irUnit->IrtaTablePhys) + ((ulong)irteIndex * 16UL));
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
                            irte[0] = 0UL;
                            irte[1] = 0UL;
                            KernelPlatform.FlushCacheLineIfNeeded((ulong)irte, irUnit->Coherent != 0);
                            ok = SubmitVtdQiIecWait(irUnit, irteIndex);
                        }
                        else
                        {
                            uint onlineCpus = (CpuLocal.IsInitialized && CpuLocal.OnlineCpuCount > 0u) ? CpuLocal.OnlineCpuCount : 1u;
                            uint targetCpu = irteIndex % onlineCpus;
                            CpuLocalData* targetSlot = CpuLocal.IsInitialized ? CpuLocal.GetCpuSlot(targetCpu) : null;
                            uint apicId = targetSlot != null ? targetSlot->ApicId : AcpiMadt.BspApicId;
                            if (irUnit->UseEim == 0 && apicId > 0xFEu)
                            {
                                apicId = AcpiMadt.BspApicId;
                            }
                            ulong dstField = irUnit->UseEim != 0
                                ? ((ulong)apicId << 32)
                                : ((ulong)(apicId & 0xFFu) << 40);
                            ulong irteLow = 1UL | ((ulong)cpuVector << 16) | dstField;
                            ulong irteHigh = (ulong)bdf | (1UL << 18);

                            bool sameMsix = !isLegacyMsi && msixEntryPhys != 0 && ev != null && ev->LastMsixEntryPhys == msixEntryPhys;
                            if (!isLegacyMsi && msixEntryPhys != 0 && (!sameMsix || (ev != null && ev->MsixUnmasked != 0)))
                            {
                                KernelPlatform.WriteMmioU32(msixEntryPhys + 12UL, 1u);
                                if (ev != null)
                                {
                                    ev->MsixUnmasked = 0;
                                }
                            }
                            irte[1] = irteHigh;
                            irte[0] = irteLow;
                            KernelPlatform.FlushCacheLineIfNeeded((ulong)irte, irUnit->Coherent != 0);
                            ok = SubmitVtdQiIecWait(irUnit, irteIndex);

                            if (!ok)
                            {
                                irte[0] = 0UL;
                                irte[1] = 0UL;
                                KernelPlatform.FlushCacheLineIfNeeded((ulong)irte, irUnit->Coherent != 0);
                            }
                            else if (isLegacyMsi)
                            {
                                uint msgAddrLow = 0xFEE0_0010u | ((irteIndex & 0x7FFFu) << 5);
                                PciConfig.ProgramMsiCapability(ecamPhys, msiCapOff, msgAddrLow, 0u, 0, enable: true);
                            }
                            else if (msixEntryPhys != 0)
                            {
                                if (!sameMsix)
                                {
                                    for (uint j = 1u; j <= (uint)IommuDomainStore.MaxIrqEvents; j++)
                                    {
                                        if (j != irteIndex + 1u)
                                        {
                                            IrqEventEntry* other = IommuDomainStore.GetIrqEventPtr(j);
                                            if (other != null && other->LastMsixEntryPhys == msixEntryPhys)
                                            {
                                                other->LastMsixEntryPhys = 0UL;
                                            }
                                        }
                                    }
                                    uint msgAddrLow = 0xFEE0_0010u | ((irteIndex & 0x7FFFu) << 5);
                                    KernelPlatform.WriteMmioU32(msixEntryPhys + 0UL, msgAddrLow);
                                    KernelPlatform.WriteMmioU32(msixEntryPhys + 4UL, 0u);
                                    KernelPlatform.WriteMmioU32(msixEntryPhys + 8UL, 0u);
                                    if (ev != null)
                                    {
                                        ev->LastMsixEntryPhys = msixEntryPhys;
                                    }
                                }
                                KernelPlatform.WriteMmioU32(msixEntryPhys + 12UL, 0u);
                                if (ev != null)
                                {
                                    ev->MsixUnmasked = 1;
                                }
                            }
                        }
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
            return ok;
        }

        /// <summary>Handles hardware IOMMU Fault Event Interrupt (0xE3), immediately quarantining faulting BDFs and queuing teardown.</summary>
        internal static void HandleFaultInterrupt()
        {
            fixed (TicketSpinLock* lk = &IommuHwLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
                for (uint u = 0; u < ActiveUnitCount; u++)
                {
                    HardwareIommuUnitState* unit = GetUnitPtr(u);
                    if (unit->Active == 0)
                    {
                        continue;
                    }
                    if (IommuDomainStore.BackendKind == IommuBackendKind.AmdVi)
                    {
                        AmdViHardware.DrainEventLogFaultsLocked(unit);
                        continue;
                    }
                    if (IommuDomainStore.BackendKind != IommuBackendKind.IntelVtd)
                    {
                        continue;
                    }

                    ulong mmio = unit->MmioBasePhys;
                    for (uint i = 0; i < unit->FaultRegCount; i++)
                    {
                        ulong frcdAddr = mmio + unit->FaultRegOffset + ((ulong)i * 16UL);
                        ulong high = KernelPlatform.ReadMmioU64(frcdAddr + 8UL);
                        if ((high & (1UL << 63)) == 0UL)
                        {
                            continue;
                        }
                        ulong low = KernelPlatform.ReadMmioU64(frcdAddr);
                        KernelPlatform.WriteMmioU32(frcdAddr + 12UL, 1u << 31);

                        ushort sid = (ushort)(high & 0xFFFFUL);
                        byte reason = (byte)((high >> 32) & 0xFFUL);
                        byte isRead = (byte)((high >> 62) & 1UL);
                        ulong faultIova = low & ~0xFFFUL;

                        TotalHardwareFaults++;
                        LastFaultBdf = sid;
                        LastFaultReason = reason;
                        LastFaultIova = faultIova;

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
                        bool faultFlushOk = WriteVtdContextEntryAndFlushLocked(unit, sid, domainId: 0, slptRootPhys: 0, agawCode: 0, present: false, allowRmrrFallback: false);
                        RecordPendingFaultLocked(unit->Segment, sid, reason, isRead, faultFlushOk, faultIova);
                    }

                    KernelPlatform.WriteMmioU32(mmio + VtdRegFsts, 0x7Du);
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Drains queued hardware IOMMU faults in clean Ring-0 scheduler context, terminating owning tasks and posting FaultRecords.</summary>
        internal static void DrainPendingFaults()
        {
            fixed (uint* hp = &HasPendingFaults)
            {
                if (CpuNative.VolatileReadU32(hp) == 0u)
                {
                    return;
                }
            }

            while (true)
            {
                PendingIommuFault rec = default;
                bool hasOne = false;

                fixed (TicketSpinLock* lk = &IommuHwLock)
                {
                    SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.IommuHardware);
                    if (_faultCount > 0u)
                    {
                        rec = *GetPendingFaultPtr(_faultHead);
                        _faultHead = (_faultHead + 1u) & (MaxPendingFaults - 1u);
                        _faultCount--;
                        hasOne = true;
                        if (_faultCount == 0u)
                        {
                            fixed (uint* hp = &HasPendingFaults)
                            {
                                CpuNative.VolatileWriteU32(hp, 0u);
                            }
                        }
                    }
                    else
                    {
                        fixed (uint* hp = &HasPendingFaults)
                        {
                            CpuNative.VolatileWriteU32(hp, 0u);
                        }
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
                    foundOwner = IommuDomainStore.QuarantineFaultingDeviceByBdfLocked(rec.Segment, rec.SourceBdf, out ownerTaskId, out ownerTaskGen, rec.FlushTimedOut != 0);
                    IrqSpinLock.Release(vlk, vTok);
                    if (foundOwner)
                    {
                        ChannelStore.WakeSatisfiedWaitersLocked(CpuNative.Rdtsc());
                    }
                    IrqSpinLock.Release(tlk, tTok);
                }

                if (!foundOwner || ownerTaskId == 0)
                {
                    continue;
                }

                TaskControlBlock* owner = TaskManager.GetTaskById(ownerTaskId);
                if (owner == null || owner->State == TaskState.Free)
                {
                    continue;
                }

                bool freeze = (owner->Flags & TaskFlags.FreezeOnFault) != 0;
                FaultRecord faultRec = new FaultRecord
                {
                    FaultingTask = owner->FaultCorrelationId != 0 ? owner->FaultCorrelationId : ownerTaskId,
                    FaultKind = FaultKinds.IommuDma,
                    ExtraCode = ((uint)rec.SourceBdf << 16) | rec.FaultReason,
                    FaultRip = 0,
                    FaultAddress = rec.FaultIova,
                    FrozenStateHandle = 0
                };
                TaskManager.StopOrFreezeTask(owner, ownerTaskGen, freeze, faultFrame: null, faultingThreadId: 0u, in faultRec);
            }
        }

        /// <summary>Allocates and links a zeroed default-deny 4 KB VT-d Context Table for <paramref name="bus"/> if not already present.</summary>
        /// <param name="rootVirt">Higher-half pointer to the 256-entry Root Table.</param>
        /// <param name="bus">PCI bus number (0..255).</param>
        /// <param name="coherent">True when VT-d page walks snoop CPU caches.</param>
        /// <returns>True if the bus entry is linked to a valid Context Table.</returns>
        private static bool PreallocateContextTableForBus(ulong* rootVirt, byte bus, bool coherent)
        {
            ulong* rootEntry = rootVirt + ((int)bus * 2);
            if ((rootEntry[0] & 1UL) != 0UL)
            {
                return true;
            }
            ulong ctxPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (ctxPhys == 0)
            {
                return false;
            }
            if (!IommuDomainStore.RegisterPermanentHardwareFrame(ctxPhys))
            {
                PhysicalAllocator.FreeFrame4K(ctxPhys);
                return false;
            }
            rootEntry[1] = 0UL;
            rootEntry[0] = (ctxPhys & PageTables.AddrMask) | 1UL;
            KernelPlatform.FlushCacheLineIfNeeded((ulong)rootEntry, coherent);
            return true;
        }

        /// <summary>Finds an active VT-d hardware unit on <paramref name="segment"/> with hardware Interrupt Remapping enabled.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <returns>Pointer to the IR-capable unit, or null if none exists on <paramref name="segment"/>.</returns>
        private static HardwareIommuUnitState* FindIrUnitForSegmentLocked(ushort segment)
        {
            HardwareIommuUnitState* fallback = null;
            for (uint u = 0; u < ActiveUnitCount; u++)
            {
                HardwareIommuUnitState* cand = GetUnitPtr(u);
                if (cand->Active != 0 && cand->Segment == segment && cand->HasIr != 0)
                {
                    if (cand->IncludePciAll != 0)
                    {
                        return cand;
                    }
                    if (fallback == null)
                    {
                        fallback = cand;
                    }
                }
            }
            return fallback;
        }

        /// <summary>Writes a VT-d Context Entry for <paramref name="bdf"/> and executes synchronous Context-Cache and IOTLB invalidation under IommuHwLock.</summary>
        /// <param name="unit">Target VT-d hardware unit state.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier.</param>
        /// <param name="domainId">Non-zero hardware domain identifier when installing, or 0 for global flush.</param>
        /// <param name="slptRootPhys">4 KB physical root address of the device SLPT.</param>
        /// <param name="agawCode">VT-d AW encoding.</param>
        /// <param name="present">True to install active translation, or false to clear or restore RMRR continuity.</param>
        /// <param name="allowRmrrFallback">True to restore a non-quarantined device's permanent RMRR SLPT when <paramref name="present"/> is false.</param>
        /// <returns>True once hardware confirmed completion of write-buffer flush and QI invalidation.</returns>
        private static bool WriteVtdContextEntryAndFlushLocked(
            HardwareIommuUnitState* unit,
            ushort bdf,
            ushort domainId,
            ulong slptRootPhys,
            byte agawCode,
            bool present,
            bool allowRmrrFallback)
        {
            byte bus = (byte)(bdf >> 8);
            byte devFn = (byte)(bdf & 0xFF);
            ulong* rootVirt = (ulong*)KernelPlatform.PhysToVirt(unit->RootTablePhys);
            ulong rootLow = rootVirt[(int)bus * 2];
            if ((rootLow & 1UL) == 0UL)
            {
                return false;
            }

            ulong ctxTablePhys = rootLow & PageTables.AddrMask;
            ulong* ctxEntry = (ulong*)(KernelPlatform.PhysToVirt(ctxTablePhys) + ((ulong)devFn * 16UL));

            bool installPresent = false;
            ushort effDomain = domainId;
            ulong effRoot = slptRootPhys;
            byte effAgaw = agawCode;

            if (present && slptRootPhys != 0 && domainId != 0)
            {
                installPresent = true;
            }
            else if (!present && allowRmrrFallback && IommuDomainStore.TryGetDeviceRmrrFallback(unit->Segment, bdf, out ushort fbDomain, out ulong fbRoot))
            {
                installPresent = true;
                effDomain = fbDomain;
                effRoot = fbRoot;
                effAgaw = IommuDomainStore.AgawCode;
            }

            byte hwAgaw = unit->AgawCode != 0 ? unit->AgawCode : effAgaw;
            ulong hwRoot = installPresent ? IommuDomainStore.ResolveVtdUnitSlptRoot(effRoot, hwAgaw) : 0UL;
            if (installPresent && hwRoot != 0UL)
            {
                ctxEntry[1] = ((ulong)effDomain << 8) | ((ulong)hwAgaw & 7UL);
                KernelPlatform.FlushCacheLineIfNeeded((ulong)ctxEntry, unit->Coherent != 0);
                ctxEntry[0] = hwRoot | 1UL;
                KernelPlatform.FlushCacheLineIfNeeded((ulong)ctxEntry, unit->Coherent != 0);
            }
            else
            {
                ctxEntry[0] = 0UL;
                ctxEntry[1] = 0UL;
                KernelPlatform.FlushCacheLineIfNeeded((ulong)ctxEntry, unit->Coherent != 0);
            }

            if (unit->RequireWbf != 0 && !TriggerVtdWriteBufferFlush(unit->MmioBasePhys))
            {
                if (!allowRmrrFallback || !installPresent)
                {
                    ctxEntry[0] = 0UL;
                    ctxEntry[1] = 0UL;
                    KernelPlatform.FlushCacheLineIfNeeded((ulong)ctxEntry, unit->Coherent != 0);
                }
                return false;
            }
            ushort flushDomain = present ? effDomain : (ushort)0;
            ushort flushBdf = present ? bdf : (ushort)0;
            bool flushed = SubmitVtdQiContextAndIotlbWait(unit, flushContext: true, domainId: flushDomain, bdf: flushBdf);
            if (!flushed && present)
            {
                ctxEntry[0] = 0UL;
                ctxEntry[1] = 0UL;
                KernelPlatform.FlushCacheLineIfNeeded((ulong)ctxEntry, unit->Coherent != 0);
            }
            return flushed;
        }

        /// <summary>Updates a persistent VT-d Global Command bit and waits for the matching Global Status bit.</summary>
        /// <param name="mmio">Physical base address of the VT-d unit.</param>
        /// <param name="bit">Single persistent GCMD/GSTS bit to set or clear.</param>
        /// <param name="enable">True to set the bit, false to clear it.</param>
        /// <returns>True when GSTS matched the requested bit within the bounded hardware timeout.</returns>
        private static bool SetVtdGcmdBit(ulong mmio, uint bit, bool enable)
        {
            uint cur = KernelPlatform.ReadMmioU32(mmio + VtdRegGsts) & VtdGcmdPreserveMask;
            uint next = enable ? (cur | bit) : (cur & ~bit);
            KernelPlatform.WriteMmioU32(mmio + VtdRegGcmd, next);
            for (uint i = 0; i < 10_000_000u; i++)
            {
                uint gsts = KernelPlatform.ReadMmioU32(mmio + VtdRegGsts);
                if (enable ? ((gsts & bit) != 0u) : ((gsts & bit) == 0u))
                {
                    return true;
                }
                if ((i & 0x3FFu) == 0u)
                {
                    TlbShootdown.ServicePendingIfTargeted();
                }
                CpuNative.SpinPause();
            }
            return false;
        }

        /// <summary>Pulses a one-shot VT-d Global Command trigger (SRTP or SIRTP) and waits for completion in GSTS.</summary>
        /// <param name="mmio">Physical base address of the VT-d unit.</param>
        /// <param name="oneShotBit">One-shot GCMD bit such as <see cref="VtdGcmdSrtp"/> or <see cref="VtdGcmdSirtp"/>.</param>
        /// <returns>True when GSTS acknowledged the pointer latch.</returns>
        private static bool PulseVtdOneShotGcmd(ulong mmio, uint oneShotBit)
        {
            uint cur = KernelPlatform.ReadMmioU32(mmio + VtdRegGsts) & VtdGcmdPreserveMask;
            KernelPlatform.WriteMmioU32(mmio + VtdRegGcmd, cur | oneShotBit);
            for (uint i = 0; i < 10_000_000u; i++)
            {
                if ((KernelPlatform.ReadMmioU32(mmio + VtdRegGsts) & oneShotBit) != 0u)
                {
                    return true;
                }
                if ((i & 0x3FFu) == 0u)
                {
                    TlbShootdown.ServicePendingIfTargeted();
                }
                CpuNative.SpinPause();
            }
            return false;
        }

        /// <summary>Executes a VT-d Write Buffer Flush when CAP.RWBF is asserted.</summary>
        /// <param name="mmio">Physical base address of the VT-d unit.</param>
        /// <returns>True once GSTS cleared the WBF bit within the bounded hardware timeout.</returns>
        private static bool TriggerVtdWriteBufferFlush(ulong mmio)
        {
            uint cur = KernelPlatform.ReadMmioU32(mmio + VtdRegGsts) & VtdGcmdPreserveMask;
            KernelPlatform.WriteMmioU32(mmio + VtdRegGcmd, cur | VtdGcmdWbf);
            for (uint i = 0; i < 10_000_000u; i++)
            {
                if ((KernelPlatform.ReadMmioU32(mmio + VtdRegGsts) & VtdGcmdWbf) == 0u)
                {
                    return true;
                }
                if ((i & 0x3FFu) == 0u)
                {
                    TlbShootdown.ServicePendingIfTargeted();
                }
                CpuNative.SpinPause();
            }
            return false;
        }

        /// <summary>Enqueues one 128-bit Queued Invalidation descriptor into <paramref name="unit"/>.</summary>
        /// <param name="unit">Target VT-d hardware unit.</param>
        /// <param name="low">Low 64-bit descriptor word.</param>
        /// <param name="high">High 64-bit descriptor word.</param>
        private static void EnqueueVtdQiDescriptor(HardwareIommuUnitState* unit, ulong low, ulong high)
        {
            ulong* slot = (ulong*)(KernelPlatform.PhysToVirt(unit->QiRingPhys) + ((ulong)unit->QiTail << 4));
            slot[0] = low;
            slot[1] = high;
            unit->QiTail = (unit->QiTail + 1u) & 255u;
        }

        /// <summary>Appends an Invalidation Wait Descriptor, rings IQT, and spins until hardware writes the completion sequence.</summary>
        /// <param name="unit">Target VT-d hardware unit.</param>
        /// <returns>True once hardware confirmed completion of all preceding QI descriptors.</returns>
        private static bool CommitAndWaitVtdQi(HardwareIommuUnitState* unit)
        {
            uint seq = unit->QiWaitSeq + 1u;
            if (seq == 0u)
            {
                seq = 1u;
            }
            unit->QiWaitSeq = seq;

            ulong waitLow = 0x05UL | (1UL << 5) | ((ulong)seq << 32);
            ulong waitHigh = unit->QiStatusPhys & ~0x3UL;
            EnqueueVtdQiDescriptor(unit, waitLow, waitHigh);

            KernelPlatform.WriteMmioU64(unit->MmioBasePhys + VtdRegIqt, (ulong)unit->QiTail << 4);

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

        /// <summary>Enqueues one invalidation descriptor paired with an Invalidation Wait descriptor and spins for completion.</summary>
        /// <param name="unit">Target VT-d hardware unit.</param>
        /// <param name="desc0Low">Low 64-bit word of the invalidation descriptor.</param>
        /// <param name="desc0High">High 64-bit word of the invalidation descriptor.</param>
        /// <returns>True once hardware confirmed completion of the queued invalidation.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static bool EnqueueTwoVtdQiDescriptorsAndWait(HardwareIommuUnitState* unit, ulong desc0Low, ulong desc0High)
        {
            uint seq = unit->QiWaitSeq + 1u;
            if (seq == 0u)
            {
                seq = 1u;
            }
            unit->QiWaitSeq = seq;

            ulong ringVirt = KernelPlatform.PhysToVirt(unit->QiRingPhys);
            uint tail0 = unit->QiTail;
            uint tail1 = (tail0 + 1u) & 255u;
            unit->QiTail = (tail0 + 2u) & 255u;

            ulong* slot0 = (ulong*)(ringVirt + ((ulong)tail0 << 4));
            ulong* slot1 = (ulong*)(ringVirt + ((ulong)tail1 << 4));
            slot0[0] = desc0Low;
            slot0[1] = desc0High;
            slot1[0] = 0x05UL | (1UL << 5) | ((ulong)seq << 32);
            slot1[1] = unit->QiStatusPhys & ~0x3UL;

            KernelPlatform.WriteMmioU64(unit->MmioBasePhys + VtdRegIqt, (ulong)unit->QiTail << 4);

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

        /// <summary>Submits synchronous VT-d Context-Cache and IOTLB invalidations through Queued Invalidation.</summary>
        /// <param name="unit">Target VT-d hardware unit.</param>
        /// <param name="flushContext">True to include a Device-Selective or Global Context-Cache invalidation descriptor.</param>
        /// <param name="domainId">Non-zero domain identifier for device/domain-selective invalidation, or 0 for global flush.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier for device-selective context invalidation when <paramref name="domainId"/> is non-zero.</param>
        /// <returns>True when hardware acknowledged completion.</returns>
        private static bool SubmitVtdQiContextAndIotlbWait(HardwareIommuUnitState* unit, bool flushContext, ushort domainId, ushort bdf)
        {
            ulong iotlbLow = domainId != 0
                ? ((2UL << 4) | (1UL << 6) | (1UL << 7) | 0x02UL | ((ulong)domainId << 16))
                : ((1UL << 4) | (1UL << 6) | (1UL << 7) | 0x02UL);
            if (!flushContext)
            {
                return EnqueueTwoVtdQiDescriptorsAndWait(unit, iotlbLow, 0UL);
            }
            ulong ccLow = domainId != 0
                ? ((3UL << 4) | 0x01UL | ((ulong)domainId << 16) | ((ulong)bdf << 32))
                : ((1UL << 4) | 0x01UL);
            EnqueueVtdQiDescriptor(unit, ccLow, 0UL);
            EnqueueVtdQiDescriptor(unit, iotlbLow, 0UL);
            return CommitAndWaitVtdQi(unit);
        }

        /// <summary>Submits a synchronous global or index-selective Interrupt Entry Cache invalidation through Queued Invalidation.</summary>
        /// <param name="unit">Target VT-d hardware unit.</param>
        /// <param name="irteIndex">Zero-based IRTE slot index to invalidate, or 0xFFFFFFFF for global IEC flush.</param>
        /// <returns>True when hardware acknowledged completion.</returns>
        private static bool SubmitVtdQiIecWait(HardwareIommuUnitState* unit, uint irteIndex)
        {
            ulong iecLow = irteIndex == 0xFFFF_FFFFu
                ? 0x04UL
                : (0x04UL | (1UL << 4) | ((ulong)(irteIndex & 0xFFFFu) << 32));
            return EnqueueTwoVtdQiDescriptorsAndWait(unit, iecLow, 0UL);
        }

        /// <summary>Appends one hardware IOMMU fault notification into the ISR-to-scheduler ring while holding <see cref="IommuHwLock"/>.</summary>
        /// <param name="segment">PCI segment group of the faulting requester.</param>
        /// <param name="sid">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="reason">VT-d fault reason or AMD-Vi event code.</param>
        /// <param name="isRead">Non-zero when the faulting DMA was a read.</param>
        /// <param name="flushOk">True when hardware context/DTE and IOTLB invalidation completed synchronously.</param>
        /// <param name="faultIova">Page-aligned faulting IOVA.</param>
        internal static void RecordPendingFaultLocked(
            ushort segment,
            ushort sid,
            byte reason,
            byte isRead,
            bool flushOk,
            ulong faultIova)
        {
            if (_faultCount < MaxPendingFaults)
            {
                PendingIommuFault* dst = GetPendingFaultPtr(_faultTail);
                dst->Segment = segment;
                dst->SourceBdf = sid;
                dst->FaultReason = reason;
                dst->IsRead = isRead;
                dst->FlushTimedOut = flushOk ? (byte)0 : (byte)1;
                dst->Pad = 0;
                dst->FaultIova = faultIova;
                _faultTail = (_faultTail + 1u) & (MaxPendingFaults - 1u);
                _faultCount++;
                fixed (uint* hp = &HasPendingFaults)
                {
                    CpuNative.VolatileWriteU32(hp, 1u);
                }
            }
        }

        /// <summary>Removes queued software fault notifications matching <paramref name="segment"/> and <paramref name="bdf"/> under <see cref="IommuHwLock"/>.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        private static void ClearPendingFaultsForBdfLocked(ushort segment, ushort bdf)
        {
            if (_faultCount == 0u)
            {
                return;
            }
            PendingIommuFault* kept = stackalloc PendingIommuFault[MaxPendingFaults];
            uint keptCount = 0u;
            for (uint i = 0; i < _faultCount; i++)
            {
                uint idx = (_faultHead + i) & (MaxPendingFaults - 1u);
                PendingIommuFault* cur = GetPendingFaultPtr(idx);
                if (cur->Segment == segment && cur->SourceBdf == bdf)
                {
                    continue;
                }
                kept[keptCount++] = *cur;
            }
            for (uint i = 0; i < keptCount; i++)
            {
                *GetPendingFaultPtr(i) = kept[i];
            }
            _faultHead = 0u;
            _faultTail = keptCount & (MaxPendingFaults - 1u);
            _faultCount = keptCount;
            if (_faultCount == 0u)
            {
                fixed (uint* hp = &HasPendingFaults)
                {
                    CpuNative.VolatileWriteU32(hp, 0u);
                }
            }
        }

        /// <summary>Clears residual hardware VT-d fault records and queued software fault notifications for <paramref name="bdf"/> during domain teardown.</summary>
        /// <param name="unit">Target VT-d hardware unit.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier being torn down.</param>
        private static void ClearVtdFaultRecordsForBdfLocked(HardwareIommuUnitState* unit, ushort bdf)
        {
            ulong mmio = unit->MmioBasePhys;
            if ((KernelPlatform.ReadMmioU32(mmio + VtdRegFsts) & 0x02u) != 0u)
            {
                bool clearedAny = false;
                for (uint i = 0; i < unit->FaultRegCount; i++)
                {
                    ulong frcdAddr = mmio + unit->FaultRegOffset + ((ulong)i * 16UL);
                    ulong high = KernelPlatform.ReadMmioU64(frcdAddr + 8UL);
                    if ((high & (1UL << 63)) != 0UL && (ushort)(high & 0xFFFFUL) == bdf)
                    {
                        KernelPlatform.WriteMmioU32(frcdAddr + 12UL, 1u << 31);
                        clearedAny = true;
                    }
                }
                if (clearedAny)
                {
                    KernelPlatform.WriteMmioU32(mmio + VtdRegFsts, 0x7Du);
                }
            }

            ClearPendingFaultsForBdfLocked(unit->Segment, bdf);
        }

        /// <summary>Clears any pre-existing firmware fault status or fault recording entries before unmasking fault interrupts.</summary>
        /// <param name="unit">Target VT-d hardware unit.</param>
        private static void ClearAllVtdFaultRecords(HardwareIommuUnitState* unit)
        {
            ulong mmio = unit->MmioBasePhys;
            for (uint i = 0; i < unit->FaultRegCount; i++)
            {
                ulong frcdAddr = mmio + unit->FaultRegOffset + ((ulong)i * 16UL);
                ulong high = KernelPlatform.ReadMmioU64(frcdAddr + 8UL);
                if ((high & (1UL << 63)) != 0UL)
                {
                    KernelPlatform.WriteMmioU32(frcdAddr + 12UL, 1u << 31);
                }
            }
            KernelPlatform.WriteMmioU32(mmio + VtdRegFsts, 0x7Du);
        }
    }
}
