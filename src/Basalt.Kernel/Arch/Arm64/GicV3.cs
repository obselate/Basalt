using System.Runtime.InteropServices;
using Basalt.Kernel.Io;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch.Arm64
{
    /// <summary>Fixed 1,024-byte mapping table linking GICv3 ITS LPI slots (INTID 8192..9215) to Basalt device vector slots.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct LpiVectorMapStorage
    {
        /// <summary>Basalt device IRQ vector slot (0x40..0xDF) for each LPI offset 0..1023.</summary>
        internal fixed byte Vectors[1024];
    }

    /// <summary>Fixed 64-slot table recording pre-allocated 4 KB Interrupt Translation Tables per PCIe ITS DeviceID.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct ItsDeviceIttStorage
    {
        /// <summary>Physical addresses of pre-allocated ITT frames (indexed by device slot 0..63).</summary>
        internal fixed ulong IttPhys[64];

        /// <summary>Page counts allocated for each pre-allocated ITT slot.</summary>
        internal fixed uint IttPages[64];

        /// <summary>Registered ITS DeviceIDs mapped via MAPD, or 0xFFFFFFFF when unmapped.</summary>
        internal fixed uint MappedDeviceIds[64];
    }

    /// <summary>Drives the ARM GICv3 Distributor, Redistributors, CPU system-register interface, Generic Timer, and GICv3 ITS MSI-X LPIs.</summary>
    internal static unsafe class GicV3
    {
        /// <summary>Software Generated Interrupt ID used to wake a target core for thread rescheduling.</summary>
        internal const uint SgiReschedule = 0u;

        /// <summary>Software Generated Interrupt ID used to halt all secondary cores before reset or exit.</summary>
        internal const uint SgiHalt = 1u;

        /// <summary>Base LPI interrupt identifier reserved by GICv3 architecture.</summary>
        internal const uint LpiBaseIntId = 8192u;

        /// <summary>Maximum number of concurrent MSI-X LPI slots supported (8192..9215).</summary>
        internal const uint MaxLpiSlots = 1024u;

        /// <summary>Calibrated ARM Generic Timer frequency in Hertz read from CNTFRQ_EL0.</summary>
        internal static ulong CounterHz;

        /// <summary>Physical base address of the GICv3 Distributor.</summary>
        internal static ulong GicdBasePhys;

        /// <summary>Physical base address of the GICv3 Redistributor discovery range.</summary>
        internal static ulong GicrBasePhys;

        /// <summary>Physical base address of the primary GICv3 ITS, or 0 when absent.</summary>
        internal static ulong GitsBasePhys;

        /// <summary>True once the GICv3 ITS command queue, tables, and CPU 0 LPI redistributor are active.</summary>
        internal static bool ItsActive;

        /// <summary>Physical base address of the 64 KB-aligned ITS command queue.</summary>
        private static ulong _itsCmdQueuePhys;

        /// <summary>Current write byte offset into the 4 KB ITS command queue (0..4095).</summary>
        private static uint _itsCmdWriteOffset;

        /// <summary>Physical target address (or processor number) of CPU 0 Redistributor for ITS Collection 0.</summary>
        private static ulong _bspItsTargetAddr;

        /// <summary>True when GITS_TYPER.PTA is 1 (redistributor target uses physical address instead of processor number).</summary>
        private static bool _itsUsesPhysicalTarget;

        /// <summary>Mapping from LPI offset (0..1023) to Basalt device vector byte.</summary>
        private static LpiVectorMapStorage _lpiToCpuVector;

        /// <summary>Pre-allocated per-device ITT frames and mapped ITS DeviceID state.</summary>
        private static ItsDeviceIttStorage _itsDevices;

        /// <summary>Number of pre-allocated ITT slots available in <see cref="_itsDevices"/>.</summary>
        private static uint _itsPreallocSlots;

        /// <summary>Total mapped span of the GICv3 Redistributor discovery window in bytes.</summary>
        private static ulong _gicrMappedSpan;

        /// <summary>Physical base address of the ITS Device Table (flat or L1 indirect).</summary>
        private static ulong _itsDevTablePhys;

        /// <summary>True when the ITS Device Table uses two-level indirect L1/L2 translation.</summary>
        private static bool _itsDevTableIndirect;

        /// <summary>Hardware ITS Device Table entry size in bytes.</summary>
        private static uint _itsDevEntrySize;

        /// <summary>Hardware ITS Device Table page size in bytes (4 KB, 16 KB, or 64 KB).</summary>
        private static ulong _itsDevPageBytes;

        /// <summary>Number of L1 entries in the indirect ITS Device Table.</summary>
        private static uint _itsDevL1Entries;

        /// <summary>Number of EventID bits configured per mapped ITS device (10 bits for 1,024 LPI slots).</summary>
        private static uint _itsEventIdBits;

        /// <summary>Hardware ITS ITT entry size in bytes from GITS_TYPER.ITT_entry_size.</summary>
        private static uint _itsIttEntrySize;

        /// <summary>Number of online CPU redistributors mapped as ITS Collections 0..N-1.</summary>
        private static uint _itsActiveCollectionCount;

        /// <summary>Maps GICD/GICR/GITS MMIO apertures, calibrates CNTFRQ_EL0, and enables GICv3 on the BSP.</summary>
        /// <returns>True when GICD and BSP GICR initialized cleanly.</returns>
        internal static bool InitializeBsp()
        {
            GicdBasePhys = Arm64Acpi.GicdBasePhys;
            GicrBasePhys = Arm64Acpi.GicrBasePhys;
            GitsBasePhys = Arm64Acpi.GitsBasePhys;
            ItsActive = false;
            _itsCmdQueuePhys = 0UL;
            _itsCmdWriteOffset = 0u;
            _itsPreallocSlots = 0u;
            _gicrMappedSpan = 0UL;
            _itsDevTablePhys = 0UL;
            _itsDevTableIndirect = false;
            _itsDevEntrySize = 0u;
            _itsDevPageBytes = PageTables.Page4K;
            _itsDevL1Entries = 0u;
            _itsEventIdBits = 10u;
            _itsIttEntrySize = 8u;
            _itsActiveCollectionCount = 0u;

            ulong freq = CpuNative.ReadCntfrq();
            CounterHz = freq != 0UL ? freq : 62_500_000UL;

            if (GicdBasePhys == 0UL)
            {
                return false;
            }

            MapMmioRange(GicdBasePhys, 0x10000UL);
            if (GicrBasePhys != 0UL)
            {
                ulong gicrSpan;
                if (Arm64Acpi.GicrLengthBytes >= 0x20000u)
                {
                    gicrSpan = (ulong)Arm64Acpi.GicrLengthBytes;
                }
                else
                {
                    MapMmioRange(GicrBasePhys, 0x20000UL);
                    KernelPlatform.FlushTlbGlobal();
                    ulong firstTyper = KernelPlatform.ReadMmioU64(GicrBasePhys + 0x0008UL);
                    ulong perCpuStride = ((firstTyper >> 1) & 1UL) != 0UL ? 0x40000UL : 0x20000UL;
                    gicrSpan = (ulong)Arm64Acpi.DiscoveredCpuCount * perCpuStride;
                }
                if (gicrSpan > 0x0800_0000UL)
                {
                    gicrSpan = 0x0800_0000UL;
                }
                MapMmioRange(GicrBasePhys, gicrSpan);
                _gicrMappedSpan = gicrSpan;
            }
            if (GitsBasePhys != 0UL)
            {
                MapMmioRange(GitsBasePhys, 0x20000UL);
            }
            KernelPlatform.FlushTlbGlobal();

            KernelPlatform.WriteMmioU32(GicdBasePhys + 0x0000UL, 0u);
            WaitForGicdRwp();

            uint typer = KernelPlatform.ReadMmioU32(GicdBasePhys + 0x0004UL);
            uint itLines = ((typer & 0x1Fu) + 1u) * 32u;
            if (itLines > 1020u)
            {
                itLines = 1020u;
            }
            for (uint spi = 32u; spi < itLines; spi += 32u)
            {
                uint wordIdx = spi >> 5;
                KernelPlatform.WriteMmioU32(GicdBasePhys + 0x0080UL + (wordIdx * 4UL), 0xFFFF_FFFFu);
                KernelPlatform.WriteMmioU32(GicdBasePhys + 0x0180UL + (wordIdx * 4UL), 0xFFFF_FFFFu);
                KernelPlatform.WriteMmioU32(GicdBasePhys + 0x0280UL + (wordIdx * 4UL), 0xFFFF_FFFFu);
            }
            for (uint spi = 32u; spi < itLines; spi += 4u)
            {
                KernelPlatform.WriteMmioU32(GicdBasePhys + 0x0400UL + spi, 0xA0A0_A0A0u);
            }
            ulong bspAff = Arm64Acpi.BspMpidr;
            ulong bspRoute = ((bspAff & 0x00FF_0000_0000UL) << 0) | (bspAff & 0x00FF_FFFFUL);
            for (uint spi = 32u; spi < itLines; spi++)
            {
                KernelPlatform.WriteMmioU64(GicdBasePhys + 0x6000UL + ((ulong)spi * 8UL), bspRoute);
            }

            KernelPlatform.WriteMmioU32(GicdBasePhys + 0x0000UL, (1u << 4) | (1u << 1));
            WaitForGicdRwp();

            InitializeCurrentCpuRedistributor();
            if (CpuLocal.IsInitialized && CpuLocal.Current()->GicrBasePhys == 0UL)
            {
                return false;
            }
            ForceDisarmTimer();
            return true;
        }

        /// <summary>Initializes the calling processor's GICv3 Redistributor and ICC system register CPU interface.</summary>
        internal static void InitializeCurrentCpuRedistributor()
        {
            ulong myMpidr = Arm64Acpi.MaskMpidrAffinity(CpuNative.ReadMpidr());
            ulong gicr = FindRedistributorForMpidr(myMpidr);
            if (CpuLocal.IsInitialized)
            {
                CpuLocal.Current()->GicrBasePhys = gicr;
            }

            if (gicr != 0UL)
            {
                uint waker = KernelPlatform.ReadMmioU32(gicr + 0x0014UL);
                waker &= ~(1u << 1);
                KernelPlatform.WriteMmioU32(gicr + 0x0014UL, waker);
                for (int spin = 0; spin < 1_000_000; spin++)
                {
                    if ((KernelPlatform.ReadMmioU32(gicr + 0x0014UL) & (1u << 2)) == 0u)
                    {
                        break;
                    }
                    CpuNative.SpinPause();
                }

                ulong sgiBase = gicr + 0x10000UL;
                KernelPlatform.WriteMmioU32(sgiBase + 0x0080UL, 0xFFFF_FFFFu);
                KernelPlatform.WriteMmioU32(sgiBase + 0x0180UL, 0xFFFF_FFFFu);
                for (uint i = 0; i < 32u; i += 4u)
                {
                    KernelPlatform.WriteMmioU32(sgiBase + 0x0400UL + i, 0xA0A0_A0A0u);
                }

                uint enableMask = (1u << (int)SgiReschedule)
                    | (1u << (int)SgiHalt)
                    | (1u << (int)Arm64Acpi.El1PhysTimerGsiv);
                KernelPlatform.WriteMmioU32(sgiBase + 0x0100UL, enableMask);
                WaitForGicrRwp(gicr);
            }

            CpuNative.InitGicV3CpuInterface();
            ForceDisarmTimer();
        }

        /// <summary>Routes and enables a shared peripheral interrupt (SPI 32..1019) to CPU 0 with edge-triggered or level-sensitive configuration.</summary>
        /// <param name="spiId">GIC SPI interrupt identifier (>= 32).</param>
        /// <param name="edgeTriggered">True to configure GICD_ICFGR for rising-edge triggering (required by ARM SMMUv3 wired interrupts).</param>
        internal static void EnableSpi(uint spiId, bool edgeTriggered = true)
        {
            if (GicdBasePhys == 0UL || spiId < 32u || spiId >= 1020u)
            {
                return;
            }
            uint icfgrRegOff = (spiId >> 4) * 4u;
            uint icfgrShift = ((spiId & 15u) * 2u) + 1u;
            uint icfgr = KernelPlatform.ReadMmioU32(GicdBasePhys + 0x0C00UL + icfgrRegOff);
            if (edgeTriggered)
            {
                icfgr |= 1u << (int)icfgrShift;
            }
            else
            {
                icfgr &= ~(1u << (int)icfgrShift);
            }
            KernelPlatform.WriteMmioU32(GicdBasePhys + 0x0C00UL + icfgrRegOff, icfgr);

            ulong bspAff = Arm64Acpi.BspMpidr;
            ulong bspRoute = (bspAff & 0x00FF_0000_0000UL) | (bspAff & 0x00FF_FFFFUL);
            KernelPlatform.WriteMmioU64(GicdBasePhys + 0x6000UL + ((ulong)spiId * 8UL), bspRoute);
            uint wordIdx = spiId >> 5;
            uint bit = 1u << (int)(spiId & 31u);
            KernelPlatform.WriteMmioU32(GicdBasePhys + 0x0100UL + (wordIdx * 4UL), bit);
            WaitForGicdRwp();
        }

        /// <summary>Returns the ITS redistributor target address or processor number field for <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Encoded ITS Collection target address field.</returns>
        private static ulong GetItsTargetAddrForCpu(uint cpuId)
        {
            CpuLocalData* slot = CpuLocal.IsInitialized ? CpuLocal.GetCpuSlot(cpuId) : null;
            ulong gicr = slot != null ? slot->GicrBasePhys : 0UL;
            if (gicr == 0UL)
            {
                return _bspItsTargetAddr;
            }
            if (_itsUsesPhysicalTarget)
            {
                return gicr;
            }
            ulong rTyper = KernelPlatform.ReadMmioU64(gicr + 0x0008UL);
            ulong procNum = (rTyper >> 8) & 0xFFFFUL;
            return procNum << 16;
        }

        /// <summary>Initializes per-CPU LPI tables and GICv3 ITS Collections so PCIe MSI-X interrupts spread across online CPUs.</summary>
        /// <param name="maxDeviceSlots">Number of PCIe devices requiring pre-allocated 4 KB ITT frames (capped at 64).</param>
        /// <returns>True when GICv3 ITS and LPI delivery are active.</returns>
        internal static bool InitializeItsAndLpis(uint maxDeviceSlots)
        {
            if (GitsBasePhys == 0UL)
            {
                return false;
            }
            ulong bspGicr = CpuLocal.GetCpuSlot(0u)->GicrBasePhys;
            if (bspGicr == 0UL)
            {
                return false;
            }

            ulong propPhys = PhysicalAllocator.AllocZeroContiguous4K(2u);
            if (propPhys == 0UL)
            {
                return false;
            }
            for (uint p = 0; p < 2u; p++)
            {
                if (!IommuDomainStore.RegisterPermanentHardwareFrame(propPhys + ((ulong)p * PageTables.Page4K)))
                {
                    return false;
                }
            }
            byte* propVirt = (byte*)PhysicalAllocator.PhysToVirt(propPhys);
            for (int i = 0; i < (int)MaxLpiSlots; i++)
            {
                propVirt[i] = 0xA1;
            }
            FlushRangeToRam((ulong)propVirt, 8192UL);

            uint onlineCpus = (CpuLocal.IsInitialized && CpuLocal.OnlineCpuCount > 0u) ? CpuLocal.OnlineCpuCount : 1u;
            if (onlineCpus > (uint)CpuMask.MaxCpus)
            {
                onlineCpus = (uint)CpuMask.MaxCpus;
            }
            uint configuredCpus = 0u;
            for (uint c = 0u; c < onlineCpus; c++)
            {
                CpuLocalData* slot = CpuLocal.GetCpuSlot(c);
                ulong gicr = slot != null ? slot->GicrBasePhys : 0UL;
                if (gicr == 0UL)
                {
                    if (c == 0u)
                    {
                        return false;
                    }
                    break;
                }
                ulong pendPhys = AllocAlignedZeroContiguous4K(16u, 16u);
                if (pendPhys == 0UL)
                {
                    if (c == 0u)
                    {
                        return false;
                    }
                    break;
                }
                bool regOk = true;
                for (uint p = 0; p < 16u; p++)
                {
                    if (!IommuDomainStore.RegisterPermanentHardwareFrame(pendPhys + ((ulong)p * PageTables.Page4K)))
                    {
                        regOk = false;
                        break;
                    }
                }
                if (!regOk)
                {
                    if (c == 0u)
                    {
                        return false;
                    }
                    break;
                }
                FlushRangeToRam(PhysicalAllocator.PhysToVirt(pendPhys), 65536UL);

                uint rCtlr = KernelPlatform.ReadMmioU32(gicr + 0x0000UL);
                KernelPlatform.WriteMmioU32(gicr + 0x0000UL, rCtlr & ~1u);
                WaitForGicrRwp(gicr);

                ulong propBaser = (propPhys & 0x000F_FFFF_FFFF_F000UL) | (1UL << 7) | (1UL << 10) | 13UL;
                ulong pendBaser = (pendPhys & 0x000F_FFFF_FFFF_0000UL) | (1UL << 7) | (1UL << 10) | (1UL << 62);
                KernelPlatform.WriteMmioU64(gicr + 0x0070UL, propBaser);
                KernelPlatform.WriteMmioU64(gicr + 0x0078UL, pendBaser);
                KernelPlatform.WriteMmioU32(gicr + 0x0000UL, rCtlr | 1u);
                WaitForGicrRwp(gicr);
                configuredCpus = c + 1u;
            }
            if (configuredCpus == 0u)
            {
                return false;
            }

            KernelPlatform.WriteMmioU32(GitsBasePhys + 0x0000UL, 0u);
            for (int spin = 0; spin < 1_000_000; spin++)
            {
                if ((KernelPlatform.ReadMmioU32(GitsBasePhys + 0x0000UL) & (1u << 31)) != 0u)
                {
                    break;
                }
                CpuNative.SpinPause();
            }

            ulong itsTyper = KernelPlatform.ReadMmioU64(GitsBasePhys + 0x0008UL);
            _itsUsesPhysicalTarget = ((itsTyper >> 19) & 1UL) != 0UL;
            uint devBits = (uint)(((itsTyper >> 13) & 0x1FUL) + 1UL);
            uint ittEntrySize = (uint)(((itsTyper >> 4) & 0xFUL) + 1UL);
            _itsIttEntrySize = ittEntrySize;
            _itsEventIdBits = 10u;
            if (_itsUsesPhysicalTarget)
            {
                _bspItsTargetAddr = bspGicr;
            }
            else
            {
                ulong rTyper = KernelPlatform.ReadMmioU64(bspGicr + 0x0008UL);
                ulong procNum = (rTyper >> 8) & 0xFFFFUL;
                _bspItsTargetAddr = procNum << 16;
            }

            for (int b = 0; b < 8; b++)
            {
                ulong regOff = 0x0100UL + ((ulong)b * 8UL);
                ulong baser = KernelPlatform.ReadMmioU64(GitsBasePhys + regOff);
                uint bType = (uint)((baser >> 56) & 0x7UL);
                if (bType != 1u && bType != 4u)
                {
                    continue;
                }
                uint pageSizeSel = (uint)((baser >> 8) & 0x3UL);
                ulong pageBytes = pageSizeSel == 2u ? 65536UL : (pageSizeSel == 1u ? 16384UL : 4096UL);
                uint pagesPerUnit = (uint)(pageBytes >> 12);
                ulong maxUnits = (65UL / (ulong)pagesPerUnit) - 1UL;
                if (maxUnits < 1UL)
                {
                    return false;
                }
                if (maxUnits > 256UL)
                {
                    maxUnits = 256UL;
                }
                uint entrySize = (uint)(((baser >> 48) & 0x1FUL) + 1UL);
                bool useIndirect = false;
                uint allocPages;
                ulong sizeField;
                if (bType == 1u)
                {
                    ulong devCount = devBits >= 32u ? (1UL << 32) : (1UL << (int)devBits);
                    ulong flatBytes = devCount * (ulong)entrySize;
                    ulong flatUnits = (flatBytes + pageBytes - 1UL) / pageBytes;
                    if (flatUnits <= maxUnits)
                    {
                        allocPages = (uint)(flatUnits * pagesPerUnit);
                        sizeField = flatUnits - 1UL;
                    }
                    else
                    {
                        ulong devsPerL2 = pageBytes / (ulong)entrySize;
                        if (devsPerL2 == 0UL)
                        {
                            return false;
                        }
                        ulong l1Entries = (devCount + devsPerL2 - 1UL) / devsPerL2;
                        ulong l1Bytes = l1Entries * 8UL;
                        ulong l1Units = (l1Bytes + pageBytes - 1UL) / pageBytes;
                        if (l1Units > maxUnits)
                        {
                            l1Units = maxUnits;
                            l1Entries = (l1Units * pageBytes) / 8UL;
                        }
                        allocPages = (uint)(l1Units * pagesPerUnit);
                        sizeField = l1Units - 1UL;
                        useIndirect = true;
                        _itsDevL1Entries = (uint)l1Entries;
                    }
                    _itsDevEntrySize = entrySize;
                    _itsDevPageBytes = pageBytes;
                    _itsDevTableIndirect = useIndirect;
                }
                else
                {
                    ulong collBytes = (ulong)configuredCpus * (ulong)entrySize;
                    ulong collUnits = (collBytes + pageBytes - 1UL) / pageBytes;
                    if (collUnits < 1UL)
                    {
                        collUnits = 1UL;
                    }
                    if (collUnits > maxUnits)
                    {
                        collUnits = maxUnits;
                    }
                    allocPages = (uint)(collUnits * pagesPerUnit);
                    sizeField = collUnits - 1UL;
                }
                ulong tablePhys = AllocAlignedZeroContiguous4K(allocPages, pagesPerUnit);
                if (tablePhys == 0UL)
                {
                    return false;
                }
                for (uint p = 0; p < allocPages; p++)
                {
                    if (!IommuDomainStore.RegisterPermanentHardwareFrame(tablePhys + ((ulong)p * PageTables.Page4K)))
                    {
                        return false;
                    }
                }
                FlushRangeToRam(PhysicalAllocator.PhysToVirt(tablePhys), (ulong)allocPages * PageTables.Page4K);
                if (bType == 1u)
                {
                    _itsDevTablePhys = tablePhys;
                }

                ulong newBaser = (baser & 0x0300UL)
                    | (1UL << 63)
                    | (useIndirect ? (1UL << 62) : 0UL)
                    | (1UL << 59)
                    | (1UL << 10)
                    | (tablePhys & 0x000F_FFFF_FFFF_F000UL)
                    | (sizeField & 0xFFUL);
                KernelPlatform.WriteMmioU64(GitsBasePhys + regOff, newBaser);
                ulong rdBaser = KernelPlatform.ReadMmioU64(GitsBasePhys + regOff);
                if ((rdBaser & (1UL << 63)) == 0UL || (useIndirect && (rdBaser & (1UL << 62)) == 0UL))
                {
                    return false;
                }
            }

            ulong cmdqPhys = AllocAlignedZeroContiguous4K(16u, 16u);
            if (cmdqPhys == 0UL)
            {
                return false;
            }
            for (uint p = 0; p < 16u; p++)
            {
                if (!IommuDomainStore.RegisterPermanentHardwareFrame(cmdqPhys + ((ulong)p * PageTables.Page4K)))
                {
                    return false;
                }
            }
            FlushRangeToRam(PhysicalAllocator.PhysToVirt(cmdqPhys), 65536UL);
            _itsCmdQueuePhys = cmdqPhys;
            _itsCmdWriteOffset = 0u;

            ulong cbaser = (1UL << 63)
                | (1UL << 59)
                | (1UL << 10)
                | (cmdqPhys & 0x0000_FFFF_FFFF_F000UL)
                | 15UL;
            KernelPlatform.WriteMmioU64(GitsBasePhys + 0x0080UL, cbaser);
            KernelPlatform.WriteMmioU64(GitsBasePhys + 0x0088UL, 0UL);
            KernelPlatform.WriteMmioU32(GitsBasePhys + 0x0000UL, 1u);

            uint prealloc = maxDeviceSlots > 64u ? 64u : maxDeviceSlots;
            if (prealloc < 1u)
            {
                prealloc = 1u;
            }
            uint ittBytes = (1u << (int)_itsEventIdBits) * _itsIttEntrySize;
            uint ittPagesPerDev = (ittBytes + 4095u) >> 12;
            if (ittPagesPerDev == 0u)
            {
                ittPagesPerDev = 1u;
            }
            fixed (ItsDeviceIttStorage* store = &_itsDevices)
            {
                for (int i = 0; i < 64; i++)
                {
                    store->IttPhys[i] = 0UL;
                    store->IttPages[i] = 0u;
                    store->MappedDeviceIds[i] = 0xFFFF_FFFFu;
                }
                for (uint i = 0; i < prealloc; i++)
                {
                    ulong ittPhys = PhysicalAllocator.AllocZeroContiguous4K(ittPagesPerDev);
                    if (ittPhys == 0UL)
                    {
                        break;
                    }
                    bool registeredAll = true;
                    for (uint p = 0; p < ittPagesPerDev; p++)
                    {
                        if (!IommuDomainStore.RegisterPermanentHardwareFrame(ittPhys + ((ulong)p * PageTables.Page4K)))
                        {
                            registeredAll = false;
                            break;
                        }
                    }
                    if (!registeredAll)
                    {
                        break;
                    }
                    store->IttPhys[i] = ittPhys;
                    store->IttPages[i] = ittPagesPerDev;
                    _itsPreallocSlots++;
                }
            }

            fixed (LpiVectorMapStorage* map = &_lpiToCpuVector)
            {
                for (int i = 0; i < (int)MaxLpiSlots; i++)
                {
                    map->Vectors[i] = 0;
                }
            }

            uint activeCollections = 0u;
            for (uint c = 0u; c < configuredCpus; c++)
            {
                ulong targetAddr = GetItsTargetAddrForCpu(c);
                if (!SubmitItsCommand(0x09UL, 0UL, (1UL << 63) | (targetAddr & 0x000F_FFFF_FFFF_0000UL) | (ulong)(c & 0xFFFFu), 0UL))
                {
                    if (c == 0u)
                    {
                        return false;
                    }
                    break;
                }
                if (!SubmitItsSync(c))
                {
                    if (c == 0u)
                    {
                        return false;
                    }
                    break;
                }
                activeCollections = c + 1u;
            }
            _itsActiveCollectionCount = activeCollections;
            ItsActive = true;
            return true;
        }

        /// <summary>Programs a GICv3 ITS device/event LPI mapping and updates the PCIe MSI-X table entry.</summary>
        /// <param name="itsDeviceId">Resolved ACPI IORT ITS DeviceID for this PCIe endpoint.</param>
        /// <param name="irteIndex">Zero-based Basalt interrupt slot index (0..1023).</param>
        /// <param name="cpuVector">Basalt device vector slot byte (0x40..0xDF) delivered on LPI arrival.</param>
        /// <param name="msixEntryPhys">Physical address of the 16-byte PCIe MSI-X table entry, or encoded legacy PCI MSI capability descriptor.</param>
        /// <param name="enable">True to bind and unmask, or false to mask and discard.</param>
        /// <returns>True once ITS command synchronization completed.</returns>
        internal static bool ProgramDeviceLpiAndMsix(
            uint itsDeviceId,
            uint irteIndex,
            byte cpuVector,
            ulong msixEntryPhys,
            bool enable)
        {
            if (!ItsActive || irteIndex >= MaxLpiSlots || msixEntryPhys == 0UL)
            {
                return false;
            }

            uint eventId = irteIndex;
            uint lpiIntId = LpiBaseIntId + irteIndex;
            bool isLegacyMsi = (msixEntryPhys & 1UL) != 0UL;
            ulong ecamFuncPhys = msixEntryPhys & 0x0000_FFFF_FFFF_FFFEUL;
            byte msiCapOffset = (byte)((msixEntryPhys >> 48) & 0xFFUL);

            uint icid = _itsActiveCollectionCount > 1u ? (irteIndex % _itsActiveCollectionCount) : 0u;
            if (!enable)
            {
                if (isLegacyMsi)
                {
                    PciConfig.ProgramMsiCapability(ecamFuncPhys, msiCapOffset, 0u, 0u, 0, enable: false);
                }
                else
                {
                    KernelPlatform.WriteMmioU32(msixEntryPhys + 12UL, 1u);
                }
                bool discardOk = SubmitItsCommand(0x0FUL | ((ulong)itsDeviceId << 32), eventId, 0UL, 0UL) &&
                                 SubmitItsSync(icid);
                fixed (LpiVectorMapStorage* map = &_lpiToCpuVector)
                {
                    map->Vectors[irteIndex] = 0;
                }
                return discardOk;
            }

            if (!EnsureItsDeviceMapped(itsDeviceId))
            {
                return false;
            }

            fixed (LpiVectorMapStorage* map = &_lpiToCpuVector)
            {
                map->Vectors[irteIndex] = cpuVector;
            }

            ulong dw0 = 0x0AUL | ((ulong)itsDeviceId << 32);
            ulong dw1 = (ulong)eventId | ((ulong)lpiIntId << 32);
            if (!SubmitItsCommand(dw0, dw1, (ulong)(icid & 0xFFFFu), 0UL))
            {
                return false;
            }
            if (!SubmitItsCommand(0x0CUL | ((ulong)itsDeviceId << 32), eventId, 0UL, 0UL))
            {
                return false;
            }
            if (!SubmitItsSync(icid))
            {
                return false;
            }

            ulong translaterPhys = GitsBasePhys + 0x10040UL;
            if (isLegacyMsi)
            {
                PciConfig.ProgramMsiCapability(
                    ecamFuncPhys,
                    msiCapOffset,
                    (uint)(translaterPhys & 0xFFFF_FFFFUL),
                    (uint)(translaterPhys >> 32),
                    (ushort)eventId,
                    enable: true);
            }
            else
            {
                KernelPlatform.WriteMmioU32(msixEntryPhys + 12UL, 1u);
                KernelPlatform.WriteMmioU32(msixEntryPhys + 0UL, (uint)(translaterPhys & 0xFFFF_FFFFUL));
                KernelPlatform.WriteMmioU32(msixEntryPhys + 4UL, (uint)(translaterPhys >> 32));
                KernelPlatform.WriteMmioU32(msixEntryPhys + 8UL, eventId);
                KernelPlatform.WriteMmioU32(msixEntryPhys + 12UL, 0u);
            }
            return true;
        }

        /// <summary>Looks up the Basalt device vector byte registered for LPI <paramref name="lpiIntId"/>.</summary>
        /// <param name="lpiIntId">Raw GICv3 LPI interrupt identifier (>= 8192).</param>
        /// <returns>Registered Basalt device vector byte, or 0 if unbound.</returns>
        internal static byte LookupVectorForLpi(uint lpiIntId)
        {
            if (lpiIntId < LpiBaseIntId)
            {
                return 0;
            }
            uint slot = lpiIntId - LpiBaseIntId;
            if (slot >= MaxLpiSlots)
            {
                return 0;
            }
            fixed (LpiVectorMapStorage* map = &_lpiToCpuVector)
            {
                return map->Vectors[slot];
            }
        }

        /// <summary>Sends a Group-1 Software Generated Interrupt to the logical CPU identified by <paramref name="targetMpidr"/>.</summary>
        /// <param name="targetMpidr">Canonical MPIDR affinity of the destination processor.</param>
        /// <param name="sgiId">SGI interrupt ID (0..15).</param>
        internal static void SendSgi(ulong targetMpidr, uint sgiId)
        {
            ulong aff0 = targetMpidr & 0xFFUL;
            ulong rs = aff0 >> 4;
            ulong targetBit = 1UL << (int)(aff0 & 0xFUL);
            ulong aff1 = (targetMpidr >> 8) & 0xFFUL;
            ulong aff2 = (targetMpidr >> 16) & 0xFFUL;
            ulong aff3 = (targetMpidr >> 32) & 0xFFUL;
            ulong sgi = targetBit
                | (aff1 << 16)
                | (((ulong)(sgiId & 0xFu)) << 24)
                | (aff2 << 32)
                | (rs << 44)
                | (aff3 << 48);
            CpuNative.WriteIccSgi1r(sgi);
        }

        /// <summary>Broadcasts <see cref="SgiHalt"/> to all other online ARM64 processors via ICC_SGI1R_EL1 IRM=1.</summary>
        internal static void HaltOtherCpus()
        {
            if (!CpuLocal.IsInitialized || CpuLocal.OnlineCpuCount <= 1u)
            {
                return;
            }
            ulong sgi = (1UL << 40) | (((ulong)SgiHalt) << 24);
            CpuNative.WriteIccSgi1r(sgi);
        }

        /// <summary>Arms the local ARM Generic Timer one-shot comparator for <paramref name="deadlineTicks"/>.</summary>
        /// <param name="deadlineTicks">Absolute CNTPCT_EL0 counter deadline.</param>
        internal static void ArmOneShotDeadline(ulong deadlineTicks)
        {
            ulong target = deadlineTicks == 0UL ? 1UL : deadlineTicks;
            if (CpuLocal.IsInitialized && CpuLocal.Current()->ArmedTimerDeadline == target)
            {
                return;
            }
            CpuNative.WriteCntpTimer(target, 1UL);
            if (CpuLocal.IsInitialized)
            {
                CpuLocal.Current()->ArmedTimerDeadline = target;
            }
        }

        /// <summary>Unconditionally masks and clears the local ARM Generic Timer comparator and cached deadline.</summary>
        internal static void ForceDisarmTimer()
        {
            CpuNative.WriteCntpTimer(0xFFFF_FFFF_FFFF_FFFFUL, 2UL);
            if (CpuLocal.IsInitialized)
            {
                CpuLocal.Current()->ArmedTimerDeadline = 0UL;
            }
        }

        /// <summary>Disarms and masks the local ARM Generic Timer comparator when currently armed.</summary>
        internal static void DisarmTimer()
        {
            if (CpuLocal.IsInitialized && CpuLocal.Current()->ArmedTimerDeadline == 0UL)
            {
                return;
            }
            ForceDisarmTimer();
        }

        /// <summary>Spins using CNTPCT_EL0 for approximately <paramref name="microseconds"/>.</summary>
        /// <param name="microseconds">Delay duration in microseconds.</param>
        internal static void DelayMicroseconds(ulong microseconds)
        {
            ulong hz = CounterHz != 0UL ? CounterHz : 62_500_000UL;
            ulong ticks = (hz / 1_000_000UL) * microseconds;
            if (ticks == 0UL)
            {
                ticks = 1UL;
            }
            ulong start = CpuNative.Rdtsc();
            while ((CpuNative.Rdtsc() - start) < ticks)
            {
                CpuNative.SpinPause();
            }
        }

        /// <summary>Ensures the indirect L2 ITS Device Table page covering <paramref name="itsDeviceId"/> is allocated and registered without holding IommuHardware lock.</summary>
        /// <param name="itsDeviceId">Target ITS DeviceID.</param>
        /// <returns>True when flat table mode is active or the covering L2 table page is valid.</returns>
        internal static bool EnsureItsDeviceL2TableAllocated(uint itsDeviceId)
        {
            if (!_itsDevTableIndirect || _itsDevTablePhys == 0UL || _itsDevEntrySize == 0u)
            {
                return true;
            }
            ulong devsPerL2 = _itsDevPageBytes / (ulong)_itsDevEntrySize;
            if (devsPerL2 == 0UL)
            {
                return false;
            }
            ulong l1Idx = (ulong)itsDeviceId / devsPerL2;
            if (l1Idx >= _itsDevL1Entries)
            {
                return false;
            }
            ulong* l1 = (ulong*)PhysicalAllocator.PhysToVirt(_itsDevTablePhys);
            if ((CpuNative.VolatileReadU64(l1 + l1Idx) & (1UL << 63)) != 0UL)
            {
                return true;
            }
            uint l2Pages = (uint)(_itsDevPageBytes >> 12);
            ulong l2Phys = AllocAlignedZeroContiguous4K(l2Pages, l2Pages);
            if (l2Phys == 0UL)
            {
                return false;
            }
            for (uint p = 0; p < l2Pages; p++)
            {
                if (!IommuDomainStore.RegisterPermanentHardwareFrame(l2Phys + ((ulong)p * PageTables.Page4K)))
                {
                    for (uint rem = p; rem < l2Pages; rem++)
                    {
                        PhysicalAllocator.FreeFrame4K(l2Phys + ((ulong)rem * PageTables.Page4K));
                    }
                    return false;
                }
            }
            FlushRangeToRam(PhysicalAllocator.PhysToVirt(l2Phys), _itsDevPageBytes);
            CpuNative.VolatileWriteU64(l1 + l1Idx, (1UL << 63) | (l2Phys & 0x000F_FFFF_FFFF_F000UL));
            CpuNative.CleanInvalidateCacheLine((ulong)(l1 + l1Idx));
            return true;
        }

        /// <summary>Issues MAPD for <paramref name="itsDeviceId"/> using a pre-allocated ITT frame if not yet mapped.</summary>
        /// <param name="itsDeviceId">Target ITS DeviceID.</param>
        /// <returns>True when the device is mapped in the ITS.</returns>
        private static bool EnsureItsDeviceMapped(uint itsDeviceId)
        {
            if (_itsDevTableIndirect)
            {
                if (_itsDevTablePhys == 0UL || _itsDevEntrySize == 0u)
                {
                    return false;
                }
                ulong devsPerL2 = _itsDevPageBytes / (ulong)_itsDevEntrySize;
                if (devsPerL2 == 0UL)
                {
                    return false;
                }
                ulong l1Idx = (ulong)itsDeviceId / devsPerL2;
                if (l1Idx >= _itsDevL1Entries)
                {
                    return false;
                }
                ulong* l1 = (ulong*)PhysicalAllocator.PhysToVirt(_itsDevTablePhys);
                if ((CpuNative.VolatileReadU64(l1 + l1Idx) & (1UL << 63)) == 0UL)
                {
                    return false;
                }
            }
            fixed (ItsDeviceIttStorage* store = &_itsDevices)
            {
                for (uint i = 0; i < _itsPreallocSlots; i++)
                {
                    if (store->MappedDeviceIds[i] == itsDeviceId)
                    {
                        return true;
                    }
                }
                for (uint i = 0; i < _itsPreallocSlots; i++)
                {
                    if (store->MappedDeviceIds[i] == 0xFFFF_FFFFu && store->IttPhys[i] != 0UL)
                    {
                        ulong ittPhys = store->IttPhys[i];
                        ulong dw0 = 0x08UL | ((ulong)itsDeviceId << 32);
                        ulong dw1 = (ulong)(_itsEventIdBits - 1u);
                        ulong dw2 = (1UL << 63) | (ittPhys & 0x000F_FFFF_FFFF_FF00UL);
                        if (!SubmitItsCommand(dw0, dw1, dw2, 0UL) || !SubmitItsSync())
                        {
                            return false;
                        }
                        store->MappedDeviceIds[i] = itsDeviceId;
                        return true;
                    }
                }
            }
            return false;
        }

        /// <summary>Appends a 32-byte ITS command to the 64 KB command queue and updates GITS_CWRITER.</summary>
        /// <param name="dw0">Command word 0.</param>
        /// <param name="dw1">Command word 1.</param>
        /// <param name="dw2">Command word 2.</param>
        /// <param name="dw3">Command word 3.</param>
        /// <returns>True when the command queue accepted the entry.</returns>
        private static bool SubmitItsCommand(ulong dw0, ulong dw1, ulong dw2, ulong dw3)
        {
            if (_itsCmdQueuePhys == 0UL)
            {
                return false;
            }
            uint nextWrite = (_itsCmdWriteOffset + 32u) & 0xFFFFu;
            bool hasSpace = false;
            for (int spin = 0; spin < 200_000; spin++)
            {
                ulong readrRaw = KernelPlatform.ReadMmioU64(GitsBasePhys + 0x0090UL);
                if ((readrRaw & 1UL) != 0UL)
                {
                    return false;
                }
                if ((readrRaw & 0xFFE0UL) != nextWrite)
                {
                    hasSpace = true;
                    break;
                }
                CpuNative.SpinPause();
            }
            if (!hasSpace)
            {
                return false;
            }
            ulong* slot = (ulong*)(PhysicalAllocator.PhysToVirt(_itsCmdQueuePhys) + _itsCmdWriteOffset);
            slot[0] = dw0;
            slot[1] = dw1;
            slot[2] = dw2;
            slot[3] = dw3;
            CpuNative.CleanInvalidateCacheLine((ulong)slot);
            _itsCmdWriteOffset = nextWrite;
            KernelPlatform.WriteMmioU64(GitsBasePhys + 0x0088UL, _itsCmdWriteOffset);
            return true;
        }

        /// <summary>Submits a GICv3 ITS SYNC command targeting CPU 0 and polls GITS_CREADR until drained.</summary>
        /// <returns>True once GITS_CREADR matched GITS_CWRITER without stalling.</returns>
        /// <summary>Submits a GICv3 ITS SYNC command targeting the redistributor for collection <paramref name="icid"/> and waits for consumption.</summary>
        /// <param name="icid">Zero-based ITS Collection or logical CPU identifier.</param>
        /// <returns>True once the ITS command queue read pointer caught up.</returns>
        private static bool SubmitItsSync(uint icid = 0u)
        {
            ulong targetAddr = GetItsTargetAddrForCpu(icid);
            if (!SubmitItsCommand(0x05UL, 0UL, targetAddr & 0x000F_FFFF_FFFF_0000UL, 0UL))
            {
                return false;
            }
            for (int spin = 0; spin < 2_000_000; spin++)
            {
                ulong readrRaw = KernelPlatform.ReadMmioU64(GitsBasePhys + 0x0090UL);
                if ((readrRaw & 1UL) != 0UL)
                {
                    return false;
                }
                if ((readrRaw & 0xFFE0UL) == _itsCmdWriteOffset)
                {
                    return true;
                }
                CpuNative.SpinPause();
            }
            return false;
        }

        /// <summary>Walks the GICv3 Redistributor discovery range to find the frame matching <paramref name="mpidrAffinity"/>.</summary>
        /// <param name="mpidrAffinity">Canonical Aff3:Aff2:Aff1:Aff0 processor affinity.</param>
        /// <returns>Physical base address of the matching GICR frame, or 0 if not found.</returns>
        private static ulong FindRedistributorForMpidr(ulong mpidrAffinity)
        {
            if (GicrBasePhys == 0UL || _gicrMappedSpan < 0x20000UL)
            {
                return 0UL;
            }
            uint wantedAff = (uint)((mpidrAffinity & 0x00FF_FFFFUL) | ((mpidrAffinity >> 8) & 0xFF00_0000UL));
            ulong cur = GicrBasePhys;
            ulong end = GicrBasePhys + _gicrMappedSpan;

            while (cur + 0x20000UL <= end)
            {
                ulong typer = KernelPlatform.ReadMmioU64(cur + 0x0008UL);
                uint affVal = (uint)(typer >> 32);
                if (affVal == wantedAff)
                {
                    return cur;
                }
                bool isLast = ((typer >> 4) & 1UL) != 0UL;
                ulong stride = ((typer >> 1) & 1UL) != 0UL ? 0x40000UL : 0x20000UL;
                if (isLast)
                {
                    break;
                }
                cur += stride;
            }
            return 0UL;
        }

        /// <summary>Maps an MMIO physical range of <paramref name="byteLength"/> bytes as Device-nGnRnE in the higher-half direct map.</summary>
        /// <param name="basePhys">4 KB-aligned physical base address.</param>
        /// <param name="byteLength">Byte length to map.</param>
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

        /// <summary>Flushes a virtual RAM range to Point of Coherency for non-coherent GIC/ITS table walks.</summary>
        /// <param name="virtAddr">Starting virtual address.</param>
        /// <param name="byteLength">Number of bytes to flush.</param>
        private static void FlushRangeToRam(ulong virtAddr, ulong byteLength)
        {
            for (ulong off = 0; off < byteLength; off += 64UL)
            {
                CpuNative.CleanInvalidateCacheLine(virtAddr + off);
            }
        }

        /// <summary>Waits until GICD_CTLR.RWP clears after distributor register mutations.</summary>
        private static void WaitForGicdRwp()
        {
            for (int spin = 0; spin < 1_000_000; spin++)
            {
                if ((KernelPlatform.ReadMmioU32(GicdBasePhys + 0x0000UL) & (1u << 31)) == 0u)
                {
                    return;
                }
                CpuNative.SpinPause();
            }
        }

        /// <summary>Allocates a naturally aligned zeroed contiguous run of <paramref name="frameCount"/> 4 KB frames and frees any alignment trim frames.</summary>
        /// <param name="frameCount">Number of contiguous 4 KB frames required.</param>
        /// <param name="alignFrames">Power-of-two alignment in 4 KB frames.</param>
        /// <returns>Aligned base physical address, or 0 if unavailable.</returns>
        internal static ulong AllocAlignedZeroContiguous4K(uint frameCount, uint alignFrames)
        {
            if (alignFrames <= 1u)
            {
                return PhysicalAllocator.AllocZeroContiguous4K(frameCount);
            }
            uint request = frameCount + alignFrames - 1u;
            ulong rawPhys = PhysicalAllocator.AllocZeroContiguous4K(request);
            if (rawPhys == 0UL)
            {
                return 0UL;
            }
            ulong alignBytes = (ulong)alignFrames * PageTables.Page4K;
            ulong alignedPhys = (rawPhys + alignBytes - 1UL) & ~(alignBytes - 1UL);
            ulong prefixFrames = (alignedPhys - rawPhys) >> 12;
            ulong suffixStart = alignedPhys + ((ulong)frameCount * PageTables.Page4K);
            ulong rawEnd = rawPhys + ((ulong)request * PageTables.Page4K);
            for (ulong p = 0; p < prefixFrames; p++)
            {
                PhysicalAllocator.FreeFrame4K(rawPhys + (p * PageTables.Page4K));
            }
            for (ulong addr = suffixStart; addr < rawEnd; addr += PageTables.Page4K)
            {
                PhysicalAllocator.FreeFrame4K(addr);
            }
            return alignedPhys;
        }

        /// <summary>Waits until GICR_CTLR.RWP clears after redistributor register mutations.</summary>
        /// <param name="gicrPhys">Physical base address of the target GICR frame.</param>
        private static void WaitForGicrRwp(ulong gicrPhys)
        {
            for (int spin = 0; spin < 1_000_000; spin++)
            {
                if ((KernelPlatform.ReadMmioU32(gicrPhys + 0x0000UL) & (1u << 3)) == 0u)
                {
                    return;
                }
                CpuNative.SpinPause();
            }
        }
    }
}
