using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk.Driver
{
    /// <summary>Specifies PCI Class/SubClass/ProgIf matching granularity passed to `DirOpAcquirePciDevice`.</summary>
    public enum PciClassMatchMode : uint
    {
        /// <summary>Match the full 24-bit Class/SubClass/ProgIf value.</summary>
        Exact24Bit = 0,

        /// <summary>Match the upper 16-bit Class/SubClass value.</summary>
        ClassSubclass16Bit = 1,

        /// <summary>Match only the 8-bit PCI base class code.</summary>
        BaseClass8Bit = 2
    }

    /// <summary>Safe Ring-3 PCIe device capability wrapper handling `DirOpAcquirePciDevice`, BAR metadata queries, MMIO mapping, volatile access, and MSI/MSI-X IRQ binding.</summary>
    public sealed class PcieDevice : IDisposable
    {
        /// <summary>Number of standard PCIe Base Address Registers (BAR0..BAR5).</summary>
        private const int MaxBars = 6;

        /// <summary>Initial capacity of the dynamically growable bound IRQ handle array.</summary>
        private const int InitialIrqCapacity = 8;

        /// <summary>2 MB superpage alignment threshold for prefetchable BAR virtual windows.</summary>
        private const ulong LargeBarAlignment = 2097152UL;

        /// <summary>Leased kernel PCIe `DeviceCap` handle.</summary>
        private ulong _deviceCap;

        /// <summary>Mapped virtual base addresses for BAR0..BAR5 (0 when unmapped).</summary>
        private readonly ulong[] _barBases = new ulong[MaxBars];

        /// <summary>Page-rounded byte sizes reported for BAR0..BAR5.</summary>
        private readonly ulong[] _barSizes = new ulong[MaxBars];

        /// <summary>Reserved VA byte lengths owned by <see cref="BasaltVaAllocator"/> for BAR0..BAR5.</summary>
        private readonly ulong[] _barReservedBytes = new ulong[MaxBars];

        /// <summary>True for each BAR whose virtual window must be released to <see cref="BasaltVaAllocator"/>.</summary>
        private readonly bool[] _barOwnsVa = new bool[MaxBars];

        /// <summary>Dynamically growable array of bound kernel `IrqEvent` handles.</summary>
        private ulong[] _irqHandles = new ulong[InitialIrqCapacity];

        /// <summary>Number of active entries stored in <see cref="_irqHandles"/>.</summary>
        private int _irqCount;

        /// <summary>Initializes an acquired PCIe device wrapper.</summary>
        /// <param name="deviceCap">Leased PCIe `DeviceCap` handle.</param>
        /// <param name="bdf">Packed 16-bit PCI Bus/Device/Function requester ID.</param>
        /// <param name="vendorDeviceId">Packed `(deviceId &lt;&lt; 16) | vendorId`.</param>
        /// <param name="msixVectorCount">MSI-X interrupt vector count advertised by the device.</param>
        /// <param name="classCode">24-bit PCI class/subclass/prog-if word.</param>
        /// <param name="bar0Bytes">Reported BAR0 byte length.</param>
        /// <param name="bar2Bytes">Reported BAR2 byte length.</param>
        private PcieDevice(
            ulong deviceCap,
            ushort bdf,
            uint vendorDeviceId,
            ushort msixVectorCount,
            uint classCode,
            ulong bar0Bytes,
            ulong bar2Bytes)
        {
            _deviceCap = deviceCap;
            Bdf = bdf;
            VendorDeviceId = vendorDeviceId;
            MsixVectorCount = msixVectorCount;
            ClassCode = classCode;
            _barSizes[0] = bar0Bytes;
            _barSizes[2] = bar2Bytes;
            _irqCount = 0;
        }

        /// <summary>Gets the underlying leased `DeviceCap` handle, or 0 when disposed.</summary>
        public ulong Handle => _deviceCap;

        /// <summary>Gets the packed 16-bit PCI Bus/Device/Function identifier reported by Supervisor.</summary>
        public ushort Bdf { get; }

        /// <summary>Gets the packed `(deviceId &lt;&lt; 16) | vendorId` of the leased controller.</summary>
        public uint VendorDeviceId { get; }

        /// <summary>Gets the 16-bit PCI Vendor ID of the leased controller.</summary>
        public ushort VendorId => (ushort)(VendorDeviceId & 0xFFFFU);

        /// <summary>Gets the 16-bit PCI Device ID of the leased controller.</summary>
        public ushort DeviceId => (ushort)((VendorDeviceId >> 16) & 0xFFFFU);

        /// <summary>Gets the number of MSI-X vectors advertised by the controller.</summary>
        public ushort MsixVectorCount { get; private set; }

        /// <summary>Gets the 24-bit PCI class/subclass/prog-if code reported by Supervisor.</summary>
        public uint ClassCode { get; }

        /// <summary>Gets the reported BAR0 byte length.</summary>
        public ulong Bar0Bytes => _barSizes[0];

        /// <summary>Gets the reported BAR2 byte length.</summary>
        public ulong Bar2Bytes => _barSizes[2];

        /// <summary>Gets the auxiliary BAR2 byte length word returned in `Res3` by `DirOpAcquirePciDevice`.</summary>
        public ulong ExtraInfo => _barSizes[2];

        /// <summary>Gets the bitmask of PCI BARs 0..5 marked prefetchable.</summary>
        public ulong BarPrefetchableMask { get; private set; }

        /// <summary>Gets the physical base address of BAR0 when queried via `DirOpQueryPciDeviceBars`, or 0.</summary>
        public ulong Bar0PhysicalBase { get; private set; }

        /// <summary>Gets the physical base address of BAR2 (or BAR1 fallback) when queried via `DirOpQueryPciDeviceBars`, or 0.</summary>
        public ulong SecondaryBarPhysicalBase { get; private set; }

        /// <summary>Gets the page-aligned MSI-X table exclusion offset inside <see cref="MsixTableBir"/>.</summary>
        public uint MsixTableExcludedPageOffset { get; private set; }

        /// <summary>Gets the excluded MSI-X table 4 KB page count.</summary>
        public uint MsixTableExcludedPageCount { get; private set; }

        /// <summary>Gets the page-aligned MSI-X PBA exclusion offset inside <see cref="MsixPbaBir"/>.</summary>
        public uint MsixPbaExcludedPageOffset { get; private set; }

        /// <summary>Gets the excluded MSI-X PBA 4 KB page count.</summary>
        public uint MsixPbaExcludedPageCount { get; private set; }

        /// <summary>Gets the PCI BAR index hosting the MSI-X table.</summary>
        public byte MsixTableBir { get; private set; }

        /// <summary>Gets the PCI BAR index hosting the MSI-X PBA.</summary>
        public byte MsixPbaBir { get; private set; }

        /// <summary>Gets the byte offset of the VirtIO common configuration structure within <see cref="VirtioCommonBar"/>.</summary>
        public uint VirtioCommonOffset { get; private set; }

        /// <summary>Gets the byte offset of the VirtIO notification region within <see cref="VirtioNotifyBar"/>.</summary>
        public uint VirtioNotifyOffset { get; private set; }

        /// <summary>Gets the VirtIO queue notification offset multiplier in bytes.</summary>
        public uint VirtioNotifyMultiplier { get; private set; }

        /// <summary>Gets the byte offset of the VirtIO device configuration region within <see cref="VirtioDeviceCfgBar"/>.</summary>
        public uint VirtioDeviceCfgOffset { get; private set; }

        /// <summary>Gets the PCI BAR index hosting the VirtIO common configuration structure, or 0xFF if absent.</summary>
        public byte VirtioCommonBar { get; private set; } = 0xFF;

        /// <summary>Gets the PCI BAR index hosting the VirtIO notification region, or 0xFF if absent.</summary>
        public byte VirtioNotifyBar { get; private set; } = 0xFF;

        /// <summary>Gets the PCI BAR index hosting the VirtIO device configuration region, or 0xFF if absent.</summary>
        public byte VirtioDeviceCfgBar { get; private set; } = 0xFF;

        /// <summary>Gets the bitmask of discovered VirtIO PCIe capabilities (bit 0 common, bit 1 notify, bit 2 device config).</summary>
        public byte VirtioCapFlags { get; private set; }

        /// <summary>Gets a value indicating whether VirtIO common and notify capabilities were discovered via PCI configuration space.</summary>
        public bool HasVirtioCaps => (VirtioCapFlags & 0x03) == 0x03;

        /// <summary>Gets the mapped virtual base address of BAR0, or 0 when not mapped.</summary>
        public ulong Bar0Address => _barBases[0];

        /// <summary>Returns the reported byte length for PCIe BAR <paramref name="barIndex"/>.</summary>
        /// <param name="barIndex">PCIe BAR index (0..5).</param>
        /// <returns>Page-rounded BAR size in bytes, or 0 when absent or out of range.</returns>
        public ulong GetBarSize(uint barIndex) => barIndex < MaxBars ? _barSizes[barIndex] : 0UL;

        /// <summary>Returns the mapped virtual base address for PCIe BAR <paramref name="barIndex"/>.</summary>
        /// <param name="barIndex">PCIe BAR index (0..5).</param>
        /// <returns>Mapped Ring-3 virtual base address, or 0 when unmapped or out of range.</returns>
        public ulong GetBarAddress(uint barIndex) => barIndex < MaxBars ? _barBases[barIndex] : 0UL;

        /// <summary>Reports whether PCIe BAR <paramref name="barIndex"/> is marked prefetchable.</summary>
        /// <param name="barIndex">PCIe BAR index (0..5).</param>
        /// <returns>True when the prefetchable bit is set for <paramref name="barIndex"/>.</returns>
        public bool IsBarPrefetchable(uint barIndex) => barIndex < MaxBars && (BarPrefetchableMask & (1UL << (int)barIndex)) != 0UL;

        /// <summary>Leases an unclaimed PCIe device matching <paramref name="pciClass"/> and optional <paramref name="vendorDeviceFilter"/> via `SUP.DIR`.</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="pciClass">24-bit PCI class/subclass filter (such as `0x028000` for Wi-Fi or `0x078000` for comms).</param>
        /// <param name="vendorDeviceFilter">Packed `(deviceId &lt;&lt; 16) | vendorId` when <paramref name="matchVendorDevice"/> is true, or 0.</param>
        /// <param name="matchVendorDevice">True to filter by <paramref name="vendorDeviceFilter"/>, false to match any vendor/device.</param>
        /// <param name="device">Receives the acquired <see cref="PcieDevice"/> on success, or null.</param>
        /// <param name="matchFlags">Class matching granularity (`0`=24-bit, `1`=16-bit, `2`=8-bit).</param>
        /// <param name="arg2">Optional `arg2` filter word.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int TryAcquire(
            ServiceSession directory,
            uint pciClass,
            uint vendorDeviceFilter,
            bool matchVendorDevice,
            out PcieDevice device,
            uint matchFlags = 0U,
            ulong arg2 = 0UL)
        {
            uint effectiveVidDid = matchVendorDevice ? vendorDeviceFilter : 0U;
            return TryAcquireCore(directory, pciClass, matchFlags, effectiveVidDid, arg2, out device);
        }

        /// <summary>Leases an unclaimed PCIe device using a typed <see cref="PciClassMatchMode"/> and optional vendor/device filter via `SUP.DIR`.</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="pciClass">24-bit PCI class/subclass/prog-if filter.</param>
        /// <param name="matchMode">Class matching granularity.</param>
        /// <param name="vendorDeviceFilter">Packed `(deviceId &lt;&lt; 16) | vendorId`, or 0 to match any vendor/device.</param>
        /// <param name="device">Receives the acquired <see cref="PcieDevice"/> on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int TryAcquire(
            ServiceSession directory,
            uint pciClass,
            PciClassMatchMode matchMode,
            uint vendorDeviceFilter,
            out PcieDevice device)
        {
            return TryAcquireCore(directory, pciClass, (uint)matchMode, vendorDeviceFilter, 0UL, out device);
        }

        /// <summary>Queries all six BAR sizes, physical bases, prefetchable bits, and MSI-X metadata from Supervisor for this leased device.</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <returns>True when extended BAR metadata was populated cleanly.</returns>
        public bool QueryBars(ServiceSession directory)
        {
            if (_deviceCap == 0UL || directory == null || !directory.IsConnected)
            {
                return false;
            }
            RpcReply reply = directory.Call(SipServiceProtocol.DirOpQueryPciDeviceBars, 0U, Bdf, 0UL, 0UL);
            if (!reply.IsOk)
            {
                return false;
            }
            ulong descAddr = directory.RingAddress + SipServiceProtocol.RingPathOffset;
            BasaltAbi.MemoryFence();
            for (int i = 0; i < MaxBars; i++)
            {
                _barSizes[i] = BasaltAbi.ReadU64(descAddr + ((ulong)i * 8UL));
            }
            BarPrefetchableMask = BasaltAbi.ReadU64(descAddr + 0x30UL);
            Bar0PhysicalBase = BasaltAbi.ReadU64(descAddr + 0x38UL);
            SecondaryBarPhysicalBase = BasaltAbi.ReadU64(descAddr + 0x40UL);
            MsixTableExcludedPageOffset = BasaltAbi.ReadU32(descAddr + 0x48UL);
            MsixTableExcludedPageCount = BasaltAbi.ReadU32(descAddr + 0x4CUL);
            MsixPbaExcludedPageOffset = BasaltAbi.ReadU32(descAddr + 0x50UL);
            MsixPbaExcludedPageCount = BasaltAbi.ReadU32(descAddr + 0x54UL);
            MsixTableBir = BasaltAbi.ReadU8(descAddr + 0x58UL);
            MsixPbaBir = BasaltAbi.ReadU8(descAddr + 0x59UL);
            ushort msix = BasaltAbi.ReadU16(descAddr + 0x5AUL);
            if (msix != 0U)
            {
                MsixVectorCount = msix;
            }
            VirtioCommonOffset = BasaltAbi.ReadU32(descAddr + 0x60UL);
            VirtioNotifyOffset = BasaltAbi.ReadU32(descAddr + 0x64UL);
            VirtioNotifyMultiplier = BasaltAbi.ReadU32(descAddr + 0x68UL);
            VirtioDeviceCfgOffset = BasaltAbi.ReadU32(descAddr + 0x6CUL);
            VirtioCommonBar = BasaltAbi.ReadU8(descAddr + 0x70UL);
            VirtioNotifyBar = BasaltAbi.ReadU8(descAddr + 0x71UL);
            VirtioDeviceCfgBar = BasaltAbi.ReadU8(descAddr + 0x72UL);
            VirtioCapFlags = BasaltAbi.ReadU8(descAddr + 0x73UL);
            return true;
        }

        /// <summary>Maps PCIe BAR <paramref name="barIndex"/> into an automatically allocated Ring-3 MMIO virtual window sized to the BAR.</summary>
        /// <param name="barIndex">PCIe BAR index (`0..5`).</param>
        /// <param name="mappedBase">Receives the mapped MMIO virtual base address.</param>
        /// <param name="windowBytes">Optional explicit virtual reservation size (0 uses queried BAR size or 1 MB).</param>
        /// <returns>Kernel status code (`BasaltStatus.Ok` on success).</returns>
        public BasaltStatus MapBar(uint barIndex, out ulong mappedBase, ulong windowBytes = 0UL)
        {
            mappedBase = 0UL;
            if (_deviceCap == 0UL || barIndex >= MaxBars)
            {
                return BasaltStatus.InvalidArgument;
            }
            if (_barBases[barIndex] != 0UL)
            {
                mappedBase = _barBases[barIndex];
                return BasaltStatus.Ok;
            }
            ulong reserve = windowBytes;
            if (reserve == 0UL)
            {
                ulong knownSize = _barSizes[barIndex];
                reserve = knownSize >= 4096UL ? knownSize : 1048576UL;
            }
            ulong align = IsBarPrefetchable(barIndex) && reserve >= LargeBarAlignment
                ? LargeBarAlignment
                : BasaltVaAllocator.DefaultAlignment;
            ulong va = BasaltVaAllocator.Allocate(reserve, align);
            if (va == 0UL)
            {
                return BasaltStatus.OutOfMemory;
            }
            BasaltStatus st = MapBarAt(barIndex, va, out mappedBase);
            if (st != BasaltStatus.Ok)
            {
                BasaltVaAllocator.Release(va, reserve);
                return st;
            }
            _barOwnsVa[barIndex] = true;
            _barReservedBytes[barIndex] = reserve;
            return BasaltStatus.Ok;
        }

        /// <summary>Maps PCIe BAR <paramref name="barIndex"/> at an explicit 4 KB-aligned virtual address <paramref name="targetVirtualBase"/>.</summary>
        /// <param name="barIndex">PCIe BAR index (`0..5`).</param>
        /// <param name="targetVirtualBase">Target virtual address.</param>
        /// <param name="mappedBase">Receives the mapped MMIO virtual base address.</param>
        /// <returns>Kernel status code (`BasaltStatus.Ok` on success).</returns>
        public BasaltStatus MapBarAt(uint barIndex, ulong targetVirtualBase, out ulong mappedBase)
        {
            mappedBase = 0UL;
            if (_deviceCap == 0UL || barIndex >= MaxBars || targetVirtualBase == 0UL)
            {
                return BasaltStatus.InvalidArgument;
            }
            BasaltStatus st = BasaltAbi.MmioMapBar(_deviceCap, barIndex, targetVirtualBase, out ulong mapped);
            if (st == BasaltStatus.Ok)
            {
                _barBases[barIndex] = mapped;
                mappedBase = mapped;
            }
            return st;
        }

        /// <summary>Binds a kernel-mediated PCIe MSI or MSI-X interrupt vector to a waitable `IrqEvent` handle.</summary>
        /// <param name="vectorIndex">Zero-based MSI/MSI-X vector index.</param>
        /// <param name="irqHandle">Receives the waitable `IrqEvent` handle.</param>
        /// <returns>Kernel status code (`BasaltStatus.Ok` on success).</returns>
        public BasaltStatus BindIrq(uint vectorIndex, out ulong irqHandle)
        {
            irqHandle = 0UL;
            if (_deviceCap == 0UL)
            {
                return BasaltStatus.InvalidHandle;
            }
            BasaltStatus st = BasaltAbi.IrqBindEvent(_deviceCap, vectorIndex, out ulong handle);
            if (st != BasaltStatus.Ok || handle == 0UL)
            {
                return st;
            }
            if (_irqCount >= _irqHandles.Length)
            {
                ulong[] next = new ulong[_irqHandles.Length * 2];
                for (int i = 0; i < _irqCount; i++)
                {
                    next[i] = _irqHandles[i];
                }
                _irqHandles = next;
            }
            _irqHandles[_irqCount++] = handle;
            irqHandle = handle;
            return BasaltStatus.Ok;
        }

        /// <summary>Reads an 8-bit volatile register from BAR <paramref name="barIndex"/> at byte offset <paramref name="offset"/>.</summary>
        /// <param name="barIndex">PCIe BAR index (0..5).</param>
        /// <param name="offset">Byte offset from BAR base.</param>
        /// <returns>8-bit MMIO value, or 0 if unmapped or out of range.</returns>
        public byte ReadBarU8(uint barIndex, ulong offset)
            => barIndex < MaxBars && _barBases[barIndex] != 0UL ? BasaltAbi.ReadU8(_barBases[barIndex] + offset) : (byte)0;

        /// <summary>Writes an 8-bit volatile register to BAR <paramref name="barIndex"/> at byte offset <paramref name="offset"/>.</summary>
        /// <param name="barIndex">PCIe BAR index (0..5).</param>
        /// <param name="offset">Byte offset from BAR base.</param>
        /// <param name="value">8-bit value to write.</param>
        public void WriteBarU8(uint barIndex, ulong offset, byte value)
        {
            if (barIndex < MaxBars && _barBases[barIndex] != 0UL)
            {
                BasaltAbi.WriteU8(_barBases[barIndex] + offset, value);
            }
        }

        /// <summary>Reads a 16-bit volatile register from BAR <paramref name="barIndex"/> at byte offset <paramref name="offset"/>.</summary>
        /// <param name="barIndex">PCIe BAR index (0..5).</param>
        /// <param name="offset">Byte offset from BAR base.</param>
        /// <returns>16-bit MMIO value, or 0 if unmapped or out of range.</returns>
        public ushort ReadBarU16(uint barIndex, ulong offset)
            => barIndex < MaxBars && _barBases[barIndex] != 0UL ? BasaltAbi.ReadU16(_barBases[barIndex] + offset) : (ushort)0;

        /// <summary>Writes a 16-bit volatile register to BAR <paramref name="barIndex"/> at byte offset <paramref name="offset"/>.</summary>
        /// <param name="barIndex">PCIe BAR index (0..5).</param>
        /// <param name="offset">Byte offset from BAR base.</param>
        /// <param name="value">16-bit value to write.</param>
        public void WriteBarU16(uint barIndex, ulong offset, ushort value)
        {
            if (barIndex < MaxBars && _barBases[barIndex] != 0UL)
            {
                BasaltAbi.WriteU16(_barBases[barIndex] + offset, value);
            }
        }

        /// <summary>Reads a 32-bit volatile register from BAR <paramref name="barIndex"/> at byte offset <paramref name="offset"/>.</summary>
        /// <param name="barIndex">PCIe BAR index (0..5).</param>
        /// <param name="offset">Byte offset from BAR base.</param>
        /// <returns>32-bit MMIO value, or 0 if unmapped or out of range.</returns>
        public uint ReadBarU32(uint barIndex, ulong offset)
            => barIndex < MaxBars && _barBases[barIndex] != 0UL ? BasaltAbi.ReadU32(_barBases[barIndex] + offset) : 0U;

        /// <summary>Writes a 32-bit volatile register to BAR <paramref name="barIndex"/> at byte offset <paramref name="offset"/>.</summary>
        /// <param name="barIndex">PCIe BAR index (0..5).</param>
        /// <param name="offset">Byte offset from BAR base.</param>
        /// <param name="value">32-bit value to write.</param>
        public void WriteBarU32(uint barIndex, ulong offset, uint value)
        {
            if (barIndex < MaxBars && _barBases[barIndex] != 0UL)
            {
                BasaltAbi.WriteU32(_barBases[barIndex] + offset, value);
            }
        }

        /// <summary>Reads a 64-bit volatile register from BAR <paramref name="barIndex"/> at byte offset <paramref name="offset"/>.</summary>
        /// <param name="barIndex">PCIe BAR index (0..5).</param>
        /// <param name="offset">Byte offset from BAR base.</param>
        /// <returns>64-bit MMIO value, or 0 if unmapped or out of range.</returns>
        public ulong ReadBarU64(uint barIndex, ulong offset)
            => barIndex < MaxBars && _barBases[barIndex] != 0UL ? BasaltAbi.ReadU64(_barBases[barIndex] + offset) : 0UL;

        /// <summary>Writes a 64-bit volatile register to BAR <paramref name="barIndex"/> at byte offset <paramref name="offset"/>.</summary>
        /// <param name="barIndex">PCIe BAR index (0..5).</param>
        /// <param name="offset">Byte offset from BAR base.</param>
        /// <param name="value">64-bit value to write.</param>
        public void WriteBarU64(uint barIndex, ulong offset, ulong value)
        {
            if (barIndex < MaxBars && _barBases[barIndex] != 0UL)
            {
                BasaltAbi.WriteU64(_barBases[barIndex] + offset, value);
            }
        }

        /// <summary>Reads a 32-bit volatile register from BAR0 at byte offset <paramref name="offset"/>.</summary>
        /// <param name="offset">Byte offset from BAR0 base.</param>
        /// <returns>32-bit MMIO register value, or 0 if BAR0 is not mapped.</returns>
        public uint ReadBar0U32(ulong offset) => ReadBarU32(0U, offset);

        /// <summary>Writes a 32-bit volatile register to BAR0 at byte offset <paramref name="offset"/>.</summary>
        /// <param name="offset">Byte offset from BAR0 base.</param>
        /// <param name="value">32-bit value to write.</param>
        public void WriteBar0U32(ulong offset, uint value) => WriteBarU32(0U, offset, value);

        /// <summary>Reads a 64-bit volatile register from BAR0 at byte offset <paramref name="offset"/>.</summary>
        /// <param name="offset">Byte offset from BAR0 base.</param>
        /// <returns>64-bit MMIO register value, or 0 if BAR0 is not mapped.</returns>
        public ulong ReadBar0U64(ulong offset) => ReadBarU64(0U, offset);

        /// <summary>Writes a 64-bit volatile register to BAR0 at byte offset <paramref name="offset"/>.</summary>
        /// <param name="offset">Byte offset from BAR0 base.</param>
        /// <param name="value">64-bit value to write.</param>
        public void WriteBar0U64(ulong offset, ulong value) => WriteBarU64(0U, offset, value);

        /// <summary>Revokes all bound IRQ event handles, releases the leased `DeviceCap`, and returns owned BAR virtual windows.</summary>
        public void Dispose()
        {
            for (int i = 0; i < _irqCount; i++)
            {
                if (_irqHandles[i] != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(_irqHandles[i], 0UL);
                    _irqHandles[i] = 0UL;
                }
            }
            _irqCount = 0;
            if (_deviceCap != 0UL)
            {
                _ = BasaltAbi.CapRevoke(_deviceCap, 0UL);
                _deviceCap = 0UL;
            }
            for (int b = 0; b < MaxBars; b++)
            {
                if (_barOwnsVa[b] && _barBases[b] != 0UL && _barReservedBytes[b] != 0UL)
                {
                    BasaltVaAllocator.Release(_barBases[b], _barReservedBytes[b]);
                }
                _barBases[b] = 0UL;
                _barOwnsVa[b] = false;
                _barReservedBytes[b] = 0UL;
            }
        }

        /// <summary>Shared acquisition path calling `DirOpAcquirePciDevice`, unpacking all header fields, and querying BAR metadata.</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="pciClass">24-bit PCI class filter.</param>
        /// <param name="matchFlags">Class matching granularity (`0`=24-bit, `1`=16-bit, `2`=8-bit).</param>
        /// <param name="vidDidFilter">Packed `(deviceId &lt;&lt; 16) | vendorId`, or 0.</param>
        /// <param name="arg2">Optional extra RPC argument.</param>
        /// <param name="device">Receives the acquired <see cref="PcieDevice"/> on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        private static int TryAcquireCore(
            ServiceSession directory,
            uint pciClass,
            uint matchFlags,
            uint vidDidFilter,
            ulong arg2,
            out PcieDevice device)
        {
            device = null;
            if (directory == null || !directory.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = directory.Call(
                SipServiceProtocol.DirOpAcquirePciDevice,
                matchFlags,
                vidDidFilter,
                pciClass,
                arg2);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            if (!directory.ReceiveHandle(out ulong devCap) || devCap == 0UL)
            {
                return SipServiceProtocol.RpcErrIo;
            }
            ushort bdf = (ushort)((reply.Res0 >> 32) & 0xFFFFUL);
            uint vidDid = (uint)(reply.Res0 & 0xFFFFFFFFUL);
            ushort msixCount = (ushort)((reply.Res1 >> 32) & 0xFFFFUL);
            uint cls24 = (uint)(reply.Res1 & 0xFFFFFFFFUL);
            device = new PcieDevice(devCap, bdf, vidDid, msixCount, cls24, reply.Res2, reply.Res3);
            _ = device.QueryBars(directory);
            return SipServiceProtocol.RpcOk;
        }
    }
}
