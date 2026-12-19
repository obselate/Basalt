using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk.Driver
{
    /// <summary>Safe Ring-3 PCIe device capability wrapper handling `DirOpAcquirePciDevice`, BAR MMIO mapping, volatile MMIO access, and MSI/MSI-X IRQ binding.</summary>
    public sealed class PcieDevice : IDisposable
    {
        /// <summary>Maximum number of mapped PCIe BAR regions tracked per device (BAR0..BAR5).</summary>
        private const int MaxBars = 6;

        /// <summary>Maximum number of bound MSI/MSI-X IRQ event handles tracked per device.</summary>
        private const int MaxIrqs = 8;

        /// <summary>Leased kernel PCIe `DeviceCap` handle.</summary>
        private ulong _deviceCap;

        /// <summary>Mapped virtual base addresses for BAR0..BAR5 (0 when unmapped).</summary>
        private readonly ulong[] _barBases = new ulong[MaxBars];

        /// <summary>Bound kernel `IrqEvent` handles for cleanup on teardown.</summary>
        private readonly ulong[] _irqHandles = new ulong[MaxIrqs];

        /// <summary>Number of active entries stored in <see cref="_irqHandles"/>.</summary>
        private int _irqCount;

        /// <summary>Initializes an acquired PCIe device wrapper.</summary>
        /// <param name="deviceCap">Leased PCIe `DeviceCap` handle.</param>
        /// <param name="vendorDeviceId">Packed `(deviceId &lt;&lt; 16) | vendorId`.</param>
        /// <param name="classCode">24-bit PCI class/subclass/prog-if word.</param>
        /// <param name="bar0Bytes">Reported BAR0 byte length.</param>
        /// <param name="extraInfo">Auxiliary `Res3` word reported by Supervisor.</param>
        private PcieDevice(ulong deviceCap, uint vendorDeviceId, uint classCode, ulong bar0Bytes, ulong extraInfo)
        {
            _deviceCap = deviceCap;
            VendorDeviceId = vendorDeviceId;
            ClassCode = classCode;
            Bar0Bytes = bar0Bytes;
            ExtraInfo = extraInfo;
            _irqCount = 0;
        }

        /// <summary>Gets the underlying leased `DeviceCap` handle, or 0 when disposed.</summary>
        public ulong Handle => _deviceCap;

        /// <summary>Gets the packed `(deviceId &lt;&lt; 16) | vendorId` of the leased controller.</summary>
        public uint VendorDeviceId { get; }

        /// <summary>Gets the 16-bit PCI Vendor ID of the leased controller.</summary>
        public ushort VendorId => (ushort)(VendorDeviceId & 0xFFFFU);

        /// <summary>Gets the 16-bit PCI Device ID of the leased controller.</summary>
        public ushort DeviceId => (ushort)((VendorDeviceId >> 16) & 0xFFFFU);

        /// <summary>Gets the 24-bit PCI class/subclass/prog-if code reported by Supervisor.</summary>
        public uint ClassCode { get; }

        /// <summary>Gets the reported BAR0 byte length.</summary>
        public ulong Bar0Bytes { get; }

        /// <summary>Gets the auxiliary device descriptor word returned in `Res3` by `DirOpAcquirePciDevice`.</summary>
        public ulong ExtraInfo { get; }

        /// <summary>Gets the mapped virtual base address of BAR0, or 0 when not mapped.</summary>
        public ulong Bar0Address => _barBases[0];

        /// <summary>Leases an unclaimed PCIe device matching <paramref name="pciClass"/> and optional <paramref name="vendorDeviceFilter"/> via `SUP.DIR`.</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="pciClass">24-bit PCI class/subclass filter (such as `0x028000` for Wi-Fi or `0x078000` for comms).</param>
        /// <param name="vendorDeviceFilter">Packed `(deviceId &lt;&lt; 16) | vendorId` when <paramref name="matchVendorDevice"/> is true, or 0.</param>
        /// <param name="matchVendorDevice">True to require exact vendor/device match (`flags |= 1`).</param>
        /// <param name="device">Receives the acquired <see cref="PcieDevice"/> on success, or null.</param>
        /// <param name="extraFlags">Optional additional `DirOpAcquirePciDevice` flags.</param>
        /// <param name="arg2">Optional `arg2` filter word (such as device index).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int TryAcquire(
            ServiceSession directory,
            uint pciClass,
            uint vendorDeviceFilter,
            bool matchVendorDevice,
            out PcieDevice device,
            uint extraFlags = 0U,
            ulong arg2 = 0UL)
        {
            device = null;
            if (directory == null || !directory.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            uint flags = extraFlags | (matchVendorDevice ? 1U : 0U);
            RpcReply reply = directory.Call(
                SipServiceProtocol.DirOpAcquirePciDevice,
                flags,
                vendorDeviceFilter,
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
            device = new PcieDevice(
                devCap,
                (uint)(reply.Res0 & 0xFFFFFFFFUL),
                (uint)(reply.Res1 & 0xFFFFFFFFUL),
                reply.Res2,
                reply.Res3);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Maps PCIe BAR <paramref name="barIndex"/> into an automatically allocated Ring-3 MMIO virtual window.</summary>
        /// <param name="barIndex">PCIe BAR index (`0..5`).</param>
        /// <param name="mappedBase">Receives the mapped MMIO virtual base address.</param>
        /// <param name="windowBytes">Virtual address reservation size (defaults to at least `Bar0Bytes` or 1 MB).</param>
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
                reserve = barIndex == 0U && Bar0Bytes >= 4096UL ? Bar0Bytes : 1048576UL;
            }
            ulong va = BasaltVaAllocator.Allocate(reserve, 65536UL);
            if (va == 0UL)
            {
                return BasaltStatus.OutOfMemory;
            }
            return MapBarAt(barIndex, va, out mappedBase);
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
            if (_deviceCap == 0UL || _irqCount >= MaxIrqs)
            {
                return BasaltStatus.OutOfMemory;
            }
            BasaltStatus st = BasaltAbi.IrqBindEvent(_deviceCap, vectorIndex, out ulong handle);
            if (st == BasaltStatus.Ok && handle != 0UL)
            {
                _irqHandles[_irqCount++] = handle;
                irqHandle = handle;
            }
            return st;
        }

        /// <summary>Reads a 32-bit volatile register from BAR0 at byte offset <paramref name="offset"/>.</summary>
        /// <param name="offset">Byte offset from BAR0 base.</param>
        /// <returns>32-bit MMIO register value, or 0 if BAR0 is not mapped.</returns>
        public uint ReadBar0U32(ulong offset) => _barBases[0] != 0UL ? BasaltAbi.ReadU32(_barBases[0] + offset) : 0U;

        /// <summary>Writes a 32-bit volatile register to BAR0 at byte offset <paramref name="offset"/>.</summary>
        /// <param name="offset">Byte offset from BAR0 base.</param>
        /// <param name="value">32-bit value to write.</param>
        public void WriteBar0U32(ulong offset, uint value)
        {
            if (_barBases[0] != 0UL)
            {
                BasaltAbi.WriteU32(_barBases[0] + offset, value);
            }
        }

        /// <summary>Reads a 64-bit volatile register from BAR0 at byte offset <paramref name="offset"/>.</summary>
        /// <param name="offset">Byte offset from BAR0 base.</param>
        /// <returns>64-bit MMIO register value, or 0 if BAR0 is not mapped.</returns>
        public ulong ReadBar0U64(ulong offset) => _barBases[0] != 0UL ? BasaltAbi.ReadU64(_barBases[0] + offset) : 0UL;

        /// <summary>Writes a 64-bit volatile register to BAR0 at byte offset <paramref name="offset"/>.</summary>
        /// <param name="offset">Byte offset from BAR0 base.</param>
        /// <param name="value">64-bit value to write.</param>
        public void WriteBar0U64(ulong offset, ulong value)
        {
            if (_barBases[0] != 0UL)
            {
                BasaltAbi.WriteU64(_barBases[0] + offset, value);
            }
        }

        /// <summary>Revokes all bound IRQ event handles and releases the leased `DeviceCap` cleanly.</summary>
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
            for (int b = 0; b < MaxBars; b++)
            {
                _barBases[b] = 0UL;
            }
            if (_deviceCap != 0UL)
            {
                _ = BasaltAbi.CapRevoke(_deviceCap, 0UL);
                _deviceCap = 0UL;
            }
        }
    }
}
