using System;
using System.Runtime.InteropServices;
using Basalt.Sdk;
using Basalt.Sdk.Abi;
using Basalt.Sdk.Driver;
using Basalt.Sip.Common;

namespace Basalt.Sample.MinimalDriver
{
    /// <summary>Minimal C# Ring-3 `KindDriver` sample demonstrating `BasaltServiceHost`, `PcieDevice`, `DmaPool`, and `BlockDriverHost`.</summary>
    public sealed class RamBlockSampleBackend : IBlockDeviceBackend
    {
        /// <summary>Total simulated 512-byte blocks exposed by this sample backend (128 blocks = 64 KB).</summary>
        private const ulong TotalBlocks = 128UL;

        /// <summary>Backing in-memory block storage array.</summary>
        private readonly byte[] _storage = new byte[TotalBlocks * 512UL];

        /// <summary>Optional acquired PCIe device handle if matching hardware was leased.</summary>
        private readonly PcieDevice _device;

        /// <summary>Initializes a new sample block backend.</summary>
        /// <param name="device">Optional leased PCIe device, or null in simulated mode.</param>
        public RamBlockSampleBackend(PcieDevice device)
        {
            _device = device;
        }

        /// <summary>Returns the device block geometry.</summary>
        /// <returns>Block geometry descriptor.</returns>
        public BlockDeviceGeometry QueryGeometry()
        {
            ulong serial = _device != null ? _device.VendorDeviceId : 0x454C504D41534253UL;
            return new BlockDeviceGeometry(TotalBlocks, 512U, 16U, serial);
        }

        /// <summary>Reads logical blocks into <paramref name="destination"/>.</summary>
        /// <param name="startLba">Starting LBA.</param>
        /// <param name="blockCount">Number of 512-byte blocks.</param>
        /// <param name="destination">Target writable span.</param>
        /// <returns>RpcOk on success.</returns>
        public int ReadBlocks(ulong startLba, uint blockCount, Span<byte> destination)
        {
            int srcOff = (int)(startLba * 512UL);
            int count = (int)(blockCount * 512U);
            for (int i = 0; i < count; i++)
            {
                destination[i] = _storage[srcOff + i];
            }
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Writes logical blocks from <paramref name="source"/>.</summary>
        /// <param name="startLba">Starting LBA.</param>
        /// <param name="blockCount">Number of 512-byte blocks.</param>
        /// <param name="source">Source readable span.</param>
        /// <returns>RpcOk on success.</returns>
        public int WriteBlocks(ulong startLba, uint blockCount, ReadOnlySpan<byte> source)
        {
            int dstOff = (int)(startLba * 512UL);
            int count = (int)(blockCount * 512U);
            for (int i = 0; i < count; i++)
            {
                _storage[dstOff + i] = source[i];
            }
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Flushes volatile caches.</summary>
        /// <returns>Always RpcOk.</returns>
        public int Flush() => SipServiceProtocol.RpcOk;

        /// <summary>Idle poll hook.</summary>
        /// <param name="host">Active service host.</param>
        /// <returns>Always false.</returns>
        public bool OnPoll(BasaltServiceHost host) => false;
    }

    /// <summary>Entry point class for the minimal C# Ring-3 driver sample.</summary>
    public static class MinimalDriverProgram
    {
        /// <summary>Primary SIP entry point invoked by `SipStart`.</summary>
        /// <param name="ctrlEp">Supervisor bootstrap channel endpoint handle.</param>
        /// <param name="reserved">Unused secondary entry argument.</param>
        [UnmanagedCallersOnly(EntryPoint = "SipMain")]
        public static void Main(ulong ctrlEp, ulong reserved)
        {
            _ = reserved;
            if (!BasaltServiceHost.TryBootstrap(ctrlEp, out BasaltServiceHost host, maxClients: 4))
            {
                return;
            }

            PcieDevice device = null;
            DmaPool dmaPool = null;
            if ((host.GrantedCapabilities & PackageCapability.PciComms) != 0UL &&
                PcieDevice.TryAcquire(host.Directory, 0x078000U, 0U, matchVendorDevice: false, out device) == SipServiceProtocol.RpcOk)
            {
                if (device.MapBar(0U, out _) == BasaltStatus.Ok)
                {
                    dmaPool = new DmaPool(device);
                    _ = dmaPool.Allocate(4096UL, DmaRights.ReadWrite, out _);
                }
            }

            RamBlockSampleBackend backend = new RamBlockSampleBackend(device);
            BlockDriverHost blockHost = new BlockDriverHost(backend);
            host.Run(blockHost);

            blockHost.Dispose();
            if (dmaPool != null)
            {
                dmaPool.Dispose();
            }
            if (device != null)
            {
                device.Dispose();
            }
            host.Dispose();
        }
    }
}
