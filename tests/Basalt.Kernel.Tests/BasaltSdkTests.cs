using System;
using System.IO;
using System.Text;
using Basalt.Desktop.Sdk;
using Basalt.ImageBuilder;
using Basalt.Kernel.Capabilities;
using Basalt.Sdk;
using Basalt.Sdk.Abi;
using Basalt.Sdk.Cli;
using Basalt.Sdk.Driver;
using Basalt.Sip.Common;

namespace Basalt.Kernel.Tests
{
    /// <summary>Verifies CLR interoperability, RFC 6234 SHA-256 and RFC 4231 HMAC-SHA256 KATs, UTC ISO-8601 formatting, and Ring-0 ABI enum parity for C# `Basalt.Sdk.Abi` and `Basalt.Sdk`.</summary>
    internal static class BasaltSdkTests
    {
        /// <summary>Executes all Layer-0 ABI and Layer-1 Core SDK host verification checks.</summary>
        internal static void RunAll()
        {
            VerifyAbiStatusParity();
            VerifySha256AndHmacKats();
            VerifyConstantTimeEquals();
            VerifyUtcClockFormatting();
            VerifyVaAllocator();
            VerifyBlockAndFsDriverHosts();
            VerifyEventPortAndScalingContracts();
            VerifyDesktopAndGpuWireContracts();
            VerifyDesktopV1WireContracts();
            VerifySdk07And08Contracts();
            VerifyAuditRegressionContracts();
            VerifySdkCliScaffoldAndPack();
            Console.WriteLine("[HOST-TEST] Basalt.Sdk.Abi + Basalt.Sdk Layers 1-4 CLR/crypto/clock/driver/cli checks ok");
        }

        /// <summary>Verifies every `BasaltStatus` code in `Basalt.Sdk.Abi` matches Ring-0 `KernelStatus` numerically.</summary>
        private static void VerifyAbiStatusParity()
        {
            Assert((long)BasaltStatus.Ok == (long)KernelStatus.Ok, "Ok status mismatch");
            Assert((long)BasaltStatus.InvalidArgument == (long)KernelStatus.InvalidArgument, "InvalidArgument mismatch");
            Assert((long)BasaltStatus.InvalidHandle == (long)KernelStatus.InvalidHandle, "InvalidHandle mismatch");
            Assert((long)BasaltStatus.AccessDenied == (long)KernelStatus.AccessDenied, "AccessDenied mismatch");
            Assert((long)BasaltStatus.WxViolation == (long)KernelStatus.WxViolation, "WxViolation mismatch");
            Assert((long)BasaltStatus.OutOfMemory == (long)KernelStatus.OutOfMemory, "OutOfMemory mismatch");
            Assert((long)BasaltStatus.InvalidSyscallOrigin == (long)KernelStatus.InvalidSyscallOrigin, "InvalidSyscallOrigin mismatch");
            Assert((long)BasaltStatus.Revoked == (long)KernelStatus.Revoked, "Revoked mismatch");
            Assert((long)BasaltStatus.IommuRequired == (long)KernelStatus.IommuRequired, "IommuRequired mismatch");
            Assert((long)BasaltStatus.TimedOut == (long)KernelStatus.TimedOut, "TimedOut mismatch");
            Assert((long)BasaltStatus.PeerClosed == (long)KernelStatus.PeerClosed, "PeerClosed mismatch");
            Assert((long)BasaltStatus.Busy == (long)KernelStatus.Busy, "Busy mismatch");
            Assert((long)BasaltStatus.HardwareError == (long)KernelStatus.HardwareError, "HardwareError mismatch");
            Assert((uint)PackageCapability.PciNetwork == 256U && (uint)PackageCapability.PciComms == 512U, "PackageCapability bit mismatch");
            Assert((ulong)Basalt.Sdk.Abi.WaitMode.PortBind == (ulong)Basalt.Kernel.Capabilities.WaitMode.PortBind, "PortBind mode mismatch");
            Assert((ulong)Basalt.Sdk.Abi.WaitMode.PortUnbind == (ulong)Basalt.Kernel.Capabilities.WaitMode.PortUnbind, "PortUnbind mode mismatch");
            Assert((uint)Basalt.Sdk.Abi.PortEvents.Readable == (uint)Basalt.Kernel.Capabilities.PortEvents.Readable, "PortEvents.Readable mismatch");
            Assert((uint)Basalt.Sdk.Abi.PortEvents.PeerClosed == (uint)Basalt.Kernel.Capabilities.PortEvents.PeerClosed, "PortEvents.PeerClosed mismatch");
            Assert((uint)Basalt.Sdk.Abi.PortEvents.Irq == (uint)Basalt.Kernel.Capabilities.PortEvents.Irq, "PortEvents.Irq mismatch");
            Assert((uint)Basalt.Sdk.Abi.PortEvents.ThreadExited == (uint)Basalt.Kernel.Capabilities.PortEvents.ThreadExited, "PortEvents.ThreadExited mismatch");
            Assert((uint)Basalt.Sdk.Abi.PortEvents.HandleMoved == (uint)Basalt.Kernel.Capabilities.PortEvents.HandleMoved, "PortEvents.HandleMoved mismatch");
            Assert((uint)Basalt.Sdk.Abi.PortEvents.Revoked == (uint)Basalt.Kernel.Capabilities.PortEvents.Revoked, "PortEvents.Revoked mismatch");
            Assert(SipServiceProtocol.DirOpQueryPciDeviceBars == 15U && SipServiceProtocol.DirOpAcquireGopFramebuffer == 16U, "DirOp opcode mismatch");
            Assert(SipServiceProtocol.CallerCapPrivileged == 0x80000000UL, "CallerCapPrivileged bit mismatch");
            unsafe
            {
                Assert(sizeof(EventPortPacket) == 16, "EventPortPacket size must equal 16 bytes");
            }
        }

        /// <summary>Verifies RFC 6234 SHA-256 and RFC 4231 Test Case 2 HMAC-SHA256 known-answer vectors over plain CLR spans.</summary>
        private static void VerifySha256AndHmacKats()
        {
            byte[] abc = Encoding.ASCII.GetBytes("abc");
            byte[] digest = new byte[32];
            BasaltCrypto.Sha256(abc, digest);
            string hex = Convert.ToHexString(digest).ToLowerInvariant();
            Assert(
                hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                $"SHA-256('abc') KAT mismatch: {hex}");

            byte[] key = Encoding.ASCII.GetBytes("Jefe");
            byte[] msg = Encoding.ASCII.GetBytes("what do ya want for nothing?");
            byte[] mac = new byte[32];
            BasaltCrypto.HmacSha256(key, msg, mac);
            string macHex = Convert.ToHexString(mac).ToLowerInvariant();
            Assert(
                macHex == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                $"RFC 4231 HMAC-SHA256 TC2 mismatch: {macHex}");
        }

        /// <summary>Verifies constant-time equality over spans and slices.</summary>
        private static void VerifyConstantTimeEquals()
        {
            byte[] a = [1, 2, 3, 4, 5, 6];
            byte[] b = [1, 2, 3, 4, 5, 6];
            byte[] c = [1, 2, 3, 4, 5, 7];
            Assert(BasaltCrypto.ConstantTimeEquals(a, b), "Expected equal spans to match");
            Assert(!BasaltCrypto.ConstantTimeEquals(a, c), "Expected differing spans to fail");
            Assert(BasaltCrypto.ConstantTimeEquals(a, 1, c, 1, 4), "Expected matching sub-slices to match");
            Assert(!BasaltCrypto.ConstantTimeEquals(a, 1, c, 1, 5), "Expected differing sub-slices to fail");
        }

        /// <summary>Verifies zero-allocation ISO-8601 UTC formatting and Gregorian calendar round-trip.</summary>
        private static void VerifyUtcClockFormatting()
        {
            Assert(BasaltClock.TryCalendarToUnixSeconds(2026U, 12U, 18U, 22U, 30U, 45U, out ulong unixSec), "Calendar conversion failed");
            byte[] buf = new byte[20];
            int n = BasaltClock.FormatIso8601Utc(unixSec, buf.AsSpan());
            Assert(n == 20, "FormatIso8601Utc expected 20 bytes");
            string iso = Encoding.ASCII.GetString(buf, 0, n);
            Assert(iso == "2026-12-18T22:30:45Z", $"ISO-8601 UTC round-trip mismatch: {iso}");
        }

        /// <summary>Verifies <see cref="BasaltVaAllocator"/> alignment, coalescing, high-alignment zero-leak release, over 32 slot recycling, duplicate rejection, and overflow-safe AlignUp.</summary>
        private static void VerifyVaAllocator()
        {
            BasaltVaAllocator.ResetForHostTest();
            Assert(BasaltVaAllocator.AlignUp(0xFFFF_FFFF_FFFF_FFFFUL, 4096UL) == 0UL, "AlignUp overflow must return 0");
            Assert(BasaltVaAllocator.AlignUp(100UL, 3UL) == 0UL, "AlignUp non-power-of-two must return 0");

            ulong a = BasaltVaAllocator.Allocate(4096UL);
            ulong b = BasaltVaAllocator.Allocate(4096UL);
            ulong big = BasaltVaAllocator.Allocate(2097152UL, 2097152UL);
            ulong huge = BasaltVaAllocator.Allocate(16777216UL, 2097152UL);
            Assert(a >= BasaltVaAllocator.WindowBase && b > a, "VA allocator must advance monotonically");
            Assert((big & 0x1FFFFFUL) == 0UL && (huge & 0x1FFFFFUL) == 0UL, "VA allocator must honor 2 MB alignment");

            BasaltVaAllocator.Release(a, 4096UL);
            BasaltVaAllocator.Release(a, 4096UL);
            ulong reused = BasaltVaAllocator.Allocate(4096UL);
            Assert(reused == a, "VA allocator must recycle freed 64 KB scratch slots");
            BasaltVaAllocator.Release(big, 2097152UL);
            ulong reusedBig = BasaltVaAllocator.Allocate(2097152UL, 2097152UL);
            Assert(reusedBig == big, "VA allocator must recycle freed 2 MB intervals");

            BasaltVaAllocator.Release(reused, 4096UL);
            BasaltVaAllocator.Release(b, 4096UL);
            BasaltVaAllocator.Release(reusedBig, 2097152UL);
            BasaltVaAllocator.Release(huge, 16777216UL);
            Assert(BasaltVaAllocator.CursorForHostTest == BasaltVaAllocator.WindowBase, "Coalescing all intervals must shrink cursor back to WindowBase");

            ulong hiAlign = BasaltVaAllocator.Allocate(4096UL, 2097152UL);
            Assert((hiAlign & 0x1FFFFFUL) == 0UL, "High-alignment small allocation must honor 2 MB alignment");
            BasaltVaAllocator.Release(hiAlign, 4096UL);
            Assert(BasaltVaAllocator.CursorForHostTest == BasaltVaAllocator.WindowBase, "Releasing high-alignment small allocation must not leak cursor space");

            ulong gapBase = BasaltVaAllocator.Allocate(4096UL);
            ulong hiAfterGap = BasaltVaAllocator.Allocate(4096UL, 2097152UL);
            Assert((hiAfterGap & 0x1FFFFFUL) == 0UL && hiAfterGap > gapBase, "High-alignment allocation after gap must align to 2 MB");
            BasaltVaAllocator.Release(hiAfterGap, 4096UL);
            BasaltVaAllocator.Release(gapBase, 4096UL);
            Assert(BasaltVaAllocator.CursorForHostTest == BasaltVaAllocator.WindowBase, "Releasing high-alignment allocation and gap must shrink cursor back to WindowBase");

            ulong[] slots = new ulong[64];
            for (int i = 0; i < slots.Length; i++)
            {
                slots[i] = BasaltVaAllocator.Allocate(4096UL);
                Assert(slots[i] != 0UL, $"VA allocation {i} failed");
            }
            for (int i = 0; i < slots.Length; i += 2)
            {
                BasaltVaAllocator.Release(slots[i], 4096UL);
            }
            for (int i = 1; i < slots.Length; i += 2)
            {
                BasaltVaAllocator.Release(slots[i], 4096UL);
            }
            Assert(BasaltVaAllocator.CursorForHostTest == BasaltVaAllocator.WindowBase, "Recycling 64 out-of-order intervals must coalesce back to WindowBase");
        }

        /// <summary>Verifies scaled <see cref="BlockDriverHost"/> slots, <see cref="ServiceRequest"/> caller capability flags, and <see cref="DmaPool"/> argument validation.</summary>
        private static void VerifyEventPortAndScalingContracts()
        {
            var blkBackend = new MockBlockBackend();
            using var blkHost = new BlockDriverHost(blkBackend);
            var hiSlotReq = new ServiceRequest(
                20,
                0UL,
                0UL,
                SipServiceProtocol.BlkOpQueryGeometry,
                0U,
                99UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                PackageCapability.NetClient | PackageCapability.UiWindow,
                isPrivilegedCaller: true);
            Assert(hiSlotReq.CallerCapabilities == (PackageCapability.NetClient | PackageCapability.UiWindow), "ServiceRequest CallerCapabilities mismatch");
            Assert(hiSlotReq.IsPrivilegedCaller, "ServiceRequest IsPrivilegedCaller mismatch");
            Assert(blkHost.HandleRequest(hiSlotReq).IsOk, "BlockDriverHost must scale past legacy 8-slot cap");
            blkHost.OnClientDisconnected(20);

            var defaultCapReq = new ServiceRequest(0, 0UL, 0UL, 0U, 0U, 1UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL);
            Assert(defaultCapReq.CallerCapabilities == PackageCapability.None && !defaultCapReq.IsPrivilegedCaller, "Default ServiceRequest must not carry caller caps");

            using var nullPool = new DmaPool(null);
            Assert(nullPool.Allocate(4096UL, Basalt.Sdk.Abi.DmaRights.ReadWrite, out _) == BasaltStatus.InvalidArgument, "DmaPool.Allocate with null device must fail InvalidArgument");
            Assert(nullPool.Allocate(4096UL, Basalt.Sdk.Abi.DmaRights.ReadWrite, out _, iovaAlignment: 3000UL) == BasaltStatus.InvalidArgument, "DmaPool.Allocate with bad alignment must fail InvalidArgument");
            Assert(nullPool.BindExternal(1UL, 4096UL, Basalt.Sdk.Abi.DmaRights.ReadWrite, out _) == BasaltStatus.InvalidArgument, "DmaPool.BindExternal with null device must fail InvalidArgument");
            Assert(DmaBuffer.AllocateAndBind(null, 4096UL, 0x10000UL, Basalt.Sdk.Abi.DmaRights.ReadWrite, out _) == BasaltStatus.InvalidArgument, "DmaBuffer.AllocateAndBind with null device must fail InvalidArgument");
            Assert(EventPort.CreateAt(0UL, out _) == BasaltStatus.InvalidArgument, "EventPort.CreateAt(0) must fail InvalidArgument");
            Assert(EventPort.CreateAt(0x1000UL, out _, capacityPow2: 3U) == BasaltStatus.InvalidArgument, "EventPort.CreateAt bad capacity must fail InvalidArgument");
        }

        /// <summary>Verifies <see cref="BlockDriverHost"/> and <see cref="FsDriverHost"/> RPC dispatch over mock CLR backends.</summary>
        private static void VerifyBlockAndFsDriverHosts()
        {
            var blkBackend = new MockBlockBackend();
            using var blkHost = new BlockDriverHost(blkBackend);
            var geomReq = new ServiceRequest(0, 0UL, 0UL, SipServiceProtocol.BlkOpQueryGeometry, 0U, 1UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL);
            RpcReply geomReply = blkHost.HandleRequest(geomReq);
            Assert(geomReply.IsOk && geomReply.Res0 == 1024UL && geomReply.Res1 == 512UL && geomReply.Res3 == 0x545345544B4C42UL, "BlockDriverHost geometry mismatch");

            var flushReq = new ServiceRequest(0, 0UL, 0UL, SipServiceProtocol.BlkOpFlush, 0U, 2UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL);
            Assert(blkHost.HandleRequest(flushReq).IsOk && blkBackend.FlushCount == 1, "BlockDriverHost flush dispatch failed");

            var fsBackend = new MockFsBackend();
            var fsHost = new FsDriverHost(fsBackend);
            var volReq = new ServiceRequest(0, 0UL, 0UL, SipServiceProtocol.FsOpStatVolume, 0U, 3UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL);
            RpcReply volReply = fsHost.HandleRequest(volReq);
            Assert(volReply.IsOk && volReply.Res0 == 512UL && volReply.Res3 == 7UL, "FsDriverHost StatVolume mismatch");

            ulong inlineName = (ulong)'d' | ((ulong)'a' << 8) | ((ulong)'t' << 16) | ((ulong)'a' << 24);
            var mkdirReq = new ServiceRequest(0, 0UL, 0UL, SipServiceProtocol.FsOpMkdir, 0U, 4UL, 1UL, 0UL, 0UL, 0UL, inlineName, 0UL);
            RpcReply mkdirReply = fsHost.HandleRequest(mkdirReq);
            Assert(mkdirReply.IsOk && mkdirReply.Res0 == 42UL && fsBackend.LastName == "data", "FsDriverHost inline-name Mkdir dispatch failed");
        }

        /// <summary>Minimal mock block backend verifying <see cref="BlockDriverHost"/> RPC wiring.</summary>
        private sealed class MockBlockBackend : IBlockDeviceBackend
        {
            /// <summary>Initializes a new mock block backend.</summary>
            internal MockBlockBackend()
            {
            }

            /// <summary>Gets cumulative flush invocation count.</summary>
            internal int FlushCount { get; private set; }

            /// <summary>Returns mock 1024-sector geometry.</summary>
            /// <returns>Mock geometry descriptor.</returns>
            public BlockDeviceGeometry QueryGeometry() => new BlockDeviceGeometry(1024UL, 512U, 16U, 0x545345544B4C42UL);

            /// <summary>Mock read handler.</summary>
            /// <param name="startLba">Starting LBA.</param>
            /// <param name="blockCount">Block count.</param>
            /// <param name="destination">Destination buffer.</param>
            /// <returns>RpcOk.</returns>
            public int ReadBlocks(ulong startLba, uint blockCount, Span<byte> destination) => SipServiceProtocol.RpcOk;

            /// <summary>Mock write handler.</summary>
            /// <param name="startLba">Starting LBA.</param>
            /// <param name="blockCount">Block count.</param>
            /// <param name="source">Source buffer.</param>
            /// <returns>RpcOk.</returns>
            public int WriteBlocks(ulong startLba, uint blockCount, ReadOnlySpan<byte> source) => SipServiceProtocol.RpcOk;

            /// <summary>Increments flush counter and returns RpcOk.</summary>
            /// <returns>RpcOk.</returns>
            public int Flush()
            {
                FlushCount++;
                return SipServiceProtocol.RpcOk;
            }

            /// <summary>Idle poll callback.</summary>
            /// <param name="host">Service host.</param>
            /// <returns>False.</returns>
            public bool OnPoll(BasaltServiceHost host) => false;
        }

        /// <summary>Minimal mock filesystem backend verifying <see cref="FsDriverHost"/> RPC wiring.</summary>
        private sealed class MockFsBackend : IFilesystemBackend
        {
            /// <summary>Initializes a new mock filesystem backend.</summary>
            internal MockFsBackend()
            {
            }

            /// <summary>Gets the most recent UTF-8 entry name passed by <see cref="FsDriverHost"/>.</summary>
            internal string LastName { get; private set; }

            /// <summary>Returns mock volume info.</summary>
            /// <returns>Mock volume metrics.</returns>
            public FilesystemVolumeInfo StatVolume() => new FilesystemVolumeInfo(512UL, 16UL, 5UL, 7UL);

            /// <summary>Mock path lookup.</summary>
            /// <param name="baseInode">Base inode.</param>
            /// <param name="utf8Path">UTF-8 path.</param>
            /// <param name="stat">Output stat.</param>
            /// <returns>RpcErrNotFound.</returns>
            public int LookupPath(uint baseInode, ReadOnlySpan<byte> utf8Path, out BasaltFsStat stat)
            {
                stat = new BasaltFsStat(11U, 2U, 44UL, 0UL, 33U);
                return SipServiceProtocol.RpcOk;
            }

            /// <summary>Mock inode stat.</summary>
            /// <param name="inode">Inode identifier.</param>
            /// <param name="stat">Output stat.</param>
            /// <returns>RpcErrNotFound.</returns>
            public int StatEntry(uint inode, out BasaltFsStat stat)
            {
                stat = default;
                return SipServiceProtocol.RpcErrNotFound;
            }

            /// <summary>Mock read range.</summary>
            /// <param name="inode">File inode.</param>
            /// <param name="offset">Byte offset.</param>
            /// <param name="destination">Destination span.</param>
            /// <param name="bytesRead">Bytes read.</param>
            /// <returns>RpcOk.</returns>
            public int ReadRange(uint inode, ulong offset, Span<byte> destination, out int bytesRead)
            {
                bytesRead = 0;
                return SipServiceProtocol.RpcOk;
            }

            /// <summary>Mock file write.</summary>
            /// <param name="parentInode">Parent inode.</param>
            /// <param name="utf8Name">File name.</param>
            /// <param name="data">Payload bytes.</param>
            /// <param name="createdInode">Created inode.</param>
            /// <returns>RpcErrDenied.</returns>
            public int WriteFile(uint parentInode, ReadOnlySpan<byte> utf8Name, ReadOnlySpan<byte> data, out uint createdInode)
            {
                createdInode = 0U;
                return SipServiceProtocol.RpcErrDenied;
            }

            /// <summary>Records decoded name and returns mock inode 42.</summary>
            /// <param name="parentInode">Parent inode.</param>
            /// <param name="utf8Name">Directory name.</param>
            /// <param name="createdInode">Created inode.</param>
            /// <returns>RpcOk.</returns>
            public int Mkdir(uint parentInode, ReadOnlySpan<byte> utf8Name, out uint createdInode)
            {
                LastName = Encoding.UTF8.GetString(utf8Name);
                createdInode = 42U;
                return SipServiceProtocol.RpcOk;
            }

            /// <summary>Mock unlink.</summary>
            /// <param name="parentInode">Parent inode.</param>
            /// <param name="utf8Name">File name.</param>
            /// <returns>RpcOk.</returns>
            public int Unlink(uint parentInode, ReadOnlySpan<byte> utf8Name) => SipServiceProtocol.RpcOk;

            /// <summary>Mock rmdir.</summary>
            /// <param name="parentInode">Parent inode.</param>
            /// <param name="utf8Name">Directory name.</param>
            /// <returns>RpcOk.</returns>
            public int Rmdir(uint parentInode, ReadOnlySpan<byte> utf8Name) => SipServiceProtocol.RpcOk;

            /// <summary>Mock directory listing.</summary>
            /// <param name="dirInode">Directory inode.</param>
            /// <param name="cursor">Pagination cursor.</param>
            /// <param name="outputBuffer">Output buffer.</param>
            /// <param name="entryCount">Entry count.</param>
            /// <param name="nextCursor">Next cursor.</param>
            /// <returns>RpcOk.</returns>
            public int ListDirUtf8(uint dirInode, ulong cursor, Span<byte> outputBuffer, out uint entryCount, out ulong nextCursor)
            {
                entryCount = 0U;
                nextCursor = 0UL;
                return SipServiceProtocol.RpcOk;
            }

            /// <summary>Mock sync.</summary>
            /// <returns>RpcOk.</returns>
            public int Sync() => SipServiceProtocol.RpcOk;
        }

        /// <summary>Verifies `Basalt.Desktop.Sdk` wire packing, swapchain layout/rights, overflow clamping, and RPC reply decoding for `UI.COMP` and `GPU.VK`.</summary>
        private static void VerifyDesktopAndGpuWireContracts()
        {
            Assert((BasaltDesktopWire.SwapchainGrantRights & CapRights.Grant) == CapRights.Grant, "Swapchain grant rights must include CapRights.Grant for GPU.VK re-grant");
            Assert((BasaltDesktopWire.SwapchainGrantRights & (CapRights.Read | CapRights.Map | CapRights.Transfer)) == (CapRights.Read | CapRights.Map | CapRights.Transfer), "Swapchain grant rights missing Read/Map/Transfer");

            Assert(BasaltDesktopWire.TryComputeSwapchainLayout(300U, 200U, out uint s1, out ulong b1), "300x200 layout must succeed");
            Assert(s1 == 1200U && (b1 & 4095UL) == 0UL && b1 == 241664UL, $"300x200 layout mismatch: stride={s1} bytes={b1}");

            Assert(BasaltDesktopWire.TryComputeSwapchainLayout(4096U, 2160U, out uint s4k, out ulong b4k), "4096x2160 4K layout must succeed");
            Assert(s4k == 16384U && b4k == 35389440UL && (b4k & 4095UL) == 0UL, "4K swapchain layout mismatch");

            Assert(!BasaltDesktopWire.TryComputeSwapchainLayout(0U, 100U, out _, out _), "Zero width must fail");
            Assert(!BasaltDesktopWire.TryComputeSwapchainLayout(4097U, 100U, out _, out _), "Over-4K width must fail");
            Assert(!BasaltDesktopWire.TryComputeSwapchainLayout(100U, 2161U, out _, out _), "Over-2160 height must fail");

            Assert(BasaltDesktopWire.TryClampRect(640U, 480U, 10U, 20U, uint.MaxValue, uint.MaxValue, out uint ex, out uint ey), "Large width/height must clamp instead of wrapping");
            Assert(ex == 640U && ey == 480U, $"Overflow clamp mismatch: ex={ex} ey={ey}");
            Assert(!BasaltDesktopWire.TryClampRect(640U, 480U, 640U, 0U, 10U, 10U, out _, out _), "Out-of-bounds rect must return false");

            BasaltDesktopWire.PackTitleAscii("BASALT.CONSOLE.123", out ulong t0, out ulong t1);
            Assert((byte)(t0 & 0xFFUL) == (byte)'B' && (byte)((t0 >> 56) & 0xFFUL) == (byte)'C', "Title chunk 0 mismatch");
            Assert((byte)(t1 & 0xFFUL) == (byte)'O' && (byte)((t1 >> 56) & 0xFFUL) == (byte)'1', "Title chunk 1 truncation mismatch");

            ulong packed = VulkanCapsuleProtocol.PackU32Pair(123U, 456U);
            Assert(VulkanCapsuleProtocol.UnpackLowU32(packed) == 123U && VulkanCapsuleProtocol.UnpackHighU32(packed) == 456U, "PackU32Pair round-trip mismatch");

            var statsReply = new RpcReply(0, 3UL, 42UL, 0xCAFEBABE12345678UL, (5UL << 32) | VulkanCapsuleProtocol.GpuBackendVirtioVtd);
            BasaltDesktopStats stats = BasaltDesktopStats.FromRpcReply(statsReply);
            Assert(stats.ActiveWindows == 3U && stats.CompositedFrames == 42UL && stats.LastFrameHash == 0xCAFEBABE12345678UL, "DesktopStats primary fields mismatch");
            Assert(stats.GpuReconnects == 5UL && stats.GpuBackendKind == VulkanCapsuleProtocol.GpuBackendVirtioVtd, "DesktopStats Res3 unpacking mismatch");

            var geomReply = new RpcReply(0, VulkanCapsuleProtocol.PackU32Pair(2560U, 1440U), 2UL, VulkanCapsuleProtocol.PackU32Pair(512U, 300U), 7UL);
            BasaltDesktopGeometry geom = BasaltDesktopGeometry.FromRpcReply(geomReply);
            Assert(geom.Width == 2560U && geom.Height == 1440U && geom.UiScale == 2U && geom.CursorX == 512U && geom.CursorY == 300U && geom.FocusedWindowId == 7U, "DesktopGeometry unpacking mismatch");

            var evReply = new RpcReply(
                0,
                VulkanCapsuleProtocol.PackU32Pair(VulkanCapsuleProtocol.CompEventKeyDown, 4U),
                VulkanCapsuleProtocol.PackU32Pair(65U, InputNetworkProtocol.ModCtrl),
                VulkanCapsuleProtocol.PackU32Pair(65U, 0U),
                99999UL);
            BasaltWindowEvent ev = BasaltWindowEvent.FromRpcReply(evReply);
            Assert(ev.HasEvent && ev.WindowId == 4U && ev.Kind == VulkanCapsuleProtocol.CompEventKeyDown && ev.KeyCode == 65U && ev.KeyModifiers == InputNetworkProtocol.ModCtrl && ev.UnicodeChar == 65U && ev.TimestampTsc == 99999UL, "WindowEvent unpacking mismatch");

            var virtioReply = new RpcReply(
                0,
                (0x1050UL << 16) | 0x1AF4UL,
                (3UL << 32) | VulkanCapsuleProtocol.GpuBackendVirtioVtd,
                VulkanCapsuleProtocol.PackU32Pair(1920U, 1080U),
                (9UL << 32) | 400UL);
            BasaltGpuDeviceInfo virtioInfo = BasaltGpuDeviceInfo.FromRpcReply(virtioReply);
            Assert(virtioInfo.VendorId == 0x1AF4 && virtioInfo.DeviceId == 0x1050 && virtioInfo.BackendKind == VulkanCapsuleProtocol.GpuBackendVirtioVtd && virtioInfo.NegotiatedFeatures == 3U && virtioInfo.DisplayWidth == 1920U && virtioInfo.DisplayHeight == 1080U && virtioInfo.DmaCommandCount == 400UL && virtioInfo.MsixInterruptCount == 9U, "GpuDeviceInfo VirtIO unpacking mismatch");

            var vendorReply = new RpcReply(
                0,
                (0x5159UL << 16) | 0x1002UL,
                VulkanCapsuleProtocol.GpuBackendVendorPcie,
                VulkanCapsuleProtocol.PackU32Pair(1024U, 768U),
                0x000000010000002AUL);
            BasaltGpuDeviceInfo vendorInfo = BasaltGpuDeviceInfo.FromRpcReply(vendorReply);
            Assert(vendorInfo.VendorId == 0x1002 && vendorInfo.DeviceId == 0x5159 && vendorInfo.BackendKind == VulkanCapsuleProtocol.GpuBackendVendorPcie && vendorInfo.DmaCommandCount == 0x000000010000002AUL && vendorInfo.MsixInterruptCount == 0U, "GpuDeviceInfo VendorPCIe unpacking mismatch");

            VerifyPhase2UiPrimitivesAndCanvas();
        }

        /// <summary>Verifies Phase 2 GPU/compositor protocol constants and `BasaltDesktopCanvas` SDF rounded-rect, gradient, and AA text rasterization.</summary>
        private static void VerifyPhase2UiPrimitivesAndCanvas()
        {
            Assert(VulkanCapsuleProtocol.VkFormatR8Unorm == 9U, "VkFormatR8Unorm must equal VkFormat R8_UNORM (9)");
            Assert(VulkanCapsuleProtocol.VkBlendPremultiplied == 2U, "VkBlendPremultiplied constant mismatch");
            Assert(VulkanCapsuleProtocol.VkCmdSetScissor == 8U && VulkanCapsuleProtocol.VkCmdBlitAlphaMask == 12U, "Phase 2 GPU command opcode range mismatch");
            Assert(VulkanCapsuleProtocol.CompOpSetWindowTitle == 18U && VulkanCapsuleProtocol.CompOpSetTheme == 19U, "Phase 2 compositor opcode range mismatch");
            Assert(VulkanCapsuleProtocol.CompThemeSlateDark == 0U && VulkanCapsuleProtocol.CompThemeGraphiteLight == 2U, "Phase 2 theme preset range mismatch");

            const uint bg = 0xFF000000U;
            const uint fill = 0xFF204080U;
            const uint border = 0xFFFFFFFFU;
            var pixels = new uint[32 * 32];
            for (int i = 0; i < pixels.Length; i++)
            {
                pixels[i] = bg;
            }
            BasaltDesktopCanvas.FillRoundedRect(pixels, 32U, 32U, 0, 0, 32U, 32U, 8U, 2U, fill, border);
            Assert(pixels[0] == bg, "Rounded rect outer corner (0,0) must stay untouched background");
            Assert(pixels[(16 * 32) + 16] == fill, "Rounded rect interior center must equal fill color");
            Assert(pixels[(16 * 32) + 0] == border, "Rounded rect left border midpoint must equal border color");
            Assert(pixels[(2 * 32) + 2] != bg && pixels[(2 * 32) + 2] != fill, "Rounded rect corner arc must produce border or AA coverage");

            var grad = new uint[16 * 16];
            for (int i = 0; i < grad.Length; i++)
            {
                grad[i] = bg;
            }
            BasaltDesktopCanvas.FillLinearGradientRect(grad, 16U, 16U, 0, 0, 16U, 16U, 0xFF000000U, 0xFFFFFFFFU, horizontal: false);
            Assert(grad[0] == 0xFF000000U, "Vertical gradient top row must equal start color");
            Assert(grad[(15 * 16) + 8] == 0xFFFFFFFFU, "Vertical gradient bottom row must equal end color");
            uint midR = (grad[(8 * 16) + 8] >> 16) & 0xFFU;
            Assert(midR >= 120U && midR <= 150U, $"Vertical gradient midpoint red out of range: {midR}");

            BasaltDesktopCanvas.FillLinearGradientRect(grad, 16U, 16U, 0, 0, 16U, 16U, 0xFF102030U, 0xFF90A0B0U, horizontal: true);
            Assert(grad[0] == 0xFF102030U && grad[15] == 0xFF90A0B0U, "Horizontal gradient endpoints mismatch");

            var textBuf = new uint[32 * 24];
            for (int i = 0; i < textBuf.Length; i++)
            {
                textBuf[i] = bg;
            }
            BasaltDesktopCanvas.DrawTextAa(textBuf, 32U, 24U, 2, 2, "AX", 0xFFFFFFFFU, scale: 2U);
            int fullPixels = 0;
            int aaPixels = 0;
            for (int i = 0; i < textBuf.Length; i++)
            {
                uint r = (textBuf[i] >> 16) & 0xFFU;
                if (r >= 220U)
                {
                    fullPixels++;
                }
                else if (r > 20U)
                {
                    aaPixels++;
                }
            }
            Assert(fullPixels > 20, $"AA text must emit foreground stroke pixels (got {fullPixels})");
            Assert(aaPixels > 0, "AA text on diagonal glyphs AX must emit intermediate anti-aliased pixels");

            uint[] byteBufCanvas = new uint[32 * 24];
            for (int i = 0; i < byteBufCanvas.Length; i++)
            {
                byteBufCanvas[i] = bg;
            }
            byte[] asciiBytes = [(byte)'A', (byte)'X'];
            BasaltDesktopCanvas.DrawTextAa(byteBufCanvas, 32U, 24U, 2, 2, asciiBytes, 0, 2, 0xFFFFFFFFU, scale: 2U);
            for (int i = 0; i < textBuf.Length; i++)
            {
                Assert(byteBufCanvas[i] == textBuf[i], $"Byte-slice DrawTextAa pixel {i} mismatch");
            }

            BasaltDesktopWire.PackTitleAscii("SAMPLE.GUI", out ulong wt0, out ulong wt1);
            var winInfo = new BasaltWindowInfo(3U, 80U, 90U, 360U, 220U, 10U, 0U, true, wt0, wt1);
            byte[] decodedTitle = new byte[16];
            int decodedLen = winInfo.CopyTitleAscii(decodedTitle, 0, 16);
            Assert(decodedLen == 10 && decodedTitle[0] == (byte)'S' && decodedTitle[9] == (byte)'I', "BasaltWindowInfo.CopyTitleAscii mismatch");
            Assert(!winInfo.IsChromeless && winInfo.IsFocused && winInfo.WindowId == 3U, "BasaltWindowInfo fields mismatch");

            Assert(RpcReply.Deferred.IsDeferred && !RpcReply.Deferred.IsOk, "RpcReply.Deferred sentinel mismatch");
            Assert(!new RpcReply(0, 0UL, 0UL, 0UL, 0UL).IsDeferred, "RpcOk reply must not be deferred");
            Assert(
                VulkanCapsuleProtocol.VkOpSignalTimeline == 10U &&
                VulkanCapsuleProtocol.VkOpWaitTimeline == 11U &&
                VulkanCapsuleProtocol.VkOpImportTimelineSemaphore == 12U,
                "Phase 4B timeline opcode range mismatch");
            Assert(
                VulkanCapsuleProtocol.VkCmdBlitImageScaled == 13U &&
                VulkanCapsuleProtocol.VkCmdDrawLine == 14U &&
                VulkanCapsuleProtocol.VkCmdPushScissor == 15U &&
                VulkanCapsuleProtocol.VkCmdPopScissor == 16U,
                "Phase 4B GPU command opcode range mismatch");
            Assert(
                VulkanCapsuleProtocol.VkFilterNearest == 0U &&
                VulkanCapsuleProtocol.VkFilterBilinear == 1U,
                "Phase 4B filter constant mismatch");
            Assert(
                VulkanCapsuleProtocol.VkOpQueryDisplayInfo == 13U &&
                VulkanCapsuleProtocol.VkOpWaitVSync == 14U &&
                VulkanCapsuleProtocol.CompOpQueryDisplayInfo == 20U,
                "Phase 4D display/vsync opcode mismatch");
            var dispReply = new RpcReply(
                0,
                VulkanCapsuleProtocol.PackU32Pair(2560U, 1440U),
                VulkanCapsuleProtocol.PackU32Pair((2U << 16) | 2U, 120000U),
                42UL,
                987654UL);
            BasaltDisplayInfo disp = BasaltDisplayInfo.FromRpcReply(dispReply);
            Assert(
                disp.Width == 2560U &&
                disp.Height == 1440U &&
                disp.DisplayCount == 2 &&
                disp.UiScale == 2 &&
                disp.RefreshMilliHz == 120000U &&
                disp.VSyncSequence == 42UL &&
                disp.LastPresentTsc == 987654UL,
                "BasaltDisplayInfo unpacking mismatch");
        }

        /// <summary>Verifies `basalt-sdk` template scaffolding, `basalt.pkg.json` validation, hybrid keygen, and deterministic `.bpkg` v2 packing and re-signing.</summary>
        private static void VerifySdkCliScaffoldAndPack()
        {
            string tempRoot = Path.Combine(Path.GetTempPath(), "basalt-sdk-cli-test-" + Guid.NewGuid().ToString("N"));
            try
            {
                string appDir = Path.Combine(tempRoot, "app");
                string bundleDir = Path.Combine(tempRoot, "bundle");
                TemplateScaffolder.Scaffold("app", appDir, "acme.cli-test", "cs", tempRoot);
                TemplateScaffolder.Scaffold("bundle", bundleDir, "acme.cli-bundle", "gs", tempRoot);

                PackageManifestConfig appCfg = PackageManifestConfig.Load(Path.Combine(appDir, "basalt.pkg.json"));
                Assert(appCfg.Id == "acme.cli-test" && appCfg.Kind == "app" && appCfg.Profile == "zero-gc", "Scaffolded app basalt.pkg.json mismatch");

                PackageManifestConfig bundleCfg = PackageManifestConfig.Load(Path.Combine(bundleDir, "basalt.pkg.json"));
                Assert(bundleCfg.Id == "acme.cli-bundle" && bundleCfg.Kind == "bundle" && bundleCfg.Components.Count == 1, "Scaffolded bundle basalt.pkg.json mismatch");

                string fsAppDir = Path.Combine(tempRoot, "fsapp");
                TemplateScaffolder.Scaffold("app", fsAppDir, "acme.fs-demo", "fs", tempRoot);
                PackageManifestConfig fsCfg = PackageManifestConfig.Load(Path.Combine(fsAppDir, "basalt.pkg.json"));
                Assert(fsCfg.Id == "acme.fs-demo" && fsCfg.Kind == "app" && fsCfg.Profile == "full-bcl", "Scaffolded F# app must default to full-bcl");
                Assert(File.Exists(Path.Combine(fsAppDir, "Program.fs")) && File.Exists(Path.Combine(fsAppDir, "Acme.FsDemo.fsproj")), "Scaffolded F# project files missing");

                string csBclDir = Path.Combine(tempRoot, "csbcl");
                TemplateScaffolder.Scaffold("app", csBclDir, "acme.cs-bcl", "cs", tempRoot, "full-bcl");
                PackageManifestConfig csBclCfg = PackageManifestConfig.Load(Path.Combine(csBclDir, "basalt.pkg.json"));
                Assert(csBclCfg.Profile == "full-bcl" && File.ReadAllText(Path.Combine(csBclDir, "Program.cs")).Contains("TryAttachCurrent", StringComparison.Ordinal), "Scaffolded Full-BCL C# app mismatch");

                bool rejectedZeroGcFs = false;
                try
                {
                    TemplateScaffolder.Scaffold("app", Path.Combine(tempRoot, "badfs"), "acme.bad-fs", "fs", tempRoot, "zero-gc");
                }
                catch (InvalidOperationException)
                {
                    rejectedZeroGcFs = true;
                }
                Assert(rejectedZeroGcFs, "F# scaffold with zero-gc profile must fail");

                string stageDir = Path.Combine(tempRoot, "stage");
                string x64Dir = Path.Combine(stageDir, "bin", "x64");
                Directory.CreateDirectory(x64Dir);
                byte[] stubPe = new byte[512];
                stubPe[0] = (byte)'M';
                stubPe[1] = (byte)'Z';
                stubPe[0x40] = (byte)'P';
                stubPe[0x41] = (byte)'E';
                File.WriteAllBytes(Path.Combine(x64Dir, appCfg.OutputExe), stubPe);

                string keyPath = Path.Combine(tempRoot, "pub.key");
                ulong fp1 = BundlePackerAndRunner.GenerateKeyFile(keyPath, "Basalt-Test-Cli-Key");
                ulong fp2 = BundlePackerAndRunner.GenerateKeyFile(keyPath, "Basalt-Test-Cli-Key");
                Assert(fp1 != 0UL && fp1 == fp2, "Deterministic CLI keygen fingerprint mismatch");

                string bpkg1 = Path.Combine(tempRoot, "out1.bpkg");
                string bpkg2 = Path.Combine(tempRoot, "out2.bpkg");
                int len1 = BundlePackerAndRunner.PackBundle(appDir, appCfg, stageDir, bpkg1, keyPath);
                int len2 = BundlePackerAndRunner.PackBundle(appDir, appCfg, stageDir, bpkg2, keyPath);
                Assert(len1 > 15000 && len1 == len2, "CLI pack length mismatch");
                Assert(File.ReadAllBytes(bpkg1).AsSpan().SequenceEqual(File.ReadAllBytes(bpkg2)), "CLI pack must be deterministic");

                string resigned = Path.Combine(tempRoot, "resigned.bpkg");
                int len3 = BundlePackerAndRunner.ResignBundle(bpkg1, resigned, keyPath);
                Assert(len3 == len1 && File.ReadAllBytes(bpkg1).AsSpan().SequenceEqual(File.ReadAllBytes(resigned)), "CLI resign must match original deterministic bundle");
            }
            finally
            {
                if (Directory.Exists(tempRoot))
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
            }
        }

        /// <summary>Verifies Desktop GUI v1 protocol constants, packed metadata round-trips, and extended 64-byte `BasaltWindowInfo` decoding.</summary>
        private static void VerifyDesktopV1WireContracts()
        {
            Assert(InputNetworkProtocol.ModSuper == 8U, "ModSuper bit mismatch");
            Assert(InputNetworkProtocol.KeyF1 == 0x10AU && InputNetworkProtocol.KeyF12 == 0x115U, "KeyF1..F12 mismatch");
            Assert(InputNetworkProtocol.KeySuper == 0x116U && InputNetworkProtocol.KeyAlt == 0x117U, "KeySuper/KeyAlt mismatch");
            Assert(VulkanCapsuleProtocol.ShellOpVerifyDesktopV1 == 4U, "ShellOpVerifyDesktopV1 mismatch");
            Assert(VulkanCapsuleProtocol.CompOpSetWindowState == 21U && VulkanCapsuleProtocol.CompOpSimulateDisplayTopology == 29U, "CompOp v1 range mismatch");

            uint metaFlags = VulkanCapsuleProtocol.WindowMetaFlagAttention |
                VulkanCapsuleProtocol.WindowMetaFlagAlwaysOnTop |
                VulkanCapsuleProtocol.WindowMetaFlagMinimized |
                VulkanCapsuleProtocol.WindowMetaFlagDisplaced;
            uint packed = VulkanCapsuleProtocol.PackWindowMeta(
                VulkanCapsuleProtocol.WindowStateSnapTopRight,
                5U,
                9U,
                42U,
                metaFlags);
            Assert(VulkanCapsuleProtocol.UnpackWindowState(packed) == VulkanCapsuleProtocol.WindowStateSnapTopRight, "UnpackWindowState mismatch");
            Assert(VulkanCapsuleProtocol.UnpackWindowWorkspace(packed) == 5U, "UnpackWindowWorkspace mismatch");
            Assert(VulkanCapsuleProtocol.UnpackWindowPin(packed) == 9U, "UnpackWindowPin mismatch");
            Assert(VulkanCapsuleProtocol.UnpackWindowParent(packed) == 42U, "UnpackWindowParent mismatch");
            Assert(VulkanCapsuleProtocol.UnpackWindowMetaFlags(packed) == metaFlags, "UnpackWindowMetaFlags mismatch");

            var info = new BasaltWindowInfo(
                7U,
                120U,
                80U,
                640U,
                480U,
                12U,
                VulkanCapsuleProtocol.WindowFlagAlwaysOnTop | VulkanCapsuleProtocol.WindowFlagSharedTitleBar,
                true,
                0x000000004E49414DUL,
                0UL,
                packed,
                77U,
                0xCAFEBABEDEADBEEFUL);
            Assert(info.WindowId == 7U && info.IsFocused, "BasaltWindowInfo identity mismatch");
            Assert(info.WindowState == VulkanCapsuleProtocol.WindowStateSnapTopRight, "BasaltWindowInfo state mismatch");
            Assert(info.WorkspaceId == 5U && info.PinNumber == 9U && info.ParentWindowId == 42U, "BasaltWindowInfo workspace/pin/parent mismatch");
            Assert(info.NeedsAttention && info.IsAlwaysOnTop && info.IsMinimized && info.IsDisplaced, "BasaltWindowInfo meta flags mismatch");
            Assert(info.MruSeq == 77U && info.AppGroupTag == 0xCAFEBABEDEADBEEFUL, "BasaltWindowInfo mru/group mismatch");
        }

        /// <summary>Verifies SDK-07 HID release/wheel encoding and SDK-08 capability, directory opcode, and UTC bootstrap contracts.</summary>
        private static void VerifySdk07And08Contracts()
        {
            Assert(InputNetworkProtocol.ModRelease == 0x8000U, "ModRelease bit mismatch");
            uint pressedKey = (InputNetworkProtocol.ModSuper << 16) | InputNetworkProtocol.KeySuper;
            uint releasedKey = ((InputNetworkProtocol.ModSuper | InputNetworkProtocol.ModRelease) << 16) | InputNetworkProtocol.KeySuper;
            Assert(!InputNetworkProtocol.IsHidKeyRelease(pressedKey), "Pressed key must not report release");
            Assert(InputNetworkProtocol.IsHidKeyRelease(releasedKey), "Released key must report release");

            ulong wheelBits = InputNetworkProtocol.PackHidWheelBits(-12, 120);
            Assert(InputNetworkProtocol.UnpackHidWheelX(wheelBits) == -12, "UnpackHidWheelX negative mismatch");
            Assert(InputNetworkProtocol.UnpackHidWheelY(wheelBits) == 120, "UnpackHidWheelY positive mismatch");
            ulong wheelNeg = InputNetworkProtocol.PackHidWheelBits(200, -40000);
            Assert(InputNetworkProtocol.UnpackHidWheelX(wheelNeg) == 127, "UnpackHidWheelX clamp max mismatch");
            Assert(InputNetworkProtocol.UnpackHidWheelY(wheelNeg) == -32767, "UnpackHidWheelY clamp min mismatch");

            Assert((uint)PackageCapability.SysShell == 1024U, "PackageCapability.SysShell mismatch");
            Assert(SipServiceProtocol.DirOpPkgList == 7U && SipServiceProtocol.DirOpPkgRunApp == 14U, "DirOpPkg* mismatch");
            Assert(SipServiceProtocol.DirFlagRunAppDetached == 1U, "DirFlagRunAppDetached mismatch");
            Assert(SipServiceProtocol.SysCtrlQueryUtcClock == 8UL, "SysCtrlQueryUtcClock mismatch");
            Assert(SipServiceProtocol.RpcErrBusy == -28, "RpcErrBusy mismatch");
            Assert(InputNetworkProtocol.ServiceTagSvcWifi == 0x494649572E435653UL, "ServiceTagSvcWifi mismatch");
            Assert(VulkanCapsuleProtocol.CompOpSetPointerCapture == 30U && VulkanCapsuleProtocol.CompOpPingClient == 31U && VulkanCapsuleProtocol.CompOpSetBrightness == 32U, "CompOp session/recovery mismatch");
            Assert(VulkanCapsuleProtocol.CompEventPointerRelative == 15U && VulkanCapsuleProtocol.CompEventCaptureChanged == 16U && VulkanCapsuleProtocol.CompEventPing == 17U, "CompEvent session/recovery mismatch");
            var relEv = new BasaltWindowEvent(2U, VulkanCapsuleProtocol.CompEventPointerRelative, unchecked((uint)-5), 12U, 1U, 0U, 123UL);
            Assert(relEv.DeltaX == -5 && relEv.DeltaY == 12, "BasaltWindowEvent DeltaX/DeltaY mismatch");
            var capEv = new BasaltWindowEvent(2U, VulkanCapsuleProtocol.CompEventCaptureChanged, 1U, 0U, 0U, 0U, 124UL);
            Assert(capEv.IsCaptured, "BasaltWindowEvent IsCaptured mismatch");
            var pingEv = new BasaltWindowEvent(2U, VulkanCapsuleProtocol.CompEventPing, 77U, 0U, 0U, 0U, 125UL);
            Assert(pingEv.PingNonce == 77U, "BasaltWindowEvent PingNonce mismatch");

            UtcWallClock.AnchorFromBootstrap(1797860000UL, 1000UL, 2000000000UL, UtcWallClock.SourceUefiRtc);
            Assert(UtcWallClock.IsAnchored() && UtcWallClock.BootUtcSeconds == 1797860000UL && UtcWallClock.SourceFlags == UtcWallClock.SourceUefiRtc, "UtcWallClock.AnchorFromBootstrap mismatch");
        }

        /// <summary>Verifies audit regression contracts for ring-path overflow guards, lookup reply field ordering, and new protocol constants.</summary>
        private static void VerifyAuditRegressionContracts()
        {
            Assert(SipServiceProtocol.FsOpAbortWriteStream == 27U, "FsOpAbortWriteStream mismatch");
            Assert(VulkanCapsuleProtocol.VkOpUnregisterCommandVmo == 15U, "VkOpUnregisterCommandVmo mismatch");
            Assert(VulkanCapsuleProtocol.AttachFlagServerAlloc == 1U, "AttachFlagServerAlloc mismatch");
            Assert(KindAppStdio.OffBootUtcSec == 0x30UL && KindAppStdio.OffBootUtcTsc == 0x38UL &&
                KindAppStdio.OffUtcFlags == 0x40UL && KindAppStdio.OffPlatformExt == 0x80UL, "KindAppStdio UTC/PlatformExt offsets mismatch");

            Assert(!ServiceRequest.IsValidRingPathRange(ulong.MaxValue - 2UL, 3UL), "IsValidRingPathRange must reject 64-bit wraparound");
            Assert(!ServiceRequest.IsValidRingPathRange(4096UL, 1UL), "IsValidRingPathRange must reject offsets at or past 4096");
            Assert(!ServiceRequest.IsValidRingPathRange(SipServiceProtocol.RingPathOffset - 1UL, 1UL), "IsValidRingPathRange must reject offsets before RingPathOffset");
            Assert(!ServiceRequest.IsValidRingPathRange(SipServiceProtocol.RingPathOffset, 0UL), "IsValidRingPathRange must reject zero length");
            Assert(ServiceRequest.IsValidRingPathRange(SipServiceProtocol.RingPathOffset, 16UL), "IsValidRingPathRange must accept valid range");

            var fsHost = new FsDriverHost(new MockFsBackend());
            ulong inlineLookup = (ulong)'a';
            var lookupReq = new ServiceRequest(0, 0UL, 0UL, SipServiceProtocol.FsOpLookupPath, 0U, 5UL, 1UL, 0UL, 0UL, 0UL, inlineLookup, 0UL);
            RpcReply lookupReply = fsHost.HandleRequest(lookupReq);
            Assert(
                lookupReply.IsOk && lookupReply.Res0 == 11UL && lookupReply.Res1 == 33UL &&
                lookupReply.Res2 == 2UL && lookupReply.Res3 == 44UL,
                "FsDriverHost LookupPath reply word order mismatch");
        }

        /// <summary>Asserts a Boolean invariant and throws on failure.</summary>
        /// <param name="condition">Invariant expression that must hold true.</param>
        /// <param name="message">Diagnostic failure description.</param>
        private static void Assert(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException($"BasaltSdkTests: {message}");
            }
        }
    }
}
