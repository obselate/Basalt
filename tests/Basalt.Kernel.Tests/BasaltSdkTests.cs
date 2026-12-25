using System;
using System.IO;
using System.Text;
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
            VerifyInputAndPackageContracts();
            VerifyAuditRegressionContracts();
            VerifyBaseOsPrepContracts();
            VerifySdkCliScaffoldAndPack();
            Console.WriteLine("[HOST-TEST] Basalt.Sdk.Abi + Basalt.Sdk CLR/crypto/clock/driver/cli checks ok");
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

        /// <summary>Verifies `basalt-sdk` template scaffolding, `basalt.pkg.json` validation, hybrid keygen, and deterministic `.bpkg` packing and re-signing.</summary>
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
                TemplateScaffolder.Scaffold("app", csBclDir, "acme.cs-bcl", "cs", tempRoot, "full-bcl", "0.1.2");
                PackageManifestConfig csBclCfg = PackageManifestConfig.Load(Path.Combine(csBclDir, "basalt.pkg.json"));
                string csBclProjXml = File.ReadAllText(Path.Combine(csBclDir, "Acme.CsBcl.csproj"));
                Assert(csBclCfg.Profile == "full-bcl" && File.ReadAllText(Path.Combine(csBclDir, "Program.cs")).Contains("TryAttachCurrent", StringComparison.Ordinal), "Scaffolded Full-BCL C# app mismatch");
                Assert(csBclProjXml.Contains("<PackageReference Include=\"Basalt.Sdk\" Version=\"0.1.2\" />", StringComparison.Ordinal), "Out-of-tree scaffold must emit NuGet PackageReference for Basalt.Sdk");
                Assert(!csBclProjXml.Contains("Basalt.Sdk.props", StringComparison.Ordinal), "Out-of-tree scaffold must not hardcode in-tree Basalt.Sdk.props import");

                string localBin = Path.Combine(tempRoot, "bin-check");
                Directory.CreateDirectory(localBin);
                string localAbi = Path.Combine(localBin, "Basalt.Sdk.Abi.dll");
                string localSdk = Path.Combine(localBin, "Basalt.Sdk.dll");
                string extraLib = Path.Combine(localBin, "Basalt.Desktop.Sdk.dll");
                File.WriteAllBytes(localAbi, [1]);
                File.WriteAllBytes(localSdk, [2]);
                File.WriteAllBytes(extraLib, [3]);
                var zeroGcLibs = NativeSipBuilder.CollectZeroGcLibraryDlls(localBin, "App.dll", "/fallback/Basalt.Sdk.Abi.dll", "/fallback/Basalt.Sdk.dll");
                Assert(zeroGcLibs.Count == 3 && zeroGcLibs[0] == localAbi && zeroGcLibs[1] == localSdk && zeroGcLibs[2] == extraLib, "CollectZeroGcLibraryDlls must prefer NuGet appBin SDK DLLs and include extra libs");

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

                string relKeysDir = Path.Combine(Path.GetTempPath(), "basalt-sdk-relkeys-" + Guid.NewGuid().ToString("N"));
                try
                {
                    ReleaseTrustAnchorGenerator.GenerateReleaseKeySet(relKeysDir, appDir);
                    string t1Out = Path.Combine(tempRoot, "tier1-release.bpkg");
                    int t1Len = BundlePackerAndRunner.PackBundle(appDir, appCfg, stageDir, t1Out, releaseKeysDir: relKeysDir);
                    Assert(t1Len > 15000, "Tier-1 release-keys-dir pack failed");

                    byte[] t1Bytes = File.ReadAllBytes(t1Out);
                    uint t1Count = BitConverter.ToUInt32(t1Bytes, 12);
                    byte[] t1Sig = null;
                    for (int i = 0; i < (int)t1Count; i++)
                    {
                        int dirOff = (int)BpkgBundleBuilder.HeaderBytes + (i * 128);
                        ulong dataOff = BitConverter.ToUInt64(t1Bytes, dirOff);
                        ulong dataLen = BitConverter.ToUInt64(t1Bytes, dirOff + 8);
                        ushort pathLen = BitConverter.ToUInt16(t1Bytes, dirOff + 0x30);
                        string p = Encoding.UTF8.GetString(t1Bytes, dirOff + 0x40, pathLen);
                        if (p == "signature.sig")
                        {
                            t1Sig = new byte[dataLen];
                            Buffer.BlockCopy(t1Bytes, (int)dataOff, t1Sig, 0, (int)dataLen);
                            break;
                        }
                    }
                    Assert(t1Sig != null && t1Sig.Length == BpkgBundleBuilder.SignatureFileBytes, "Tier-1 bundle missing signature.sig");
                    Assert(BitConverter.ToUInt32(t1Sig, 8) == BpkgBundleBuilder.TierOfficialRelease, "Tier-1 release-keys-dir must emit TierOfficialRelease");
                    Assert(BitConverter.ToUInt64(t1Sig, 16) == ReleaseStamp.FromVersion(appCfg.Version, allowPrerelease: true), "Tier-1 release-keys-dir timestamp mismatch");
                    byte[] certPub = new byte[BpkgBundleBuilder.HybridPubKeyBytes];
                    Buffer.BlockCopy(t1Sig, BpkgBundleBuilder.SigOffCertEdPub, certPub, 0, BpkgBundleBuilder.Ed448KeyBytes);
                    Buffer.BlockCopy(t1Sig, BpkgBundleBuilder.SigOffCertMlDsaPub, certPub, BpkgBundleBuilder.Ed448KeyBytes, MlDsa87Signer.PublicKeyBytes);
                    byte[] actualAnchor = MlDsa87Signer.Shake256(certPub, 64);
                    byte[] expectedAnchor = File.ReadAllBytes(Path.Combine(relKeysDir, "public-anchors", "tier1-root.anchor.bin"));
                    Assert(actualAnchor.AsSpan().SequenceEqual(expectedAnchor), "Tier-1 bundle cert anchor must match generated offline root anchor");

                    string t1Resigned = Path.Combine(tempRoot, "tier1-resigned.bpkg");
                    int t1ResignLen = BundlePackerAndRunner.ResignBundle(bpkg1, t1Resigned, releaseKeysDir: relKeysDir);
                    Assert(t1ResignLen == t1Len && File.ReadAllBytes(t1Resigned).AsSpan().SequenceEqual(t1Bytes), "Tier-1 resign with release-keys-dir must match deterministic pack output");

                    bool rejectedConflict = false;
                    try
                    {
                        _ = BundlePackerAndRunner.PackBundle(appDir, appCfg, stageDir, t1Out, keyPath, 0UL, false, relKeysDir);
                    }
                    catch (InvalidOperationException)
                    {
                        rejectedConflict = true;
                    }
                    Assert(rejectedConflict, "PackBundle must reject combining --key and --release-keys-dir");

                    bool rejectedInsideProject = false;
                    string insideDir = Path.Combine(appDir, "leaked-keys");
                    Directory.CreateDirectory(insideDir);
                    try
                    {
                        _ = BundlePackerAndRunner.PackBundle(appDir, appCfg, stageDir, t1Out, releaseKeysDir: insideDir);
                    }
                    catch (InvalidOperationException)
                    {
                        rejectedInsideProject = true;
                    }
                    Assert(rejectedInsideProject, "PackBundle must reject --release-keys-dir inside project directory");

                    string devKeysDir = Path.Combine(Path.GetTempPath(), "basalt-sdk-devkeys-" + Guid.NewGuid().ToString("N"));
                    Directory.CreateDirectory(devKeysDir);
                    try
                    {
                        File.WriteAllBytes(Path.Combine(devKeysDir, "tier1-root.ed448.seed"), BpkgBundleBuilder.DevTier1RootEdSeed);
                        File.WriteAllBytes(Path.Combine(devKeysDir, "tier1-root.mldsa87.seed"), BpkgBundleBuilder.DevTier1RootMlSeed);
                        File.WriteAllBytes(Path.Combine(devKeysDir, "tier1-rel.ed448.seed"), BpkgBundleBuilder.DevTier1RelEdSeed);
                        File.WriteAllBytes(Path.Combine(devKeysDir, "tier1-rel.mldsa87.seed"), BpkgBundleBuilder.DevTier1RelMlSeed);
                        bool rejectedDevSeeds = false;
                        try
                        {
                            _ = BundlePackerAndRunner.PackBundle(appDir, appCfg, stageDir, t1Out, releaseKeysDir: devKeysDir);
                        }
                        catch (InvalidOperationException)
                        {
                            rejectedDevSeeds = true;
                        }
                        Assert(rejectedDevSeeds, "PackBundle must reject development Tier-1 seeds under --release-keys-dir");
                    }
                    finally
                    {
                        if (Directory.Exists(devKeysDir))
                        {
                            Directory.Delete(devKeysDir, recursive: true);
                        }
                    }
                }
                finally
                {
                    if (Directory.Exists(relKeysDir))
                    {
                        Directory.Delete(relKeysDir, recursive: true);
                    }
                }
            }
            finally
            {
                if (Directory.Exists(tempRoot))
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
            }
        }

        /// <summary>Verifies HID key/wheel encoding, deferred RPC reply sentinels, package directory opcodes, and UTC bootstrap contracts.</summary>
        private static void VerifyInputAndPackageContracts()
        {
            Assert(RpcReply.Deferred.IsDeferred && !RpcReply.Deferred.IsOk, "RpcReply.Deferred sentinel mismatch");
            Assert(!new RpcReply(0, 0UL, 0UL, 0UL, 0UL).IsDeferred, "RpcOk reply must not be deferred");
            Assert(InputNetworkProtocol.ModSuper == 8U, "ModSuper bit mismatch");
            Assert(InputNetworkProtocol.KeyF1 == 0x10AU && InputNetworkProtocol.KeyF12 == 0x115U, "KeyF1..F12 mismatch");
            Assert(InputNetworkProtocol.KeySuper == 0x116U && InputNetworkProtocol.KeyAlt == 0x117U, "KeySuper/KeyAlt mismatch");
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

            UtcWallClock.AnchorFromBootstrap(1797860000UL, 1000UL, 2000000000UL, UtcWallClock.SourceUefiRtc);
            Assert(UtcWallClock.IsAnchored() && UtcWallClock.BootUtcSeconds == 1797860000UL && UtcWallClock.SourceFlags == UtcWallClock.SourceUefiRtc, "UtcWallClock.AnchorFromBootstrap mismatch");
        }

        /// <summary>Verifies audit regression contracts for ring-path overflow guards, lookup reply field ordering, and new protocol constants.</summary>
        private static void VerifyAuditRegressionContracts()
        {
            Assert(SipServiceProtocol.FsOpAbortWriteStream == 27U, "FsOpAbortWriteStream mismatch");
            Assert(KindAppStdio.OffBootUtcSec == 0x30UL && KindAppStdio.OffBootUtcTsc == 0x38UL &&
                KindAppStdio.OffUtcFlags == 0x40UL && KindAppStdio.OffPlatformExt == 0x80UL, "KindAppStdio UTC/PlatformExt offsets mismatch");
            Assert(KindAppStdio.StatusFlagExited == 1U && KindAppStdio.StatusFlagStdinTruncated == 2U &&
                KindAppStdio.StatusFlagStdoutTruncated == 4U, "KindAppStdio truncation status flags mismatch");

            BasaltVaAllocator.ResetForHostTest();
            const ulong oneTb = 1024UL * 1024UL * 1024UL * 1024UL;
            ulong vaOver = BasaltVaAllocator.Allocate(3UL * oneTb);
            Assert(vaOver == 0UL, "BasaltVaAllocator must reject 3 TB request exceeding WindowLimit");
            Assert(BasaltVaAllocator.CursorForHostTest == BasaltVaAllocator.WindowBase, "Failed 3 TB allocation must not advance cursor");
            ulong vaOk = BasaltVaAllocator.Allocate(65536UL);
            Assert(vaOk == BasaltVaAllocator.WindowBase, "BasaltVaAllocator must allocate valid 64 KB region");
            BasaltVaAllocator.Release(vaOk, 65536UL);
            Assert(BasaltVaAllocator.CursorForHostTest == BasaltVaAllocator.WindowBase, "BasaltVaAllocator release must shrink cursor back");
            BasaltVaAllocator.Release(BasaltVaAllocator.WindowBase, 3UL * oneTb);
            Assert(BasaltVaAllocator.CursorForHostTest == BasaltVaAllocator.WindowBase, "BasaltVaAllocator release with > WindowLimit stride must be ignored");

            byte[] u64Buf = new byte[8];
            Assert(SipServiceProtocol.TryWriteU64Le(u64Buf, 0, 0x0102030405060708UL), "TryWriteU64Le valid write must succeed");
            Assert(SipServiceProtocol.TryReadU64Le(u64Buf, 0, out ulong u64Val) && u64Val == 0x0102030405060708UL, "TryReadU64Le roundtrip mismatch");
            Assert(SipServiceProtocol.ReadU64Le(u64Buf, 0) == 0x0102030405060708UL, "SipServiceProtocol U64 LE roundtrip mismatch");
            Assert(SipServiceProtocol.ReadU64Le(null, 0) == 0UL, "ReadU64Le must return 0 on null buffer");
            Assert(SipServiceProtocol.ReadU64Le(u64Buf, -1) == 0UL, "ReadU64Le must return 0 on negative offset");
            Assert(SipServiceProtocol.ReadU64Le(u64Buf, 1) == 0UL, "ReadU64Le must return 0 on short buffer");
            Assert(!SipServiceProtocol.TryReadU64Le(null, 0, out _), "TryReadU64Le must reject null buffer");
            Assert(!SipServiceProtocol.TryReadU64Le(u64Buf, -1, out _), "TryReadU64Le must reject negative offset");
            Assert(!SipServiceProtocol.TryReadU64Le(u64Buf, 1, out _), "TryReadU64Le must reject out-of-bounds offset");
            Assert(!SipServiceProtocol.TryWriteU64Le(null, 0, 1UL), "TryWriteU64Le must reject null buffer");
            Assert(!SipServiceProtocol.TryWriteU64Le(u64Buf, -1, 1UL), "TryWriteU64Le must reject negative offset");
            Assert(!SipServiceProtocol.TryWriteU64Le(u64Buf, 1, 0xDEADBEEFUL), "TryWriteU64Le must reject out-of-bounds offset");
            SipServiceProtocol.WriteU64Le(null, 0, 1UL);
            SipServiceProtocol.WriteU64Le(u64Buf, 1, 0xDEADBEEFUL);
            Assert(SipServiceProtocol.ReadU64Le(u64Buf, 0) == 0x0102030405060708UL, "OOB WriteU64Le must leave buffer unchanged");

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

        /// <summary>Verifies typed `FsOpListDirUtf8` directory decoding, 32 KB `ListPackages` VMO sizing, and `Basalt.Sdk.Cli` extra-DLL and custom link-option handling.</summary>
        private static void VerifyBaseOsPrepContracts()
        {
            byte[] dirBuf = new byte[128];
            byte[] nameA = Encoding.UTF8.GetBytes("data");
            BitConverter.TryWriteBytes(dirBuf.AsSpan(0x00, 4), 10U);
            BitConverter.TryWriteBytes(dirBuf.AsSpan(0x04, 4), 1U);
            BitConverter.TryWriteBytes(dirBuf.AsSpan(0x08, 8), 0UL);
            BitConverter.TryWriteBytes(dirBuf.AsSpan(0x10, 8), 0UL);
            BitConverter.TryWriteBytes(dirBuf.AsSpan(0x18, 2), (ushort)40);
            BitConverter.TryWriteBytes(dirBuf.AsSpan(0x1A, 2), (ushort)nameA.Length);
            Buffer.BlockCopy(nameA, 0, dirBuf, 0x20, nameA.Length);

            byte[] nameB = Encoding.UTF8.GetBytes("note-a.txt");
            int offB = 40;
            BitConverter.TryWriteBytes(dirBuf.AsSpan(offB + 0x00, 4), 11U);
            BitConverter.TryWriteBytes(dirBuf.AsSpan(offB + 0x04, 4), 2U);
            BitConverter.TryWriteBytes(dirBuf.AsSpan(offB + 0x08, 8), 18UL);
            BitConverter.TryWriteBytes(dirBuf.AsSpan(offB + 0x10, 8), 0x123456789ABCDEF0UL);
            BitConverter.TryWriteBytes(dirBuf.AsSpan(offB + 0x18, 2), (ushort)48);
            BitConverter.TryWriteBytes(dirBuf.AsSpan(offB + 0x1A, 2), (ushort)nameB.Length);
            Buffer.BlockCopy(nameB, 0, dirBuf, offB + 0x20, nameB.Length);

            int cursor = 0;
            Assert(BasaltFs.TryDecodeDirEntry(dirBuf, dirBuf.Length, ref cursor, out BasaltDirEntry e0), "TryDecodeDirEntry first entry failed");
            Assert(e0.Inode == 10U && e0.IsDirectory && !e0.IsFile && e0.NameOffset == 32 && e0.NameLength == 4 && cursor == 40, "First decoded dir entry mismatch");
            Assert(Encoding.UTF8.GetString(dirBuf, e0.NameOffset, e0.NameLength) == "data", "First entry name mismatch");

            Assert(BasaltFs.TryDecodeDirEntry((ReadOnlySpan<byte>)dirBuf, ref cursor, out BasaltDirEntry e1), "TryDecodeDirEntry second entry failed");
            Assert(e1.Inode == 11U && e1.IsFile && !e1.IsDirectory && e1.ByteLength == 18UL && e1.ContentHash == 0x123456789ABCDEF0UL && cursor == 88, "Second decoded dir entry mismatch");
            Assert(Encoding.UTF8.GetString(dirBuf, e1.NameOffset, e1.NameLength) == "note-a.txt", "Second entry name mismatch");
            Assert(!BasaltFs.TryDecodeDirEntry((ReadOnlySpan<byte>)dirBuf, ref cursor, out _), "Trailing zeroed buffer must terminate dir iteration");

            byte[] badBuf = new byte[40];
            BitConverter.TryWriteBytes(badBuf.AsSpan(0x00, 4), 12U);
            BitConverter.TryWriteBytes(badBuf.AsSpan(0x18, 2), (ushort)40);
            BitConverter.TryWriteBytes(badBuf.AsSpan(0x1A, 2), (ushort)16);
            int badCursor = 0;
            Assert(!BasaltFs.TryDecodeDirEntry((ReadOnlySpan<byte>)badBuf, ref badCursor, out _), "Oversized nameLen exceeding recLen must be rejected");

            Assert(BasaltSystemDirectory.ComputePkgListVmoBytes(16) == 4096UL, "16 packages should map 4 KB");
            Assert(BasaltSystemDirectory.ComputePkgListVmoBytes(33) == 8192UL, "33 packages should map 8 KB");
            Assert(BasaltSystemDirectory.ComputePkgListVmoBytes(256) == 32768UL, "256 packages should map 32 KB");
            Assert(BasaltSystemDirectory.ComputePkgListVmoBytes(512) == 32768UL, "Over-max package count must clamp at 32 KB");

            Assert(PackageManifestConfig.ParseAndValidateImageBase("0x7000000000") == 0x7000000000UL, "Valid custom image_base parse failed");
            bool rejectedUnaligned = false;
            try
            {
                _ = PackageManifestConfig.ParseAndValidateImageBase("0x140000123");
            }
            catch (InvalidOperationException)
            {
                rejectedUnaligned = true;
            }
            Assert(rejectedUnaligned, "Unaligned image_base must be rejected");

            string tmpDir = Path.Combine(Path.GetTempPath(), "basalt-sdkcli-prep-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try
            {
                string manifestPath = Path.Combine(tmpDir, "basalt.pkg.json");
                File.WriteAllText(
                    manifestPath,
                    "{\"id\":\"acme.custom\",\"version\":\"1.0.0\",\"kind\":\"service\",\"service_tag\":\"SVC.CUST\",\"project\":\"Custom.csproj\",\"output_exe\":\"CUSTOM.EXE\",\"image_base\":\"0x7000000000\",\"extra_asm_x64\":[\"trap_x64.S\"],\"extra_asm_arm64\":[\"trap_arm64.S\"],\"capabilities\":[\"storage.app\"]}");
                PackageManifestConfig parsedCfg = PackageManifestConfig.Load(manifestPath);
                Assert(parsedCfg.ImageBase == "0x7000000000" && parsedCfg.ExtraAsmX64.Count == 1 && parsedCfg.ExtraAsmArm64.Count == 1, "Custom link fields failed to load");

                File.WriteAllBytes(Path.Combine(tmpDir, "CustomApp.dll"), Array.Empty<byte>());
                File.WriteAllBytes(Path.Combine(tmpDir, "Basalt.Sdk.dll"), Array.Empty<byte>());
                File.WriteAllBytes(Path.Combine(tmpDir, "Basalt.Sdk.Abi.dll"), Array.Empty<byte>());
                File.WriteAllBytes(Path.Combine(tmpDir, "Basalt.ZeroCore.dll"), Array.Empty<byte>());
                File.WriteAllBytes(Path.Combine(tmpDir, "Basalt.Desktop.Sdk.dll"), Array.Empty<byte>());
                File.WriteAllBytes(Path.Combine(tmpDir, "Acme.Shared.dll"), Array.Empty<byte>());
                var libs = NativeSipBuilder.CollectZeroGcLibraryDlls(tmpDir, "CustomApp.dll", "/sdk/Basalt.Sdk.Abi.dll", "/sdk/Basalt.Sdk.dll");
                Assert(libs.Count == 4, "CollectZeroGcLibraryDlls must include core SDK plus 2 extra referenced libraries");
                Assert(Path.GetFileName(libs[2]) == "Acme.Shared.dll" && Path.GetFileName(libs[3]) == "Basalt.Desktop.Sdk.dll", "CollectZeroGcLibraryDlls must preserve deterministic sorted order");
            }
            finally
            {
                try
                {
                    Directory.Delete(tmpDir, recursive: true);
                }
                catch
                {
                }
            }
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
