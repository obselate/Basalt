using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk
{
    /// <summary>Installed package metadata record decoded from a 128-byte `DirOpPkgList` wire entry.</summary>
    public readonly struct BasaltPackageSummary
    {
        /// <summary>Byte stride of one serialized `DirOpPkgList` entry.</summary>
        public const ulong WireRecordBytes = 128UL;

        /// <summary>Package signing tier (`1`=official, `2`=publisher, `3`=local dev).</summary>
        public readonly uint Tier;

        /// <summary>Package kind (`1`=service, `2`=app, `3`=fs driver, `4`=bundle).</summary>
        public readonly uint Kind;

        /// <summary>Primary 8-byte ASCII service tag for service packages, or 0.</summary>
        public readonly ulong ServiceTag;

        /// <summary>Static capability bitmask granted to the package.</summary>
        public readonly PackageCapability Capabilities;

        /// <summary>True when the package auto-starts on boot and install.</summary>
        public readonly bool AutoStart;

        /// <summary>Truncated 64-bit SHAKE256 signer public key fingerprint.</summary>
        public readonly ulong SignerFingerprint64;

        /// <summary>True when a service package currently reports healthy status.</summary>
        public readonly bool ServiceOnline;

        /// <summary>Valid byte length of the ASCII package identifier.</summary>
        public readonly int IdLength;

        /// <summary>Valid byte length of the ASCII version string.</summary>
        public readonly int VersionLength;

        /// <summary>Raw 48-byte inline ASCII package identifier storage.</summary>
        private readonly ulong _id0;

        /// <summary>Second 8-byte chunk of the package identifier.</summary>
        private readonly ulong _id1;

        /// <summary>Third 8-byte chunk of the package identifier.</summary>
        private readonly ulong _id2;

        /// <summary>Fourth 8-byte chunk of the package identifier.</summary>
        private readonly ulong _id3;

        /// <summary>Fifth 8-byte chunk of the package identifier.</summary>
        private readonly ulong _id4;

        /// <summary>Sixth 8-byte chunk of the package identifier.</summary>
        private readonly ulong _id5;

        /// <summary>Initializes a decoded installed package summary record.</summary>
        /// <param name="tier">Signing tier identifier.</param>
        /// <param name="kind">Package kind code.</param>
        /// <param name="serviceTag">Primary 8-byte ASCII service tag, or 0.</param>
        /// <param name="capabilities">Granted package capability bitmask.</param>
        /// <param name="autoStart">True when auto-start is enabled.</param>
        /// <param name="signerFingerprint64">64-bit signer key fingerprint.</param>
        /// <param name="serviceOnline">True when the package service is healthy.</param>
        /// <param name="idLength">Byte length of the package ID.</param>
        /// <param name="versionLength">Byte length of the version string.</param>
        /// <param name="id0">ID bytes 0..7.</param>
        /// <param name="id1">ID bytes 8..15.</param>
        /// <param name="id2">ID bytes 16..23.</param>
        /// <param name="id3">ID bytes 24..31.</param>
        /// <param name="id4">ID bytes 32..39.</param>
        /// <param name="id5">ID bytes 40..47.</param>
        public BasaltPackageSummary(
            uint tier,
            uint kind,
            ulong serviceTag,
            PackageCapability capabilities,
            bool autoStart,
            ulong signerFingerprint64,
            bool serviceOnline,
            int idLength,
            int versionLength,
            ulong id0,
            ulong id1,
            ulong id2,
            ulong id3,
            ulong id4,
            ulong id5)
        {
            Tier = tier;
            Kind = kind;
            ServiceTag = serviceTag;
            Capabilities = capabilities;
            AutoStart = autoStart;
            SignerFingerprint64 = signerFingerprint64;
            ServiceOnline = serviceOnline;
            IdLength = idLength < 0 ? 0 : (idLength > 48 ? 48 : idLength);
            VersionLength = versionLength < 0 ? 0 : (versionLength > 24 ? 24 : versionLength);
            _id0 = id0;
            _id1 = id1;
            _id2 = id2;
            _id3 = id3;
            _id4 = id4;
            _id5 = id5;
        }

        /// <summary>Decodes one 128-byte `DirOpPkgList` record from readable Ring-3 virtual memory.</summary>
        /// <param name="recordAddr">Virtual base address of the 128-byte record.</param>
        /// <returns>Decoded <see cref="BasaltPackageSummary"/>.</returns>
        public static BasaltPackageSummary ReadFromMemory(ulong recordAddr)
            => new BasaltPackageSummary(
                BasaltAbi.ReadU32(recordAddr + 0x00UL),
                BasaltAbi.ReadU32(recordAddr + 0x04UL),
                BasaltAbi.ReadU64(recordAddr + 0x08UL),
                (PackageCapability)BasaltAbi.ReadU32(recordAddr + 0x10UL),
                BasaltAbi.ReadU32(recordAddr + 0x14UL) != 0U,
                BasaltAbi.ReadU64(recordAddr + 0x18UL),
                BasaltAbi.ReadU32(recordAddr + 0x24UL) != 0U,
                BasaltAbi.ReadU16(recordAddr + 0x20UL),
                BasaltAbi.ReadU16(recordAddr + 0x22UL),
                BasaltAbi.ReadU64(recordAddr + 0x28UL),
                BasaltAbi.ReadU64(recordAddr + 0x30UL),
                BasaltAbi.ReadU64(recordAddr + 0x38UL),
                BasaltAbi.ReadU64(recordAddr + 0x40UL),
                BasaltAbi.ReadU64(recordAddr + 0x48UL),
                BasaltAbi.ReadU64(recordAddr + 0x50UL));

        /// <summary>Compares the decoded package identifier against an ASCII string literal without heap allocation.</summary>
        /// <param name="expected">Expected lowercase ASCII package identifier.</param>
        /// <returns>True when the package ID matches exactly.</returns>
        public bool IdEquals(string expected)
        {
            if (expected == null || expected.Length != IdLength)
            {
                return false;
            }
            for (int i = 0; i < IdLength; i++)
            {
                if (GetIdByte(i) != (byte)expected[i])
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Copies the decoded ASCII package identifier into <paramref name="destination"/>.</summary>
        /// <param name="destination">Target byte array.</param>
        /// <param name="offset">Starting write index.</param>
        /// <param name="maxLength">Maximum bytes to copy.</param>
        /// <returns>Exact bytes written.</returns>
        public int CopyIdAscii(byte[] destination, int offset, int maxLength)
        {
            if (destination == null || offset < 0 || maxLength <= 0 || offset >= destination.Length)
            {
                return 0;
            }
            int avail = destination.Length - offset;
            int cap = maxLength < avail ? maxLength : avail;
            int count = IdLength < cap ? IdLength : cap;
            for (int i = 0; i < count; i++)
            {
                destination[offset + i] = GetIdByte(i);
            }
            return count;
        }

        /// <summary>Returns the <paramref name="index"/>-th byte of the inline 48-byte package ID.</summary>
        /// <param name="index">Zero-based byte index (`0..47`).</param>
        /// <returns>ASCII byte value.</returns>
        private byte GetIdByte(int index)
        {
            int wordIdx = index >> 3;
            int shift = (index & 7) * 8;
            ulong word = wordIdx switch
            {
                0 => _id0,
                1 => _id1,
                2 => _id2,
                3 => _id3,
                4 => _id4,
                _ => _id5
            };
            return (byte)((word >> shift) & 0xFFUL);
        }
    }

    /// <summary>Registered service descriptor decoded from a 32-byte `DirOpListServices` wire entry.</summary>
    public readonly struct BasaltServiceEntry
    {
        /// <summary>Byte stride of one serialized `DirOpListServices` entry.</summary>
        public const ulong WireRecordBytes = 32UL;

        /// <summary>8-byte little-endian ASCII service tag.</summary>
        public readonly ulong ServiceTag;

        /// <summary>Supervisor launch generation tag.</summary>
        public readonly ulong LaunchTag;

        /// <summary>Cumulative restart count observed by Supervisor.</summary>
        public readonly uint RestartCount;

        /// <summary>Active connected client session count.</summary>
        public readonly uint ActiveSessions;

        /// <summary>True when the service reports healthy ready status.</summary>
        public readonly bool IsHealthy;

        /// <summary>Initializes a decoded service directory descriptor.</summary>
        /// <param name="serviceTag">8-byte ASCII service tag.</param>
        /// <param name="launchTag">Supervisor launch generation tag.</param>
        /// <param name="restartCount">Cumulative restart count.</param>
        /// <param name="activeSessions">Active session count.</param>
        /// <param name="isHealthy">True when healthy.</param>
        public BasaltServiceEntry(ulong serviceTag, ulong launchTag, uint restartCount, uint activeSessions, bool isHealthy)
        {
            ServiceTag = serviceTag;
            LaunchTag = launchTag;
            RestartCount = restartCount;
            ActiveSessions = activeSessions;
            IsHealthy = isHealthy;
        }

        /// <summary>Decodes one 32-byte `DirOpListServices` record from readable Ring-3 virtual memory.</summary>
        /// <param name="recordAddr">Virtual base address of the 32-byte record.</param>
        /// <returns>Decoded <see cref="BasaltServiceEntry"/>.</returns>
        public static BasaltServiceEntry ReadFromMemory(ulong recordAddr)
            => new BasaltServiceEntry(
                BasaltAbi.ReadU64(recordAddr + 0x00UL),
                BasaltAbi.ReadU64(recordAddr + 0x08UL),
                BasaltAbi.ReadU32(recordAddr + 0x10UL),
                BasaltAbi.ReadU32(recordAddr + 0x14UL),
                BasaltAbi.ReadU32(recordAddr + 0x18UL) != 0U);
    }

    /// <summary>Capability-gated `SUP.DIR` client helpers for shell package enumeration, app launch, service telemetry, power control, and UTC clock queries.</summary>
    public static class BasaltSystemDirectory
    {
        /// <summary>Maximum `DirOpPkgList` output VMO size supported by Supervisor (32 KB = 256 package records).</summary>
        public const ulong MaxPkgListVmoBytes = 32768UL;

        /// <summary>Computes the page-aligned `DirOpPkgList` output VMO byte length (`4096..32768`) required for <paramref name="destinationCapacity"/> records.</summary>
        /// <param name="destinationCapacity">Number of <see cref="BasaltPackageSummary"/> slots in the caller's destination array.</param>
        /// <returns>Page-aligned byte size clamped to `4096..32768`.</returns>
        public static ulong ComputePkgListVmoBytes(int destinationCapacity)
        {
            if (destinationCapacity <= 0)
            {
                return 4096UL;
            }
            ulong needed = (ulong)destinationCapacity * BasaltPackageSummary.WireRecordBytes;
            if (needed > MaxPkgListVmoBytes)
            {
                return MaxPkgListVmoBytes;
            }
            return BasaltVaAllocator.AlignUp(needed, 4096UL);
        }

        /// <summary>Enumerates installed `.bpkg` packages via `DirOpPkgList` (requires `sys.shell`).</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="destination">Caller-allocated array receiving decoded package records.</param>
        /// <param name="count">Receives the number of decoded records written.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int ListPackages(ServiceSession directory, BasaltPackageSummary[] destination, out int count)
        {
            count = 0;
            if (directory == null || !directory.IsConnected || destination == null || destination.Length == 0)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong vmoBytes = ComputePkgListVmoBytes(destination.Length);
            if (ScopedTempVmo.CreateAndMap(vmoBytes, out ScopedTempVmo vmo) != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            try
            {
                if (vmo.GrantReadWrite(out ulong grant) != BasaltStatus.Ok)
                {
                    return SipServiceProtocol.RpcErrDenied;
                }
                if (!directory.SendHandle(grant))
                {
                    _ = BasaltAbi.CapRevoke(grant, 1UL);
                    return SipServiceProtocol.RpcErrPeerClosed;
                }
                RpcReply reply = directory.Call(SipServiceProtocol.DirOpPkgList, 0U, vmo.ByteLength);
                if (!reply.IsOk)
                {
                    return reply.Status;
                }
                BasaltAbi.MemoryFence();
                ulong maxEntries = vmo.ByteLength / BasaltPackageSummary.WireRecordBytes;
                ulong total = reply.Res0 > maxEntries ? maxEntries : reply.Res0;
                int limit = (int)total < destination.Length ? (int)total : destination.Length;
                for (int i = 0; i < limit; i++)
                {
                    destination[i] = BasaltPackageSummary.ReadFromMemory(vmo.MappedAddress + ((ulong)i * BasaltPackageSummary.WireRecordBytes));
                }
                count = limit;
                return SipServiceProtocol.RpcOk;
            }
            finally
            {
                vmo.Release();
            }
        }

        /// <summary>Enumerates registered Supervisor services via `DirOpListServices` (requires `sys.shell`).</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="destination">Caller-allocated array receiving decoded service entries.</param>
        /// <param name="count">Receives the number of decoded entries written.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int ListServices(ServiceSession directory, BasaltServiceEntry[] destination, out int count)
        {
            count = 0;
            if (directory == null || !directory.IsConnected || destination == null || destination.Length == 0)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (ScopedTempVmo.CreateAndMap(4096UL, out ScopedTempVmo vmo) != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            try
            {
                if (vmo.GrantReadWrite(out ulong grant) != BasaltStatus.Ok)
                {
                    return SipServiceProtocol.RpcErrDenied;
                }
                if (!directory.SendHandle(grant))
                {
                    _ = BasaltAbi.CapRevoke(grant, 1UL);
                    return SipServiceProtocol.RpcErrPeerClosed;
                }
                RpcReply reply = directory.Call(SipServiceProtocol.DirOpListServices);
                if (!reply.IsOk)
                {
                    return reply.Status;
                }
                BasaltAbi.MemoryFence();
                ulong maxEntries = 4096UL / BasaltServiceEntry.WireRecordBytes;
                ulong total = reply.Res0 > maxEntries ? maxEntries : reply.Res0;
                int limit = (int)total < destination.Length ? (int)total : destination.Length;
                for (int i = 0; i < limit; i++)
                {
                    destination[i] = BasaltServiceEntry.ReadFromMemory(vmo.MappedAddress + ((ulong)i * BasaltServiceEntry.WireRecordBytes));
                }
                count = limit;
                return SipServiceProtocol.RpcOk;
            }
            finally
            {
                vmo.Release();
            }
        }

        /// <summary>Queries Supervisor's read-only monotonic UTC wall clock anchor via `DirOpSystemControl`.</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="unixSeconds">Receives current Unix UTC epoch seconds.</param>
        /// <param name="bootUtcSeconds">Receives initial boot Unix UTC seconds.</param>
        /// <param name="clockSourceFlags">Receives active `UtcWallClock.Source*` flags.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int QueryUtcClock(
            ServiceSession directory,
            out ulong unixSeconds,
            out ulong bootUtcSeconds,
            out uint clockSourceFlags)
        {
            unixSeconds = 0UL;
            bootUtcSeconds = 0UL;
            clockSourceFlags = 0U;
            if (directory == null || !directory.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = directory.Call(SipServiceProtocol.DirOpSystemControl, 0U, SipServiceProtocol.SysCtrlQueryUtcClock);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            unixSeconds = reply.Res0;
            clockSourceFlags = (uint)(reply.Res1 >> 32);
            bootUtcSeconds = reply.Res2;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Launches an installed foreground native `KindApp` package via `DirOpPkgRunApp` (requires `sys.shell`).</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="packageId">Normalized lowercase ASCII package identifier.</param>
        /// <param name="exitCode">Receives the signed 32-bit application exit code.</param>
        /// <param name="faultKind">Receives kernel fault code or 0 on normal exit.</param>
        /// <param name="stdoutLen">Receives captured stdout byte count.</param>
        /// <returns>Signed RPC status code (0 on success, or `RpcErrBusy` if another app launch is active).</returns>
        public static int RunApp(
            ServiceSession directory,
            string packageId,
            out int exitCode,
            out ulong faultKind,
            out int stdoutLen)
        {
            exitCode = 0;
            faultKind = 0UL;
            stdoutLen = 0;
            if (directory == null || !directory.IsConnected || packageId == null || packageId.Length == 0 || packageId.Length > 48)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (ScopedTempVmo.CreateAndMap(KindAppStdio.StdioVmoBytes, out ScopedTempVmo stdioVmo) != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            try
            {
                BasaltAbi.MemZero(stdioVmo.MappedAddress, KindAppStdio.StdioVmoBytes);
                BasaltAbi.WriteU64(stdioVmo.MappedAddress + 0x00UL, KindAppStdio.AppStdioMagic);
                ulong pathAddr = directory.RingAddress + SipServiceProtocol.RingPathOffset;
                for (int i = 0; i < packageId.Length; i++)
                {
                    BasaltAbi.WriteU8(pathAddr + (ulong)i, (byte)packageId[i]);
                }
                BasaltAbi.MemoryFence();
                if (stdioVmo.GrantReadWrite(out ulong grant) != BasaltStatus.Ok)
                {
                    return SipServiceProtocol.RpcErrDenied;
                }
                if (!directory.SendHandle(grant))
                {
                    _ = BasaltAbi.CapRevoke(grant, 1UL);
                    return SipServiceProtocol.RpcErrPeerClosed;
                }
                RpcReply reply = directory.Call(
                    SipServiceProtocol.DirOpPkgRunApp,
                    0U,
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    SipServiceProtocol.RingPathOffset,
                    (ulong)packageId.Length);
                if (!reply.IsOk)
                {
                    return reply.Status;
                }
                exitCode = (int)(uint)reply.Res0;
                stdoutLen = (int)(uint)reply.Res1;
                faultKind = reply.Res2;
                return SipServiceProtocol.RpcOk;
            }
            finally
            {
                stdioVmo.Release();
            }
        }

        /// <summary>Launches an installed `KindApp` package detached and concurrently via `DirOpPkgRunApp` with `DirFlagRunAppDetached` (requires `sys.shell`).</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="packageId">Normalized lowercase ASCII package identifier.</param>
        /// <param name="launchTag">Receives Supervisor's launch correlation tag for the spawned task.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int LaunchApp(ServiceSession directory, string packageId, out ulong launchTag)
        {
            launchTag = 0UL;
            if (directory == null || !directory.IsConnected || packageId == null || packageId.Length == 0 || packageId.Length > 48)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong pathAddr = directory.RingAddress + SipServiceProtocol.RingPathOffset;
            for (int i = 0; i < packageId.Length; i++)
            {
                BasaltAbi.WriteU8(pathAddr + (ulong)i, (byte)packageId[i]);
            }
            BasaltAbi.MemoryFence();
            RpcReply reply = directory.Call(
                SipServiceProtocol.DirOpPkgRunApp,
                SipServiceProtocol.DirFlagRunAppDetached,
                0UL,
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                (ulong)packageId.Length);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            launchTag = reply.Res0;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Requests system reboot or halt via `DirOpSystemControl` (requires `sys.shell`).</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="reboot">True to reboot, false to halt.</param>
        /// <returns>Signed RPC status code when denied or failed.</returns>
        public static int RequestPower(ServiceSession directory, bool reboot)
        {
            if (directory == null || !directory.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong cmd = reboot ? SipServiceProtocol.SysCtrlReboot : SipServiceProtocol.SysCtrlHalt;
            return directory.Call(SipServiceProtocol.DirOpSystemControl, 0U, cmd).Status;
        }
    }
}
