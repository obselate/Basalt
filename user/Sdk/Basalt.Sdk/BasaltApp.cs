using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk
{
    /// <summary>High-level foreground `KindApp` bootstrap context exposing argv, stdin, stdout, `SUP.DIR`, scoped `/apps/&lt;id&gt;` storage, and clean exit status reporting.</summary>
    public sealed class BasaltApp : IDisposable
    {
        /// <summary>Bootstrap control endpoint handle in child slot 0.</summary>
        private readonly ulong _ctrlEp;

        /// <summary>Owned 8 KB shared `KindAppStdio` VMO handle.</summary>
        private ulong _stdioVmo;

        /// <summary>Mapped virtual address of the 8 KB `KindAppStdio` VMO.</summary>
        private ulong _stdioAddr;

        /// <summary>Owned 4 KB `SUP.DIR` ring VMO handle.</summary>
        private ulong _dirRingVmo;

        /// <summary>Mapped virtual address of the 4 KB `SUP.DIR` session ring.</summary>
        private ulong _dirRingAddr;

        /// <summary>Owned 4 KB scoped `/apps/&lt;id&gt;` ring VMO handle, or 0.</summary>
        private ulong _appFsRingVmo;

        /// <summary>Mapped virtual address of the 4 KB scoped `/apps/&lt;id&gt;` session ring, or 0.</summary>
        private ulong _appFsRingAddr;

        /// <summary>Connected `SUP.DIR` service session.</summary>
        private ServiceSession _directory;

        /// <summary>Optional connected scoped `/apps/&lt;id&gt;` filesystem client.</summary>
        private BasaltFs _appFs;

        /// <summary>True once <see cref="Exit"/> has stamped the exit code into the stdio VMO.</summary>
        private bool _exited;

        /// <summary>Initializes an attached `KindApp` runtime instance.</summary>
        /// <param name="ctrlEp">Bootstrap control endpoint handle.</param>
        /// <param name="stdioVmo">Mapped 8 KB `KindAppStdio` VMO handle.</param>
        /// <param name="stdioAddr">Mapped virtual base of <paramref name="stdioVmo"/>.</param>
        /// <param name="dirRingVmo">Mapped 4 KB `SUP.DIR` ring VMO handle.</param>
        /// <param name="dirRingAddr">Mapped virtual base of <paramref name="dirRingVmo"/>.</param>
        /// <param name="directory">Attached `SUP.DIR` service session.</param>
        /// <param name="appFsRingVmo">Optional mapped 4 KB `/apps/&lt;id&gt;` ring VMO handle.</param>
        /// <param name="appFsRingAddr">Optional mapped virtual base of <paramref name="appFsRingVmo"/>.</param>
        /// <param name="appFs">Optional scoped `/apps/&lt;id&gt;` filesystem facade.</param>
        /// <param name="grantedCaps">Granted package capability bitmask.</param>
        /// <param name="tscHz">Calibrated platform TSC frequency in Hertz.</param>
        private BasaltApp(
            ulong ctrlEp,
            ulong stdioVmo,
            ulong stdioAddr,
            ulong dirRingVmo,
            ulong dirRingAddr,
            ServiceSession directory,
            ulong appFsRingVmo,
            ulong appFsRingAddr,
            BasaltFs appFs,
            PackageCapability grantedCaps,
            ulong tscHz)
        {
            _ctrlEp = ctrlEp;
            _stdioVmo = stdioVmo;
            _stdioAddr = stdioAddr;
            _dirRingVmo = dirRingVmo;
            _dirRingAddr = dirRingAddr;
            _directory = directory;
            _appFsRingVmo = appFsRingVmo;
            _appFsRingAddr = appFsRingAddr;
            _appFs = appFs;
            GrantedCapabilities = grantedCaps;
            TscHz = tscHz;
        }

        /// <summary>Gets the granted package capability bitmask stamped by Supervisor.</summary>
        public PackageCapability GrantedCapabilities { get; }

        /// <summary>Gets the calibrated platform hardware cycle frequency in Hertz.</summary>
        public ulong TscHz { get; }

        /// <summary>Gets the number of CLI arguments passed to this `KindApp` invocation.</summary>
        public int ArgCount => _stdioAddr != 0UL ? (int)BasaltAbi.ReadU32(_stdioAddr + KindAppStdio.OffArgc) : 0;

        /// <summary>Gets the byte length of the standard input payload supplied to this `KindApp`.</summary>
        public int StdinLength => _stdioAddr != 0UL ? (int)BasaltAbi.ReadU32(_stdioAddr + KindAppStdio.OffStdinLen) : 0;

        /// <summary>Gets the connected capability-pinned `SUP.DIR` directory session.</summary>
        public ServiceSession Directory => _directory;

        /// <summary>Gets the optional scoped `/apps/&lt;id&gt;` filesystem client when `storage.app` is granted, or null.</summary>
        public BasaltFs AppFs => _appFs;

        /// <summary>Performs the standard Supervisor `KindApp` bootstrap handshake on the current task's initial bootstrap endpoint.</summary>
        /// <param name="app">Receives the initialized <see cref="BasaltApp"/> instance on success, or null on failure.</param>
        /// <returns>True when the bootstrap handshake succeeded and the 8 KB `KindAppStdio` magic matched.</returns>
        public static bool TryAttachCurrent(out BasaltApp app)
        {
            return TryAttach(BasaltAbi.GetBootstrapEndpoint(), out app);
        }

        /// <summary>Performs the standard Supervisor `KindApp` bootstrap handshake on <paramref name="ctrlEp"/>.</summary>
        /// <param name="ctrlEp">Bootstrap control endpoint handle passed to `SipMain`.</param>
        /// <param name="app">Receives the initialized <see cref="BasaltApp"/> instance on success, or null on failure.</param>
        /// <returns>True when the bootstrap handshake succeeded and the 8 KB `KindAppStdio` magic matched.</returns>
        public static bool TryAttach(ulong ctrlEp, out BasaltApp app)
        {
            app = null;
            if (ctrlEp == 0UL)
            {
                return false;
            }
            if (!SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ulong stdioVmo) ||
                !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ulong dirEp) ||
                !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ulong dirRingVmo))
            {
                return false;
            }

            ulong stdioVa = BasaltVaAllocator.Allocate(KindAppStdio.StdioVmoBytes);
            ulong dirVa = BasaltVaAllocator.Allocate(4096UL);
            if (stdioVa == 0UL || dirVa == 0UL)
            {
                CleanupBootstrapHandles(stdioVmo, 0UL, dirEp, dirRingVmo, 0UL, 0UL, 0UL, 0UL);
                return false;
            }

            if (BasaltAbi.VmoMap(0UL, stdioVmo, stdioVa, 0UL, KindAppStdio.StdioVmoBytes, MapProt.ReadWrite, out ulong mappedStdio) != BasaltStatus.Ok ||
                BasaltAbi.VmoMap(0UL, dirRingVmo, dirVa, 0UL, 4096UL, MapProt.ReadWrite, out ulong mappedDir) != BasaltStatus.Ok)
            {
                CleanupBootstrapHandles(stdioVmo, stdioVa, dirEp, dirRingVmo, dirVa, 0UL, 0UL, 0UL);
                return false;
            }

            if (BasaltAbi.ReadU64(mappedStdio + 0x00UL) != KindAppStdio.AppStdioMagic)
            {
                CleanupBootstrapHandles(stdioVmo, mappedStdio, dirEp, dirRingVmo, mappedDir, 0UL, 0UL, 0UL);
                return false;
            }

            PackageCapability caps = (PackageCapability)BasaltAbi.ReadU64(mappedStdio + KindAppStdio.OffGrantedCaps);
            ulong rawTsc = BasaltAbi.ReadU64(mappedStdio + KindAppStdio.OffTscHz);
            ulong tscHz = rawTsc >= 1000000UL ? rawTsc : 2000000000UL;
            ulong bootUtcSec = BasaltAbi.ReadU64(mappedStdio + KindAppStdio.OffBootUtcSec);
            ulong bootUtcTsc = BasaltAbi.ReadU64(mappedStdio + KindAppStdio.OffBootUtcTsc);
            uint utcFlags = (uint)BasaltAbi.ReadU64(mappedStdio + KindAppStdio.OffUtcFlags);
            if (bootUtcSec > 0UL)
            {
                UtcWallClock.AnchorFromBootstrap(bootUtcSec, bootUtcTsc, tscHz, utcFlags);
            }
            _ = HardwareCsprng.SeedFromPlatformExt(mappedStdio + KindAppStdio.OffPlatformExt);

            ulong appFsEp = 0UL;
            ulong appFsRingVmo = 0UL;
            ulong mappedAppFs = 0UL;
            BasaltFs appFs = null;

            if ((caps & PackageCapability.StorageApp) != 0UL)
            {
                if (!SipServiceProtocol.RecvHandleBlocking(ctrlEp, out appFsEp) ||
                    !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out appFsRingVmo))
                {
                    CleanupBootstrapHandles(stdioVmo, mappedStdio, dirEp, dirRingVmo, mappedDir, appFsEp, appFsRingVmo, 0UL);
                    return false;
                }
                ulong appFsVa = BasaltVaAllocator.Allocate(4096UL);
                if (appFsVa == 0UL ||
                    BasaltAbi.VmoMap(0UL, appFsRingVmo, appFsVa, 0UL, 4096UL, MapProt.ReadWrite, out mappedAppFs) != BasaltStatus.Ok)
                {
                    if (appFsVa != 0UL)
                    {
                        BasaltVaAllocator.Release(appFsVa, 4096UL);
                    }
                    CleanupBootstrapHandles(stdioVmo, mappedStdio, dirEp, dirRingVmo, mappedDir, appFsEp, appFsRingVmo, 0UL);
                    return false;
                }
                ServiceSession fsSession = ServiceSession.Attach(appFsEp, mappedAppFs, ownsEndpoint: true);
                appFs = BasaltFs.Attach(fsSession, ownsSession: true);
            }

            ServiceSession dirSession = ServiceSession.Attach(dirEp, mappedDir, ownsEndpoint: true);
            BasaltAbi.SetStdioAddress(mappedStdio);
            app = new BasaltApp(
                ctrlEp,
                stdioVmo,
                mappedStdio,
                dirRingVmo,
                mappedDir,
                dirSession,
                appFsRingVmo,
                mappedAppFs,
                appFs,
                caps,
                tscHz);
            return true;
        }

        /// <summary>Copies the UTF-8 bytes of CLI argument <paramref name="index"/> into <paramref name="destination"/>.</summary>
        /// <param name="index">Zero-based argument index.</param>
        /// <param name="destination">Target span receiving argument bytes.</param>
        /// <param name="bytesWritten">Receives the exact byte length written.</param>
        /// <returns>True when the argument exists and fit inside <paramref name="destination"/>.</returns>
        public bool TryGetArg(int index, Span<byte> destination, out int bytesWritten)
        {
            bytesWritten = 0;
            if (_stdioAddr == 0UL || index < 0)
            {
                return false;
            }
            if (!KindAppStdio.TryGetArg(_stdioAddr, (uint)index, out ulong argAddr, out uint argLen))
            {
                return false;
            }
            if ((int)argLen > destination.Length)
            {
                return false;
            }
            for (int i = 0; i < (int)argLen; i++)
            {
                destination[i] = BasaltAbi.ReadU8(argAddr + (ulong)i);
            }
            bytesWritten = (int)argLen;
            return true;
        }

        /// <summary>Compares CLI argument <paramref name="index"/> against an exact ASCII string literal.</summary>
        /// <param name="index">Zero-based argument index.</param>
        /// <param name="expected">Expected ASCII literal.</param>
        /// <returns>True when the argument exists and matches <paramref name="expected"/>.</returns>
        public bool ArgEquals(int index, string expected)
        {
            if (_stdioAddr == 0UL || index < 0 || expected == null)
            {
                return false;
            }
            if (!KindAppStdio.TryGetArg(_stdioAddr, (uint)index, out ulong argAddr, out uint argLen))
            {
                return false;
            }
            return KindAppStdio.ArgEqualsLiteral(argAddr, argLen, expected);
        }

        /// <summary>Copies standard input bytes into <paramref name="destination"/>.</summary>
        /// <param name="destination">Target mutable byte span.</param>
        /// <returns>Exact number of stdin bytes copied.</returns>
        public int ReadStdin(Span<byte> destination)
        {
            if (_stdioAddr == 0UL || destination.Length == 0)
            {
                return 0;
            }
            uint len = BasaltAbi.ReadU32(_stdioAddr + KindAppStdio.OffStdinLen);
            if (len > KindAppStdio.StdinMaxBytes)
            {
                len = KindAppStdio.StdinMaxBytes;
            }
            int toCopy = (int)len > destination.Length ? destination.Length : (int)len;
            for (int i = 0; i < toCopy; i++)
            {
                destination[i] = BasaltAbi.ReadU8(_stdioAddr + KindAppStdio.StdinOffset + (ulong)i);
            }
            return toCopy;
        }

        /// <summary>Appends an ASCII string literal to standard output.</summary>
        /// <param name="text">ASCII text to write.</param>
        public void Write(string text)
        {
            if (_stdioAddr != 0UL && text != null)
            {
                KindAppStdio.AppendStdoutLiteral(_stdioAddr, text);
            }
        }

        /// <summary>Appends a UTF-8 byte span to standard output.</summary>
        /// <param name="utf8">UTF-8 bytes to write.</param>
        public void Write(ReadOnlySpan<byte> utf8)
        {
            if (_stdioAddr == 0UL)
            {
                return;
            }
            for (int i = 0; i < utf8.Length; i++)
            {
                KindAppStdio.AppendStdoutByte(_stdioAddr, utf8[i]);
            }
        }

        /// <summary>Appends an ASCII string literal followed by a newline (`\n`) to standard output.</summary>
        /// <param name="text">ASCII line text.</param>
        public void WriteLine(string text)
        {
            Write(text);
            if (_stdioAddr != 0UL)
            {
                KindAppStdio.AppendStdoutByte(_stdioAddr, (byte)'\n');
            }
        }

        /// <summary>Appends an unsigned 64-bit decimal integer to standard output.</summary>
        /// <param name="value">Unsigned value to format.</param>
        public unsafe void WriteUInt64(ulong value)
        {
            if (_stdioAddr == 0UL)
            {
                return;
            }
            if (value == 0UL)
            {
                KindAppStdio.AppendStdoutByte(_stdioAddr, (byte)'0');
                return;
            }
            byte* digits = stackalloc byte[24];
            int count = 0;
            ulong cur = value;
            while (cur > 0UL && count < 24)
            {
                digits[count++] = (byte)('0' + (cur % 10UL));
                cur /= 10UL;
            }
            for (int i = count - 1; i >= 0; i--)
            {
                KindAppStdio.AppendStdoutByte(_stdioAddr, digits[i]);
            }
        }

        /// <summary>Opens a read-only `FS.ROOT` client rooted at this package's `/pkgs/&lt;id&gt;/` installation directory.</summary>
        /// <param name="packageFs">Receives the connected read-only <see cref="BasaltFs"/> client on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int OpenPackageRootFs(out BasaltFs packageFs)
        {
            return BasaltFs.OpenPackageRoot(_directory, out packageFs);
        }

        /// <summary>Stamps <paramref name="exitCode"/> into the shared stdio VMO and signals completion.</summary>
        /// <param name="exitCode">Signed process exit code (0 indicates success).</param>
        public void Exit(int exitCode)
        {
            if (_stdioAddr != 0UL && !_exited)
            {
                KindAppStdio.MarkExited(_stdioAddr, exitCode);
                _exited = true;
            }
        }

        /// <summary>Ensures an exit status is recorded, closes all owned sessions, and unmaps/revokes bootstrap VMOs.</summary>
        public void Dispose()
        {
            if (!_exited && _stdioAddr != 0UL)
            {
                KindAppStdio.MarkExited(_stdioAddr, 0);
                _exited = true;
            }

            if (_appFs != null)
            {
                _appFs.Dispose();
                _appFs = null;
            }
            if (_directory != null)
            {
                _directory.Dispose();
                _directory = null;
            }

            if (_appFsRingVmo != 0UL)
            {
                if (_appFsRingAddr != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, _appFsRingVmo, _appFsRingAddr, 0UL, 4096UL);
                    BasaltVaAllocator.Release(_appFsRingAddr, 4096UL);
                }
                _ = BasaltAbi.CapRevoke(_appFsRingVmo, 1UL);
                _appFsRingVmo = 0UL;
                _appFsRingAddr = 0UL;
            }
            if (_dirRingVmo != 0UL)
            {
                if (_dirRingAddr != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, _dirRingVmo, _dirRingAddr, 0UL, 4096UL);
                    BasaltVaAllocator.Release(_dirRingAddr, 4096UL);
                }
                _ = BasaltAbi.CapRevoke(_dirRingVmo, 1UL);
                _dirRingVmo = 0UL;
                _dirRingAddr = 0UL;
            }
            if (_stdioVmo != 0UL)
            {
                BasaltAbi.SetStdioAddress(0UL);
                if (_stdioAddr != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, _stdioVmo, _stdioAddr, 0UL, KindAppStdio.StdioVmoBytes);
                    BasaltVaAllocator.Release(_stdioAddr, KindAppStdio.StdioVmoBytes);
                }
                _ = BasaltAbi.CapRevoke(_stdioVmo, 1UL);
                _stdioVmo = 0UL;
                _stdioAddr = 0UL;
            }
            _ = _ctrlEp;
        }

        /// <summary>Cleans up partial bootstrap handles if <see cref="TryAttach"/> fails partway through.</summary>
        /// <param name="stdioVmo">Stdio VMO handle.</param>
        /// <param name="stdioAddr">Mapped stdio virtual address, or 0.</param>
        /// <param name="dirEp">Directory endpoint handle.</param>
        /// <param name="dirRingVmo">Directory ring VMO handle.</param>
        /// <param name="dirAddr">Mapped directory ring address, or 0.</param>
        /// <param name="appFsEp">App FS endpoint handle, or 0.</param>
        /// <param name="appFsRingVmo">App FS ring VMO handle, or 0.</param>
        /// <param name="appFsAddr">Mapped App FS ring address, or 0.</param>
        private static void CleanupBootstrapHandles(
            ulong stdioVmo,
            ulong stdioAddr,
            ulong dirEp,
            ulong dirRingVmo,
            ulong dirAddr,
            ulong appFsEp,
            ulong appFsRingVmo,
            ulong appFsAddr)
        {
            if (appFsEp != 0UL)
            {
                _ = BasaltAbi.CapRevoke(appFsEp, 0UL);
            }
            if (appFsRingVmo != 0UL)
            {
                if (appFsAddr != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, appFsRingVmo, appFsAddr, 0UL, 4096UL);
                    BasaltVaAllocator.Release(appFsAddr, 4096UL);
                }
                _ = BasaltAbi.CapRevoke(appFsRingVmo, 1UL);
            }
            if (dirEp != 0UL)
            {
                _ = BasaltAbi.CapRevoke(dirEp, 0UL);
            }
            if (dirRingVmo != 0UL)
            {
                if (dirAddr != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, dirRingVmo, dirAddr, 0UL, 4096UL);
                    BasaltVaAllocator.Release(dirAddr, 4096UL);
                }
                _ = BasaltAbi.CapRevoke(dirRingVmo, 1UL);
            }
            if (stdioVmo != 0UL)
            {
                if (stdioAddr != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, stdioVmo, stdioAddr, 0UL, KindAppStdio.StdioVmoBytes);
                    BasaltVaAllocator.Release(stdioAddr, KindAppStdio.StdioVmoBytes);
                }
                _ = BasaltAbi.CapRevoke(stdioVmo, 1UL);
            }
        }
    }
}
