using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk
{
    /// <summary>Decoded incoming client RPC request passed to <see cref="IServiceRequestHandler.HandleRequest"/>.</summary>
    public readonly struct ServiceRequest
    {
        /// <summary>Zero-based client session slot index.</summary>
        public readonly int ClientSlot;

        /// <summary>Client channel endpoint handle (used for linear handle send/receive).</summary>
        public readonly ulong ClientEndpoint;

        /// <summary>Mapped 4 KB virtual base address of the client session ring.</summary>
        public readonly ulong ClientRingAddress;

        /// <summary>RPC operation code.</summary>
        public readonly uint OpCode;

        /// <summary>Request flags bitmask.</summary>
        public readonly uint Flags;

        /// <summary>Monotonic client request correlation ID.</summary>
        public readonly ulong RequestId;

        /// <summary>First 64-bit request argument.</summary>
        public readonly ulong Arg0;

        /// <summary>Second 64-bit request argument.</summary>
        public readonly ulong Arg1;

        /// <summary>Third 64-bit request argument.</summary>
        public readonly ulong Arg2;

        /// <summary>Fourth 64-bit request argument.</summary>
        public readonly ulong Arg3;

        /// <summary>First inline name word or ring path offset.</summary>
        public readonly ulong Name0;

        /// <summary>Second inline name word or ring path length.</summary>
        public readonly ulong Name1;

        /// <summary>Caller package capability mask stamped by Supervisor during `CtrlOpAcceptClient`.</summary>
        public readonly PackageCapability CallerCapabilities;

        /// <summary>True when `CtrlOpAcceptClient` stamped bit 31 (<see cref="SipServiceProtocol.CallerCapPrivileged"/>).</summary>
        public readonly bool IsPrivilegedCaller;

        /// <summary>Initializes a decoded client service request without caller capability metadata.</summary>
        /// <param name="clientSlot">Client session slot index.</param>
        /// <param name="clientEndpoint">Client endpoint handle.</param>
        /// <param name="clientRingAddress">Mapped client ring virtual base.</param>
        /// <param name="opCode">RPC opcode.</param>
        /// <param name="flags">Request flags.</param>
        /// <param name="requestId">Client correlation ID.</param>
        /// <param name="arg0">Argument 0.</param>
        /// <param name="arg1">Argument 1.</param>
        /// <param name="arg2">Argument 2.</param>
        /// <param name="arg3">Argument 3.</param>
        /// <param name="name0">Name word 0 or ring path offset.</param>
        /// <param name="name1">Name word 1 or ring path length.</param>
        public ServiceRequest(
            int clientSlot,
            ulong clientEndpoint,
            ulong clientRingAddress,
            uint opCode,
            uint flags,
            ulong requestId,
            ulong arg0,
            ulong arg1,
            ulong arg2,
            ulong arg3,
            ulong name0,
            ulong name1)
            : this(
                clientSlot,
                clientEndpoint,
                clientRingAddress,
                opCode,
                flags,
                requestId,
                arg0,
                arg1,
                arg2,
                arg3,
                name0,
                name1,
                PackageCapability.None,
                isPrivilegedCaller: false)
        {
        }

        /// <summary>Initializes a decoded client service request carrying Supervisor-stamped caller capability metadata.</summary>
        /// <param name="clientSlot">Client session slot index.</param>
        /// <param name="clientEndpoint">Client endpoint handle.</param>
        /// <param name="clientRingAddress">Mapped client ring virtual base.</param>
        /// <param name="opCode">RPC opcode.</param>
        /// <param name="flags">Request flags.</param>
        /// <param name="requestId">Client correlation ID.</param>
        /// <param name="arg0">Argument 0.</param>
        /// <param name="arg1">Argument 1.</param>
        /// <param name="arg2">Argument 2.</param>
        /// <param name="arg3">Argument 3.</param>
        /// <param name="name0">Name word 0 or ring path offset.</param>
        /// <param name="name1">Name word 1 or ring path length.</param>
        /// <param name="callerCapabilities">Granted caller package capability bits.</param>
        /// <param name="isPrivilegedCaller">True when invoked by a privileged Base OS or Supervisor caller.</param>
        public ServiceRequest(
            int clientSlot,
            ulong clientEndpoint,
            ulong clientRingAddress,
            uint opCode,
            uint flags,
            ulong requestId,
            ulong arg0,
            ulong arg1,
            ulong arg2,
            ulong arg3,
            ulong name0,
            ulong name1,
            PackageCapability callerCapabilities,
            bool isPrivilegedCaller)
        {
            ClientSlot = clientSlot;
            ClientEndpoint = clientEndpoint;
            ClientRingAddress = clientRingAddress;
            OpCode = opCode;
            Flags = flags;
            RequestId = requestId;
            Arg0 = arg0;
            Arg1 = arg1;
            Arg2 = arg2;
            Arg3 = arg3;
            Name0 = name0;
            Name1 = name1;
            CallerCapabilities = callerCapabilities;
            IsPrivilegedCaller = isPrivilegedCaller;
        }

        /// <summary>Validates that a ring-staged path slice (<paramref name="offset"/>, <paramref name="length"/>) lies strictly inside the 4 KB session ring without 64-bit wraparound.</summary>
        /// <param name="offset">Ring byte offset (`Name0`).</param>
        /// <param name="length">Requested path byte length (`Name1`).</param>
        /// <returns>True when the slice is non-empty, bounded by <see cref="SipServiceProtocol.RingPathMaxBytes"/>, and fits within bytes `RingPathOffset..4095`.</returns>
        public static bool IsValidRingPathRange(ulong offset, ulong length)
        {
            return offset >= SipServiceProtocol.RingPathOffset &&
                offset < 4096UL &&
                length > 0UL &&
                length <= SipServiceProtocol.RingPathMaxBytes &&
                length <= (4096UL - offset);
        }

        /// <summary>Reads a UTF-8 ring path staged inside the client ring when `FsFlagRingPath` is set.</summary>
        /// <param name="destination">Target mutable byte span.</param>
        /// <param name="bytesRead">Receives exact bytes copied.</param>
        /// <returns>True when the path offset and length were valid and fit in <paramref name="destination"/>.</returns>
        public bool TryReadRingPath(Span<byte> destination, out int bytesRead)
        {
            bytesRead = 0;
            if (ClientRingAddress == 0UL || !IsValidRingPathRange(Name0, Name1) || (int)Name1 > destination.Length)
            {
                return false;
            }
            for (int i = 0; i < (int)Name1; i++)
            {
                destination[i] = BasaltAbi.ReadU8(ClientRingAddress + Name0 + (ulong)i);
            }
            bytesRead = (int)Name1;
            return true;
        }
    }

    /// <summary>Callback contract implemented by Ring-3 `KindService` and `KindDriver` packages hosted inside <see cref="BasaltServiceHost"/>.</summary>
    public interface IServiceRequestHandler
    {
        /// <summary>Handles one decoded client RPC request and returns a structured <see cref="RpcReply"/>.</summary>
        /// <param name="request">Decoded client request.</param>
        /// <returns>Structured 4-word reply pushed back to the caller.</returns>
        RpcReply HandleRequest(ServiceRequest request);

        /// <summary>Optional hook invoked on each event loop iteration before sleeping, returning true if work was done.</summary>
        /// <param name="host">Active <see cref="BasaltServiceHost"/> instance.</param>
        /// <returns>True when the host should re-poll immediately without sleeping.</returns>
        bool OnPoll(BasaltServiceHost host);

        /// <summary>Optional hook invoked when client slot <paramref name="clientSlot"/> disconnects or is closed.</summary>
        /// <param name="clientSlot">Zero-based disconnected client slot index.</param>
        void OnClientDisconnected(int clientSlot);
    }

    /// <summary>Optional lifecycle extension interface invoked by <see cref="BasaltServiceHost"/> on shutdown and extra handle closure.</summary>
    public interface IServiceLifecycleHandler
    {
        /// <summary>Invoked right before replying to `CtrlOpShutdown`, allowing hardware reset and telemetry return.</summary>
        /// <param name="host">Active <see cref="BasaltServiceHost"/> instance.</param>
        /// <returns>64-bit telemetry word returned in `CtrlOpShutdown` reply `Res0`.</returns>
        ulong OnShutdown(BasaltServiceHost host);

        /// <summary>Invoked when a registered extra wait handle reports `PeerClosed`, `Revoked`, or `HandleMoved`.</summary>
        /// <param name="host">Active <see cref="BasaltServiceHost"/> instance.</param>
        /// <param name="handle">Closed capability handle already removed from the host.</param>
        void OnExtraHandleClosed(BasaltServiceHost host, ulong handle);
    }

    /// <summary>Complete Ring-3 service host runtime powered by a Ring-0 O(1) <see cref="EventPort"/> with dynamically growable client and wait-handle tables.</summary>
    public sealed class BasaltServiceHost : IDisposable
    {
        /// <summary>Initial client table capacity when bootstrapping with unlimited scaling.</summary>
        private const int InitialClientCapacity = 16;

        /// <summary>Initial extra wait-handle array capacity.</summary>
        private const int InitialExtraCapacity = 16;

        /// <summary>Maximum RPC requests drained per client session per turn to avoid starvation.</summary>
        private const int MaxRequestsPerTurn = 16;

        /// <summary>High-order correlation key identifying the Supervisor control endpoint.</summary>
        private const ulong KeyCtrl = 0x0001_0000_0000_0000UL;

        /// <summary>High-order correlation key prefix identifying client endpoint slots.</summary>
        private const ulong KeyClientBase = 0x0002_0000_0000_0000UL;

        /// <summary>High-order correlation key prefix identifying extra wait handles.</summary>
        private const ulong KeyExtraBase = 0x0003_0000_0000_0000UL;

        /// <summary>Bitmask extracting the correlation key category prefix.</summary>
        private const ulong KeyCategoryMask = 0xFFFF_0000_0000_0000UL;

        /// <summary>Bootstrap Supervisor control channel endpoint handle.</summary>
        private readonly ulong _ctrlEp;

        /// <summary>Owned 4 KB Supervisor control ring VMO handle.</summary>
        private ulong _ctrlRingVmo;

        /// <summary>Mapped virtual base of the 4 KB Supervisor control ring.</summary>
        private ulong _ctrlRingAddr;

        /// <summary>Owned 4 KB `SUP.DIR` ring VMO handle.</summary>
        private ulong _dirRingVmo;

        /// <summary>Mapped virtual base of the 4 KB `SUP.DIR` ring.</summary>
        private ulong _dirRingAddr;

        /// <summary>Owned 4 KB scoped `/apps/&lt;id&gt;` ring VMO handle, or 0.</summary>
        private ulong _appFsRingVmo;

        /// <summary>Mapped virtual base of the 4 KB scoped `/apps/&lt;id&gt;` ring, or 0.</summary>
        private ulong _appFsRingAddr;

        /// <summary>Connected `SUP.DIR` service session.</summary>
        private ServiceSession _directory;

        /// <summary>Optional scoped `/apps/&lt;id&gt;` filesystem client.</summary>
        private BasaltFs _appFs;

        /// <summary>Ring-0 O(1) Event Port multiplexing control, client, and extra handles.</summary>
        private EventPort _eventPort;

        /// <summary>Optional caller-specified maximum client cap (0 = unlimited growable).</summary>
        private readonly int _clientLimit;

        /// <summary>Active client channel endpoints.</summary>
        private ulong[] _clientEps;

        /// <summary>Active client 4 KB ring VMO handles.</summary>
        private ulong[] _clientRingVmos;

        /// <summary>Mapped virtual base addresses for active client 4 KB session rings.</summary>
        private ulong[] _clientRingAddrs;

        /// <summary>Raw Supervisor-stamped caller capability word per client slot.</summary>
        private ulong[] _clientCallerCaps;

        /// <summary>Non-zero 24-bit generation tags paired with <see cref="_clientEps"/> to prevent stale Event Port key aliasing.</summary>
        private uint[] _clientGens;

        /// <summary>Monotonic generator for 24-bit client slot Event Port generations.</summary>
        private uint _nextClientGen = 1U;

        /// <summary>Registered extra wait handles (IRQ events, external bridge endpoints, threads).</summary>
        private ulong[] _extraHandles;

        /// <summary>Monotonic correlation IDs paired with <see cref="_extraHandles"/> to eliminate swap aliasing.</summary>
        private uint[] _extraIds;

        /// <summary>Active count of registered extra wait handles.</summary>
        private int _extraHandleCount;

        /// <summary>Monotonic generator for extra wait-handle Event Port correlation IDs.</summary>
        private uint _nextExtraId = 1U;

        /// <summary>True once <see cref="SignalReady"/> has notified Supervisor.</summary>
        private bool _readySignaled;

        /// <summary>True while <see cref="Run"/> should continue serving requests.</summary>
        private bool _running;

        /// <summary>Initializes a bootstrapped service host instance.</summary>
        /// <param name="ctrlEp">Supervisor control endpoint.</param>
        /// <param name="ctrlRingVmo">Control ring VMO handle.</param>
        /// <param name="ctrlRingAddr">Mapped control ring virtual address.</param>
        /// <param name="dirRingVmo">Directory ring VMO handle.</param>
        /// <param name="dirRingAddr">Mapped directory ring virtual address.</param>
        /// <param name="directory">Attached `SUP.DIR` session.</param>
        /// <param name="appFsRingVmo">Optional scoped FS ring VMO handle.</param>
        /// <param name="appFsRingAddr">Optional scoped FS ring virtual address.</param>
        /// <param name="appFs">Optional scoped `/apps/&lt;id&gt;` filesystem client.</param>
        /// <param name="eventPort">Owned <see cref="EventPort"/>.</param>
        /// <param name="grantedCaps">Granted package capabilities.</param>
        /// <param name="tscHz">Calibrated TSC frequency in Hertz.</param>
        /// <param name="clientLimit">Optional explicit client limit (0 = unlimited growable).</param>
        private BasaltServiceHost(
            ulong ctrlEp,
            ulong ctrlRingVmo,
            ulong ctrlRingAddr,
            ulong dirRingVmo,
            ulong dirRingAddr,
            ServiceSession directory,
            ulong appFsRingVmo,
            ulong appFsRingAddr,
            BasaltFs appFs,
            EventPort eventPort,
            PackageCapability grantedCaps,
            ulong tscHz,
            int clientLimit)
        {
            _ctrlEp = ctrlEp;
            _ctrlRingVmo = ctrlRingVmo;
            _ctrlRingAddr = ctrlRingAddr;
            _dirRingVmo = dirRingVmo;
            _dirRingAddr = dirRingAddr;
            _directory = directory;
            _appFsRingVmo = appFsRingVmo;
            _appFsRingAddr = appFsRingAddr;
            _appFs = appFs;
            _eventPort = eventPort;
            GrantedCapabilities = grantedCaps;
            TscHz = tscHz;
            _clientLimit = clientLimit;
            int initialCap = clientLimit > 0 && clientLimit < InitialClientCapacity ? clientLimit : InitialClientCapacity;
            _clientEps = new ulong[initialCap];
            _clientRingVmos = new ulong[initialCap];
            _clientRingAddrs = new ulong[initialCap];
            _clientCallerCaps = new ulong[initialCap];
            _clientGens = new uint[initialCap];
            _extraHandles = new ulong[InitialExtraCapacity];
            _extraIds = new uint[InitialExtraCapacity];
            _extraHandleCount = 0;
            _readySignaled = false;
            _running = true;
            PollIntervalMs = 0UL;
        }

        /// <summary>Gets the granted package capability bitmask stamped by Supervisor.</summary>
        public PackageCapability GrantedCapabilities { get; }

        /// <summary>Gets the calibrated platform hardware cycle frequency in Hertz.</summary>
        public ulong TscHz { get; }

        /// <summary>Gets the initial Unix UTC epoch seconds stamped by Supervisor at service bootstrap, or 0 if unavailable.</summary>
        public ulong BootUtcSeconds { get; private set; }

        /// <summary>Gets the UTC clock source bitmask stamped by Supervisor at service bootstrap.</summary>
        public uint UtcSourceFlags { get; private set; }

        /// <summary>Gets the connected capability-pinned `SUP.DIR` directory session.</summary>
        public ServiceSession Directory => _directory;

        /// <summary>Gets the optional scoped `/apps/&lt;id&gt;` filesystem client when `storage.app` is granted, or null.</summary>
        public BasaltFs AppFs => _appFs;

        /// <summary>Gets or sets the optional periodic wake interval in milliseconds (`0` = pure tickless wait with no periodic timer).</summary>
        public ulong PollIntervalMs { get; set; }

        /// <summary>Returns the Supervisor-stamped package capability mask for active client <paramref name="clientSlot"/>.</summary>
        /// <param name="clientSlot">Zero-based client session slot index.</param>
        /// <returns>Granted caller package capability flags (excluding bit 31 privileged flag).</returns>
        public PackageCapability GetClientCallerCapabilities(int clientSlot)
        {
            if (clientSlot < 0 || clientSlot >= _clientCallerCaps.Length)
            {
                return PackageCapability.None;
            }
            return (PackageCapability)(uint)(_clientCallerCaps[clientSlot] & ~SipServiceProtocol.CallerCapPrivileged);
        }

        /// <summary>Reports whether active client <paramref name="clientSlot"/> holds the Supervisor privileged-caller flag.</summary>
        /// <param name="clientSlot">Zero-based client session slot index.</param>
        /// <returns>True when bit 31 (<see cref="SipServiceProtocol.CallerCapPrivileged"/>) was stamped.</returns>
        public bool IsClientPrivileged(int clientSlot)
        {
            if (clientSlot < 0 || clientSlot >= _clientCallerCaps.Length)
            {
                return false;
            }
            return (_clientCallerCaps[clientSlot] & SipServiceProtocol.CallerCapPrivileged) != 0UL;
        }

        /// <summary>Performs the standard Supervisor `KindService`/`KindDriver` bootstrap handshake and returns the host, or null on failure.</summary>
        /// <param name="ctrlEp">Bootstrap control endpoint handle passed to `SipMain`.</param>
        /// <param name="maxClients">Optional client limit (`0` = unlimited dynamically growable).</param>
        /// <returns>Initialized <see cref="BasaltServiceHost"/>, or null if bootstrap failed.</returns>
        public static BasaltServiceHost Bootstrap(ulong ctrlEp, int maxClients = 0)
        {
            return TryBootstrap(ctrlEp, out BasaltServiceHost host, maxClients) ? host : null;
        }

        /// <summary>Performs the standard Supervisor `KindService`/`KindDriver` bootstrap handshake on <paramref name="ctrlEp"/>.</summary>
        /// <param name="ctrlEp">Bootstrap control endpoint handle passed to `SipMain`.</param>
        /// <param name="host">Receives the initialized <see cref="BasaltServiceHost"/> on success, or null.</param>
        /// <param name="maxClients">Optional client limit (`0` = unlimited dynamically growable).</param>
        /// <returns>True when the bootstrap handshake succeeded.</returns>
        public static bool TryBootstrap(ulong ctrlEp, out BasaltServiceHost host, int maxClients = 0)
        {
            host = null;
            if (ctrlEp == 0UL)
            {
                return false;
            }
            int effectiveLimit = maxClients < 0 ? 0 : maxClients;

            ulong ctrlRingVmo = 0UL;
            ulong dirEp = 0UL;
            ulong dirRingVmo = 0UL;
            ulong ctrlVa = 0UL;
            ulong dirVa = 0UL;
            ulong mappedCtrl = 0UL;
            ulong mappedDir = 0UL;
            ulong appFsEp = 0UL;
            ulong appFsRingVmo = 0UL;
            ulong appFsVa = 0UL;
            ulong mappedAppFs = 0UL;
            EventPort eventPort = null;

            if (!SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ctrlRingVmo) ||
                !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out dirEp) ||
                !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out dirRingVmo))
            {
                CleanupPartialBootstrap(ctrlRingVmo, dirEp, dirRingVmo, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, null);
                return false;
            }

            ctrlVa = BasaltVaAllocator.Allocate(4096UL);
            dirVa = BasaltVaAllocator.Allocate(4096UL);
            if (ctrlVa == 0UL || dirVa == 0UL)
            {
                CleanupPartialBootstrap(ctrlRingVmo, dirEp, dirRingVmo, ctrlVa, dirVa, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, null);
                return false;
            }

            if (BasaltAbi.VmoMap(0UL, ctrlRingVmo, ctrlVa, 0UL, 4096UL, MapProt.ReadWrite, out mappedCtrl) != BasaltStatus.Ok ||
                BasaltAbi.VmoMap(0UL, dirRingVmo, dirVa, 0UL, 4096UL, MapProt.ReadWrite, out mappedDir) != BasaltStatus.Ok)
            {
                CleanupPartialBootstrap(ctrlRingVmo, dirEp, dirRingVmo, ctrlVa, dirVa, mappedCtrl, mappedDir, 0UL, 0UL, 0UL, 0UL, null);
                return false;
            }

            PackageCapability caps = (PackageCapability)BasaltAbi.ReadU64(mappedCtrl + 0x10UL);
            ulong rawTsc = BasaltAbi.ReadU64(mappedCtrl + 0x28UL);
            ulong tscHz = rawTsc >= 1000000UL ? rawTsc : 2000000000UL;
            ulong bootUtcSec = BasaltAbi.ReadU64(mappedCtrl + 0x30UL);
            ulong bootUtcTsc = BasaltAbi.ReadU64(mappedCtrl + 0x38UL);
            uint utcFlags = (uint)BasaltAbi.ReadU64(mappedCtrl + 0x40UL);
            if (bootUtcSec > 0UL)
            {
                UtcWallClock.AnchorFromBootstrap(bootUtcSec, bootUtcTsc, tscHz, utcFlags);
            }
            _ = HardwareCsprng.SeedFromPlatformExt(mappedCtrl + SipServiceProtocol.PlatformExtCtrlRingOffset);

            if (EventPort.Create(out eventPort) != BasaltStatus.Ok ||
                eventPort.Bind(ctrlEp, KeyCtrl) != BasaltStatus.Ok)
            {
                CleanupPartialBootstrap(ctrlRingVmo, dirEp, dirRingVmo, ctrlVa, dirVa, mappedCtrl, mappedDir, 0UL, 0UL, 0UL, 0UL, eventPort);
                return false;
            }

            BasaltFs appFs = null;
            if ((caps & PackageCapability.StorageApp) != 0UL)
            {
                if (!SipServiceProtocol.RecvHandleBlocking(ctrlEp, out appFsEp) ||
                    !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out appFsRingVmo))
                {
                    CleanupPartialBootstrap(ctrlRingVmo, dirEp, dirRingVmo, ctrlVa, dirVa, mappedCtrl, mappedDir, appFsEp, appFsRingVmo, 0UL, 0UL, eventPort);
                    return false;
                }
                appFsVa = BasaltVaAllocator.Allocate(4096UL);
                if (appFsVa == 0UL ||
                    BasaltAbi.VmoMap(0UL, appFsRingVmo, appFsVa, 0UL, 4096UL, MapProt.ReadWrite, out mappedAppFs) != BasaltStatus.Ok)
                {
                    CleanupPartialBootstrap(ctrlRingVmo, dirEp, dirRingVmo, ctrlVa, dirVa, mappedCtrl, mappedDir, appFsEp, appFsRingVmo, appFsVa, mappedAppFs, eventPort);
                    return false;
                }
                ServiceSession fsSession = ServiceSession.Attach(appFsEp, mappedAppFs, ownsEndpoint: true);
                appFs = BasaltFs.Attach(fsSession, ownsSession: true);
            }

            ServiceSession dirSession = ServiceSession.Attach(dirEp, mappedDir, ownsEndpoint: true);
            host = new BasaltServiceHost(
                ctrlEp,
                ctrlRingVmo,
                mappedCtrl,
                dirRingVmo,
                mappedDir,
                dirSession,
                appFsRingVmo,
                mappedAppFs,
                appFs,
                eventPort,
                caps,
                tscHz,
                effectiveLimit);
            host.BootUtcSeconds = bootUtcSec;
            host.UtcSourceFlags = utcFlags;
            return true;
        }

        /// <summary>Initializes the Supervisor control ring and signals readiness (`CtrlRing + 0x20 = 1`) to Supervisor.</summary>
        public void SignalReady()
        {
            if (_readySignaled || _ctrlRingAddr == 0UL)
            {
                return;
            }
            SipServiceProtocol.InitSessionRing(_ctrlRingAddr, 1U);
            BasaltAbi.WriteU64(_ctrlRingAddr + 0x20UL, 1UL);
            BasaltAbi.MemoryFence();
            _ = BasaltAbi.RingSignal(_ctrlEp);
            _readySignaled = true;
        }

        /// <summary>Reports a fatal startup or runtime error code (`CtrlRing + 0x20`) to Supervisor and wakes it.</summary>
        /// <param name="errorCode">Non-zero diagnostic failure code (defaults to `0xDEAD0001` when 0).</param>
        public void SignalFailure(ulong errorCode)
        {
            if (_ctrlRingAddr == 0UL || _ctrlEp == 0UL)
            {
                return;
            }
            BasaltAbi.WriteU64(_ctrlRingAddr + 0x20UL, errorCode != 0UL ? errorCode : 0xDEAD0001UL);
            BasaltAbi.MemoryFence();
            _ = BasaltAbi.RingSignal(_ctrlEp);
        }

        /// <summary>Registers an additional kernel waitable handle on the host's O(1) <see cref="EventPort"/>.</summary>
        /// <param name="handle">Kernel waitable capability handle (Channel, IrqEvent, or Thread).</param>
        /// <returns>True when registered cleanly.</returns>
        public bool AddWaitHandle(ulong handle)
        {
            if (handle == 0UL || _eventPort == null)
            {
                return false;
            }
            for (int i = 0; i < _extraHandleCount; i++)
            {
                if (_extraHandles[i] == handle)
                {
                    return true;
                }
            }
            uint extraId = _nextExtraId++;
            if (extraId == 0U)
            {
                extraId = _nextExtraId++;
            }
            if (_eventPort.Bind(handle, KeyExtraBase | extraId) != BasaltStatus.Ok)
            {
                return false;
            }
            if (_extraHandleCount >= _extraHandles.Length)
            {
                int nextCap = _extraHandles.Length * 2;
                ulong[] nextHandles = new ulong[nextCap];
                uint[] nextIds = new uint[nextCap];
                for (int i = 0; i < _extraHandleCount; i++)
                {
                    nextHandles[i] = _extraHandles[i];
                    nextIds[i] = _extraIds[i];
                }
                _extraHandles = nextHandles;
                _extraIds = nextIds;
            }
            _extraHandles[_extraHandleCount] = handle;
            _extraIds[_extraHandleCount] = extraId;
            _extraHandleCount++;
            return true;
        }

        /// <summary>Removes a previously registered wait handle from the host's <see cref="EventPort"/>.</summary>
        /// <param name="handle">Kernel waitable capability handle to remove.</param>
        public void RemoveWaitHandle(ulong handle)
        {
            for (int i = 0; i < _extraHandleCount; i++)
            {
                if (_extraHandles[i] == handle)
                {
                    if (_eventPort != null)
                    {
                        _ = _eventPort.Unbind(handle);
                    }
                    _extraHandleCount--;
                    _extraHandles[i] = _extraHandles[_extraHandleCount];
                    _extraIds[i] = _extraIds[_extraHandleCount];
                    _extraHandles[_extraHandleCount] = 0UL;
                    _extraIds[_extraHandleCount] = 0U;
                    return;
                }
            }
        }

        /// <summary>Requests the service loop inside <see cref="Run"/> to exit cleanly after the current iteration.</summary>
        public void RequestStop()
        {
            _running = false;
        }

        /// <summary>Sends a deferred RPC reply to active client <paramref name="clientSlot"/> for correlation ID <paramref name="requestId"/>.</summary>
        /// <param name="clientSlot">Zero-based client session slot index.</param>
        /// <param name="requestId">Original request correlation ID from <see cref="ServiceRequest.RequestId"/>.</param>
        /// <param name="reply">Completed four-word RPC reply.</param>
        /// <returns>True when the client slot is still open and the response was written and signaled.</returns>
        public bool TrySendReply(int clientSlot, ulong requestId, RpcReply reply)
        {
            if (clientSlot < 0 || clientSlot >= _clientEps.Length || reply.IsDeferred)
            {
                return false;
            }
            ulong ep = _clientEps[clientSlot];
            ulong ring = _clientRingAddrs[clientSlot];
            if (ep == 0UL || ring == 0UL)
            {
                return false;
            }
            return SipServiceProtocol.PushResponseAndSignal(
                ep,
                ring,
                reply.Status,
                requestId,
                reply.Res0,
                reply.Res1,
                reply.Res2,
                reply.Res3);
        }

        /// <summary>Runs the O(1) Event Port service loop until shutdown is requested or the Supervisor control channel closes.</summary>
        /// <param name="handler">Application or driver request handler implementation.</param>
        public void Run(IServiceRequestHandler handler)
        {
            if (handler == null)
            {
                return;
            }
            if (!_readySignaled)
            {
                SignalReady();
            }

            IServiceLifecycleHandler lifecycle = handler as IServiceLifecycleHandler;
            EventPortPacket[] packetStorage = new EventPortPacket[64];
            bool needFullScan = true;

            while (_running)
            {
                bool didWork = handler.OnPoll(this);
                if (!_running)
                {
                    break;
                }

                if (needFullScan)
                {
                    needFullScan = false;
                    if (DrainSupervisorControl(lifecycle))
                    {
                        didWork = true;
                    }
                    if (!_running)
                    {
                        break;
                    }
                    for (int c = 0; c < _clientEps.Length; c++)
                    {
                        if (_clientEps[c] == 0UL)
                        {
                            continue;
                        }
                        if (BasaltAbi.FastChannelPoll(_clientEps[c]) == (long)BasaltStatus.PeerClosed)
                        {
                            CloseClientSlot(c, handler);
                            didWork = true;
                            continue;
                        }
                        if (DrainClient(c, handler, out bool hitCap))
                        {
                            didWork = true;
                            if (hitCap)
                            {
                                needFullScan = true;
                            }
                        }
                        if (_clientEps[c] != 0UL && BasaltAbi.FastChannelPoll(_clientEps[c]) == (long)BasaltStatus.PeerClosed)
                        {
                            CloseClientSlot(c, handler);
                            didWork = true;
                        }
                    }
                }

                if (didWork || !_running)
                {
                    continue;
                }

                ulong timeoutTicks = PollIntervalMs > 0UL
                    ? (TscHz / 1000UL) * PollIntervalMs
                    : BasaltAbi.NoDeadline;
                BasaltStatus wSt = WaitEventPortBatch(timeoutTicks, packetStorage, out int pktCount, out bool overflowed);
                if (wSt == BasaltStatus.PeerClosed)
                {
                    break;
                }
                if (wSt == BasaltStatus.TimedOut)
                {
                    continue;
                }
                if (wSt != BasaltStatus.Ok)
                {
                    break;
                }
                if (overflowed)
                {
                    needFullScan = true;
                    for (int i = 0; i < pktCount && _running; i++)
                    {
                        ulong key = packetStorage[i].UserKey;
                        PortEvents ev = (PortEvents)packetStorage[i].Events;
                        if ((key & KeyCategoryMask) == KeyExtraBase &&
                            (ev & (PortEvents.PeerClosed | PortEvents.Revoked | PortEvents.HandleMoved)) != 0)
                        {
                            uint extraId = (uint)(key & 0xFFFFFFFFUL);
                            ulong closed = RemoveExtraById(extraId);
                            if (closed != 0UL && lifecycle != null)
                            {
                                lifecycle.OnExtraHandleClosed(this, closed);
                            }
                        }
                    }
                    continue;
                }

                for (int i = 0; i < pktCount && _running; i++)
                {
                    ulong key = packetStorage[i].UserKey;
                    PortEvents ev = (PortEvents)packetStorage[i].Events;
                    if (key == KeyCtrl)
                    {
                        if ((ev & (PortEvents.PeerClosed | PortEvents.Revoked)) != 0 &&
                            BasaltAbi.FastChannelPoll(_ctrlEp) == (long)BasaltStatus.PeerClosed)
                        {
                            _running = false;
                        }
                        else
                        {
                            _ = DrainSupervisorControl(lifecycle);
                            if (_running && (ev & (PortEvents.PeerClosed | PortEvents.Revoked)) != 0 &&
                                BasaltAbi.FastChannelPoll(_ctrlEp) == (long)BasaltStatus.PeerClosed)
                            {
                                _running = false;
                            }
                        }
                    }
                    else if ((key & KeyCategoryMask) == KeyClientBase)
                    {
                        int slot = (int)(key & 0xFFFFFFUL);
                        uint gen = (uint)((key >> 24) & 0xFFFFFFUL);
                        if (slot >= 0 && slot < _clientEps.Length && _clientEps[slot] != 0UL && _clientGens[slot] == gen)
                        {
                            if ((ev & (PortEvents.PeerClosed | PortEvents.Revoked | PortEvents.HandleMoved)) != 0 ||
                                BasaltAbi.FastChannelPoll(_clientEps[slot]) == (long)BasaltStatus.PeerClosed)
                            {
                                CloseClientSlot(slot, handler);
                                continue;
                            }
                            _ = DrainClient(slot, handler, out bool hitCap);
                            if (hitCap)
                            {
                                needFullScan = true;
                            }
                            if (_clientEps[slot] != 0UL &&
                                BasaltAbi.FastChannelPoll(_clientEps[slot]) == (long)BasaltStatus.PeerClosed)
                            {
                                CloseClientSlot(slot, handler);
                            }
                        }
                    }
                    else if ((key & KeyCategoryMask) == KeyExtraBase)
                    {
                        if ((ev & (PortEvents.PeerClosed | PortEvents.Revoked | PortEvents.HandleMoved)) != 0)
                        {
                            uint extraId = (uint)(key & 0xFFFFFFFFUL);
                            ulong closed = RemoveExtraById(extraId);
                            if (closed != 0UL && lifecycle != null)
                            {
                                lifecycle.OnExtraHandleClosed(this, closed);
                            }
                        }
                    }
                }
            }
        }

        /// <summary>Waits on <see cref="_eventPort"/> using a ZeroCore-compatible pinned pointer span over <paramref name="packetStorage"/>.</summary>
        /// <param name="timeoutTicks">Relative TSC timeout or <see cref="BasaltAbi.NoDeadline"/>.</param>
        /// <param name="packetStorage">Reusable destination packet array.</param>
        /// <param name="pktCount">Receives the number of drained packets.</param>
        /// <param name="overflowed">Receives true when Ring 0 flagged a port ring overflow.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        private unsafe BasaltStatus WaitEventPortBatch(
            ulong timeoutTicks,
            EventPortPacket[] packetStorage,
            out int pktCount,
            out bool overflowed)
        {
            fixed (EventPortPacket* p = packetStorage)
            {
                return _eventPort.Wait(timeoutTicks, new Span<EventPortPacket>(p, packetStorage.Length), out pktCount, out overflowed);
            }
        }

        /// <summary>Drains all pending Supervisor control requests (`CtrlOpAcceptClient`, `CtrlOpShutdown`).</summary>
        /// <param name="lifecycle">Optional lifecycle callback handler invoked before replying to shutdown.</param>
        /// <returns>True when at least one control request was processed.</returns>
        private bool DrainSupervisorControl(IServiceLifecycleHandler lifecycle)
        {
            bool handled = false;
            while (SipServiceProtocol.TryPopRequest(
                _ctrlRingAddr,
                out uint op,
                out _,
                out ulong reqId,
                out ulong arg0,
                out _,
                out _,
                out _,
                out _,
                out _))
            {
                handled = true;
                int st = SipServiceProtocol.RpcOk;
                ulong res0 = 0UL;
                if (op == SipServiceProtocol.CtrlOpAcceptClient)
                {
                    st = AcceptClient(arg0);
                }
                else if (op == SipServiceProtocol.CtrlOpShutdown)
                {
                    if (lifecycle != null)
                    {
                        res0 = lifecycle.OnShutdown(this);
                    }
                    _running = false;
                }
                else
                {
                    st = SipServiceProtocol.RpcErrInvalid;
                }
                _ = SipServiceProtocol.PushResponseAndSignal(_ctrlEp, _ctrlRingAddr, st, reqId, res0, 0UL, 0UL, 0UL);
                if (!_running)
                {
                    break;
                }
            }
            return handled;
        }

        /// <summary>Accepts one brokered client endpoint and 4 KB session ring from Supervisor, growing client arrays as needed.</summary>
        /// <param name="callerCapWord">Raw caller capability bitmask stamped by Supervisor in `arg0`.</param>
        /// <returns>Signed RPC status code.</returns>
        private int AcceptClient(ulong callerCapWord)
        {
            ulong ringVmo = 0UL;
            if (!SipServiceProtocol.RecvHandleBlocking(_ctrlEp, out ulong ep) ||
                !SipServiceProtocol.RecvHandleBlocking(_ctrlEp, out ringVmo))
            {
                if (ep != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(ep, 0UL);
                }
                if (ringVmo != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(ringVmo, 1UL);
                }
                return SipServiceProtocol.RpcErrInvalid;
            }
            int slot = FindOrGrowClientSlot();
            if (slot < 0)
            {
                _ = BasaltAbi.CapRevoke(ep, 0UL);
                _ = BasaltAbi.CapRevoke(ringVmo, 1UL);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            ulong ringVa = BasaltVaAllocator.Allocate(4096UL);
            if (ringVa == 0UL ||
                BasaltAbi.VmoMap(0UL, ringVmo, ringVa, 0UL, 4096UL, MapProt.ReadWrite, out ulong mapped) != BasaltStatus.Ok)
            {
                if (ringVa != 0UL)
                {
                    BasaltVaAllocator.Release(ringVa, 4096UL);
                }
                _ = BasaltAbi.CapRevoke(ep, 0UL);
                _ = BasaltAbi.CapRevoke(ringVmo, 1UL);
                return SipServiceProtocol.RpcErrDenied;
            }
            uint gen = _nextClientGen++ & 0xFFFFFFU;
            if (gen == 0U)
            {
                gen = _nextClientGen++ & 0xFFFFFFU;
            }
            ulong clientKey = KeyClientBase | ((ulong)gen << 24) | ((uint)slot & 0xFFFFFFU);
            if (_eventPort.Bind(ep, clientKey) != BasaltStatus.Ok)
            {
                _ = BasaltAbi.VmoUnmap(0UL, ringVmo, mapped, 0UL, 4096UL);
                BasaltVaAllocator.Release(mapped, 4096UL);
                _ = BasaltAbi.CapRevoke(ep, 0UL);
                _ = BasaltAbi.CapRevoke(ringVmo, 1UL);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            _clientEps[slot] = ep;
            _clientRingVmos[slot] = ringVmo;
            _clientRingAddrs[slot] = mapped;
            _clientCallerCaps[slot] = callerCapWord;
            _clientGens[slot] = gen;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Finds a free client slot or grows the client tracking arrays when permitted by <see cref="_clientLimit"/>.</summary>
        /// <returns>Zero-based free slot index, or -1 if the explicit limit was reached.</returns>
        private int FindOrGrowClientSlot()
        {
            for (int i = 0; i < _clientEps.Length; i++)
            {
                if (_clientEps[i] == 0UL)
                {
                    return i;
                }
            }
            int oldLen = _clientEps.Length;
            if (_clientLimit > 0 && oldLen >= _clientLimit)
            {
                return -1;
            }
            int nextLen = oldLen * 2;
            if (_clientLimit > 0 && nextLen > _clientLimit)
            {
                nextLen = _clientLimit;
            }
            ulong[] nextEps = new ulong[nextLen];
            ulong[] nextVmos = new ulong[nextLen];
            ulong[] nextAddrs = new ulong[nextLen];
            ulong[] nextCaps = new ulong[nextLen];
            uint[] nextGens = new uint[nextLen];
            for (int i = 0; i < oldLen; i++)
            {
                nextEps[i] = _clientEps[i];
                nextVmos[i] = _clientRingVmos[i];
                nextAddrs[i] = _clientRingAddrs[i];
                nextCaps[i] = _clientCallerCaps[i];
                nextGens[i] = _clientGens[i];
            }
            _clientEps = nextEps;
            _clientRingVmos = nextVmos;
            _clientRingAddrs = nextAddrs;
            _clientCallerCaps = nextCaps;
            _clientGens = nextGens;
            return oldLen;
        }

        /// <summary>Drains up to <see cref="MaxRequestsPerTurn"/> queued requests on client slot <paramref name="slot"/>.</summary>
        /// <param name="slot">Zero-based client slot index.</param>
        /// <param name="handler">Active request handler.</param>
        /// <param name="hitCap">Receives true when draining stopped at <see cref="MaxRequestsPerTurn"/>.</param>
        /// <returns>True when at least one request was processed.</returns>
        private bool DrainClient(int slot, IServiceRequestHandler handler, out bool hitCap)
        {
            hitCap = false;
            ulong ep = _clientEps[slot];
            ulong ring = _clientRingAddrs[slot];
            ulong capWord = _clientCallerCaps[slot];
            PackageCapability callerCaps = (PackageCapability)(uint)(capWord & ~SipServiceProtocol.CallerCapPrivileged);
            bool isPrivileged = (capWord & SipServiceProtocol.CallerCapPrivileged) != 0UL;
            bool processed = false;
            int count = 0;
            while (count < MaxRequestsPerTurn && SipServiceProtocol.TryPopRequest(
                ring,
                out uint op,
                out uint fl,
                out ulong reqId,
                out ulong a0,
                out ulong a1,
                out ulong a2,
                out ulong a3,
                out ulong n0,
                out ulong n1))
            {
                processed = true;
                count++;
                ServiceRequest req = new ServiceRequest(
                    slot,
                    ep,
                    ring,
                    op,
                    fl,
                    reqId,
                    a0,
                    a1,
                    a2,
                    a3,
                    n0,
                    n1,
                    callerCaps,
                    isPrivileged);
                RpcReply reply = handler.HandleRequest(req);
                if (!reply.IsDeferred)
                {
                    _ = SipServiceProtocol.PushResponseAndSignal(
                        ep,
                        ring,
                        reply.Status,
                        reqId,
                        reply.Res0,
                        reply.Res1,
                        reply.Res2,
                        reply.Res3);
                }
            }
            if (count >= MaxRequestsPerTurn)
            {
                hitCap = true;
            }
            return processed;
        }

        /// <summary>Removes an extra wait handle matching <paramref name="extraId"/> and unbinds it from the Event Port.</summary>
        /// <param name="extraId">Correlation ID registered by <see cref="AddWaitHandle"/>.</param>
        /// <returns>Removed handle value, or 0 if not found.</returns>
        private ulong RemoveExtraById(uint extraId)
        {
            for (int i = 0; i < _extraHandleCount; i++)
            {
                if (_extraIds[i] == extraId)
                {
                    ulong handle = _extraHandles[i];
                    if (_eventPort != null)
                    {
                        _ = _eventPort.Unbind(handle);
                    }
                    _extraHandleCount--;
                    _extraHandles[i] = _extraHandles[_extraHandleCount];
                    _extraIds[i] = _extraIds[_extraHandleCount];
                    _extraHandles[_extraHandleCount] = 0UL;
                    _extraIds[_extraHandleCount] = 0U;
                    return handle;
                }
            }
            return 0UL;
        }

        /// <summary>Closes one client session slot, unbinds it from the Event Port, and notifies <paramref name="handler"/>.</summary>
        /// <param name="slot">Zero-based client slot index.</param>
        /// <param name="handler">Optional handler notified of disconnection.</param>
        private void CloseClientSlot(int slot, IServiceRequestHandler handler)
        {
            if (_clientEps[slot] != 0UL)
            {
                if (_eventPort != null)
                {
                    _ = _eventPort.Unbind(_clientEps[slot]);
                }
                _ = BasaltAbi.CapRevoke(_clientEps[slot], 0UL);
                _clientEps[slot] = 0UL;
            }
            if (_clientRingVmos[slot] != 0UL)
            {
                if (_clientRingAddrs[slot] != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, _clientRingVmos[slot], _clientRingAddrs[slot], 0UL, 4096UL);
                    BasaltVaAllocator.Release(_clientRingAddrs[slot], 4096UL);
                }
                _ = BasaltAbi.CapRevoke(_clientRingVmos[slot], 1UL);
                _clientRingVmos[slot] = 0UL;
                _clientRingAddrs[slot] = 0UL;
            }
            _clientCallerCaps[slot] = 0UL;
            _clientGens[slot] = 0U;
            if (handler != null)
            {
                handler.OnClientDisconnected(slot);
            }
        }

        /// <summary>Releases any handles, mappings, and VA reservations acquired before a bootstrap failure.</summary>
        /// <param name="ctrlRingVmo">Control ring VMO handle or 0.</param>
        /// <param name="dirEp">Directory endpoint handle or 0.</param>
        /// <param name="dirRingVmo">Directory ring VMO handle or 0.</param>
        /// <param name="ctrlVa">Allocated control VA or 0.</param>
        /// <param name="dirVa">Allocated directory VA or 0.</param>
        /// <param name="mappedCtrl">Mapped control address or 0.</param>
        /// <param name="mappedDir">Mapped directory address or 0.</param>
        /// <param name="appFsEp">Scoped app FS endpoint handle or 0.</param>
        /// <param name="appFsRingVmo">Scoped app FS ring VMO handle or 0.</param>
        /// <param name="appFsVa">Allocated app FS VA or 0.</param>
        /// <param name="mappedAppFs">Mapped app FS address or 0.</param>
        /// <param name="eventPort">Created <see cref="EventPort"/> or null.</param>
        private static void CleanupPartialBootstrap(
            ulong ctrlRingVmo,
            ulong dirEp,
            ulong dirRingVmo,
            ulong ctrlVa,
            ulong dirVa,
            ulong mappedCtrl,
            ulong mappedDir,
            ulong appFsEp,
            ulong appFsRingVmo,
            ulong appFsVa,
            ulong mappedAppFs,
            EventPort eventPort)
        {
            if (eventPort != null)
            {
                eventPort.Dispose();
            }
            if (appFsEp != 0UL)
            {
                _ = BasaltAbi.CapRevoke(appFsEp, 0UL);
            }
            if (appFsRingVmo != 0UL)
            {
                if (mappedAppFs != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, appFsRingVmo, mappedAppFs, 0UL, 4096UL);
                }
                _ = BasaltAbi.CapRevoke(appFsRingVmo, 1UL);
            }
            if (appFsVa != 0UL)
            {
                BasaltVaAllocator.Release(appFsVa, 4096UL);
            }
            if (dirEp != 0UL)
            {
                _ = BasaltAbi.CapRevoke(dirEp, 0UL);
            }
            if (dirRingVmo != 0UL)
            {
                if (mappedDir != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, dirRingVmo, mappedDir, 0UL, 4096UL);
                }
                _ = BasaltAbi.CapRevoke(dirRingVmo, 1UL);
            }
            if (dirVa != 0UL)
            {
                BasaltVaAllocator.Release(dirVa, 4096UL);
            }
            if (ctrlRingVmo != 0UL)
            {
                if (mappedCtrl != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, ctrlRingVmo, mappedCtrl, 0UL, 4096UL);
                }
                _ = BasaltAbi.CapRevoke(ctrlRingVmo, 1UL);
            }
            if (ctrlVa != 0UL)
            {
                BasaltVaAllocator.Release(ctrlVa, 4096UL);
            }
        }

        /// <summary>Closes all client sessions, owned services, Event Port, and bootstrap rings deterministically.</summary>
        public void Dispose()
        {
            for (int c = 0; c < _clientEps.Length; c++)
            {
                if (_clientEps[c] != 0UL || _clientRingVmos[c] != 0UL)
                {
                    CloseClientSlot(c, handler: null);
                }
            }
            if (_eventPort != null)
            {
                _eventPort.Dispose();
                _eventPort = null;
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
            if (_ctrlRingVmo != 0UL)
            {
                if (_ctrlRingAddr != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, _ctrlRingVmo, _ctrlRingAddr, 0UL, 4096UL);
                    BasaltVaAllocator.Release(_ctrlRingAddr, 4096UL);
                }
                _ = BasaltAbi.CapRevoke(_ctrlRingVmo, 1UL);
                _ctrlRingVmo = 0UL;
                _ctrlRingAddr = 0UL;
            }
        }
    }
}
