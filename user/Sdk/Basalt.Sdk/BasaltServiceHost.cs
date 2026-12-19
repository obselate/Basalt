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

        /// <summary>Initializes a decoded client service request.</summary>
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
        }

        /// <summary>Reads a UTF-8 ring path staged inside the client ring when `FsFlagRingPath` is set.</summary>
        /// <param name="destination">Target mutable byte span.</param>
        /// <param name="bytesRead">Receives exact bytes copied.</param>
        /// <returns>True when the path offset and length were valid and fit in <paramref name="destination"/>.</returns>
        public bool TryReadRingPath(Span<byte> destination, out int bytesRead)
        {
            bytesRead = 0;
            if (ClientRingAddress == 0UL || Name0 < SipServiceProtocol.RingPathOffset || Name1 == 0UL ||
                Name1 > SipServiceProtocol.RingPathMaxBytes || (Name0 + Name1) > 4096UL ||
                (int)Name1 > destination.Length)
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

    /// <summary>Complete Ring-3 service host runtime handling Supervisor bootstrap, dynamic client sessions, tickless wait loop, and deterministic cleanup.</summary>
    public sealed class BasaltServiceHost : IDisposable
    {
        /// <summary>Maximum extra wait handles (such as IRQ or network bridge endpoints) supported alongside control and client slots.</summary>
        private const int MaxExtraWaitHandles = 8;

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

        /// <summary>Tickless wait loop backing this service host.</summary>
        private WaitLoop _waitLoop;

        /// <summary>Maximum concurrent client sessions configured for this host.</summary>
        private readonly int _maxClients;

        /// <summary>Active client channel endpoints.</summary>
        private readonly ulong[] _clientEps;

        /// <summary>Active client 4 KB ring VMO handles.</summary>
        private readonly ulong[] _clientRingVmos;

        /// <summary>Mapped virtual base addresses for active client 4 KB session rings.</summary>
        private readonly ulong[] _clientRingAddrs;

        /// <summary>Registered extra wait handles (IRQ events, network bridge notify channels).</summary>
        private readonly ulong[] _extraHandles;

        /// <summary>Active count of registered extra wait handles.</summary>
        private int _extraHandleCount;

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
        /// <param name="waitLoop">Owned tickless <see cref="WaitLoop"/>.</param>
        /// <param name="grantedCaps">Granted package capabilities.</param>
        /// <param name="tscHz">Calibrated TSC frequency in Hertz.</param>
        /// <param name="maxClients">Maximum concurrent client session slots.</param>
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
            WaitLoop waitLoop,
            PackageCapability grantedCaps,
            ulong tscHz,
            int maxClients)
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
            _waitLoop = waitLoop;
            GrantedCapabilities = grantedCaps;
            TscHz = tscHz;
            _maxClients = maxClients;
            _clientEps = new ulong[maxClients];
            _clientRingVmos = new ulong[maxClients];
            _clientRingAddrs = new ulong[maxClients];
            _extraHandles = new ulong[MaxExtraWaitHandles];
            _extraHandleCount = 0;
            _readySignaled = false;
            _running = true;
            PollIntervalMs = 0UL;
        }

        /// <summary>Gets the granted package capability bitmask stamped by Supervisor.</summary>
        public PackageCapability GrantedCapabilities { get; }

        /// <summary>Gets the calibrated platform hardware cycle frequency in Hertz.</summary>
        public ulong TscHz { get; }

        /// <summary>Gets the connected capability-pinned `SUP.DIR` directory session.</summary>
        public ServiceSession Directory => _directory;

        /// <summary>Gets the optional scoped `/apps/&lt;id&gt;` filesystem client when `storage.app` is granted, or null.</summary>
        public BasaltFs AppFs => _appFs;

        /// <summary>Gets or sets the optional periodic wake interval in milliseconds (`0` = pure tickless wait with no periodic timer).</summary>
        public ulong PollIntervalMs { get; set; }

        /// <summary>Performs the standard Supervisor `KindService`/`KindDriver` bootstrap handshake and returns the host, or null on failure.</summary>
        /// <param name="ctrlEp">Bootstrap control endpoint handle passed to `SipMain`.</param>
        /// <param name="maxClients">Maximum concurrent client session slots (1..32, default 8).</param>
        /// <returns>Initialized <see cref="BasaltServiceHost"/>, or null if bootstrap failed.</returns>
        public static BasaltServiceHost Bootstrap(ulong ctrlEp, int maxClients = 8)
        {
            return TryBootstrap(ctrlEp, out BasaltServiceHost host, maxClients) ? host : null;
        }

        /// <summary>Performs the standard Supervisor `KindService`/`KindDriver` bootstrap handshake on <paramref name="ctrlEp"/>.</summary>
        /// <param name="ctrlEp">Bootstrap control endpoint handle passed to `SipMain`.</param>
        /// <param name="host">Receives the initialized <see cref="BasaltServiceHost"/> on success, or null.</param>
        /// <param name="maxClients">Maximum concurrent client session slots (1..32, default 8).</param>
        /// <returns>True when the bootstrap handshake succeeded.</returns>
        public static bool TryBootstrap(ulong ctrlEp, out BasaltServiceHost host, int maxClients = 8)
        {
            host = null;
            if (ctrlEp == 0UL)
            {
                return false;
            }
            if (maxClients < 1)
            {
                maxClients = 1;
            }
            if (maxClients > 32)
            {
                maxClients = 32;
            }

            if (!SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ulong ctrlRingVmo) ||
                !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ulong dirEp) ||
                !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ulong dirRingVmo))
            {
                return false;
            }

            ulong ctrlVa = BasaltVaAllocator.Allocate(4096UL);
            ulong dirVa = BasaltVaAllocator.Allocate(4096UL);
            ulong waitVa = BasaltVaAllocator.Allocate(4096UL);
            if (ctrlVa == 0UL || dirVa == 0UL || waitVa == 0UL)
            {
                return false;
            }

            if (BasaltAbi.VmoMap(0UL, ctrlRingVmo, ctrlVa, 0UL, 4096UL, MapProt.ReadWrite, out ulong mappedCtrl) != BasaltStatus.Ok ||
                BasaltAbi.VmoMap(0UL, dirRingVmo, dirVa, 0UL, 4096UL, MapProt.ReadWrite, out ulong mappedDir) != BasaltStatus.Ok)
            {
                return false;
            }

            PackageCapability caps = (PackageCapability)BasaltAbi.ReadU64(mappedCtrl + 0x10UL);
            ulong rawTsc = BasaltAbi.ReadU64(mappedCtrl + 0x28UL);
            ulong tscHz = rawTsc >= 1000000UL ? rawTsc : 2000000000UL;

            if (WaitLoop.Create(waitVa, out WaitLoop waitLoop) != BasaltStatus.Ok)
            {
                return false;
            }

            ulong appFsEp = 0UL;
            ulong appFsRingVmo = 0UL;
            ulong mappedAppFs = 0UL;
            BasaltFs appFs = null;

            if ((caps & PackageCapability.StorageApp) != 0UL)
            {
                if (!SipServiceProtocol.RecvHandleBlocking(ctrlEp, out appFsEp) ||
                    !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out appFsRingVmo))
                {
                    waitLoop.Dispose();
                    return false;
                }
                ulong appFsVa = BasaltVaAllocator.Allocate(4096UL);
                if (appFsVa == 0UL ||
                    BasaltAbi.VmoMap(0UL, appFsRingVmo, appFsVa, 0UL, 4096UL, MapProt.ReadWrite, out mappedAppFs) != BasaltStatus.Ok)
                {
                    waitLoop.Dispose();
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
                waitLoop,
                caps,
                tscHz,
                maxClients);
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

        /// <summary>Registers an additional kernel waitable handle (such as an IRQ event or external bridge endpoint) into the host wait loop.</summary>
        /// <param name="handle">Kernel waitable capability handle.</param>
        /// <returns>True when added cleanly.</returns>
        public bool AddWaitHandle(ulong handle)
        {
            if (handle == 0UL || _extraHandleCount >= MaxExtraWaitHandles)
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
            _extraHandles[_extraHandleCount++] = handle;
            return true;
        }

        /// <summary>Removes a previously registered wait handle from the host wait loop.</summary>
        /// <param name="handle">Kernel waitable capability handle to remove.</param>
        public void RemoveWaitHandle(ulong handle)
        {
            for (int i = 0; i < _extraHandleCount; i++)
            {
                if (_extraHandles[i] == handle)
                {
                    _extraHandleCount--;
                    _extraHandles[i] = _extraHandles[_extraHandleCount];
                    _extraHandles[_extraHandleCount] = 0UL;
                    return;
                }
            }
        }

        /// <summary>Requests the service loop inside <see cref="Run"/> to exit cleanly after the current iteration.</summary>
        public void RequestStop()
        {
            _running = false;
        }

        /// <summary>Runs the tickless Supervisor control and client RPC event loop until shutdown is requested.</summary>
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

            while (_running)
            {
                bool didWork = handler.OnPoll(this);
                if (!_running)
                {
                    break;
                }

                if (DrainSupervisorControl())
                {
                    didWork = true;
                }
                if (!_running)
                {
                    break;
                }

                for (int c = 0; c < _maxClients; c++)
                {
                    if (_clientEps[c] == 0UL)
                    {
                        continue;
                    }
                    if (DrainClient(c, handler))
                    {
                        didWork = true;
                    }
                    if (_clientEps[c] != 0UL && BasaltAbi.FastChannelPoll(_clientEps[c]) == (long)BasaltStatus.PeerClosed)
                    {
                        CloseClientSlot(c, handler);
                        didWork = true;
                    }
                }

                if (!didWork && _running)
                {
                    _waitLoop.Clear();
                    _ = _waitLoop.AddHandle(_ctrlEp);
                    for (int e = 0; e < _extraHandleCount; e++)
                    {
                        if (_extraHandles[e] != 0UL)
                        {
                            _ = _waitLoop.AddHandle(_extraHandles[e]);
                        }
                    }
                    for (int c = 0; c < _maxClients; c++)
                    {
                        if (_clientEps[c] != 0UL)
                        {
                            _ = _waitLoop.AddHandle(_clientEps[c]);
                        }
                    }

                    ulong timeoutTicks = PollIntervalMs > 0UL
                        ? (TscHz / 1000UL) * PollIntervalMs
                        : BasaltAbi.NoDeadline;
                    BasaltStatus wSt = _waitLoop.WaitAny(timeoutTicks, out _);

                    if (wSt == BasaltStatus.PeerClosed)
                    {
                        if (BasaltAbi.FastChannelPoll(_ctrlEp) == (long)BasaltStatus.PeerClosed)
                        {
                            break;
                        }
                        for (int c = 0; c < _maxClients; c++)
                        {
                            if (_clientEps[c] != 0UL && BasaltAbi.FastChannelPoll(_clientEps[c]) == (long)BasaltStatus.PeerClosed)
                            {
                                CloseClientSlot(c, handler);
                            }
                        }
                    }
                    else if (wSt != BasaltStatus.Ok && wSt != BasaltStatus.TimedOut)
                    {
                        break;
                    }
                }
            }
        }

        /// <summary>Drains all pending Supervisor control requests (`CtrlOpAcceptClient`, `CtrlOpShutdown`).</summary>
        /// <returns>True when at least one control request was processed.</returns>
        private bool DrainSupervisorControl()
        {
            bool handled = false;
            while (SipServiceProtocol.TryPopRequest(
                _ctrlRingAddr,
                out uint op,
                out _,
                out ulong reqId,
                out _,
                out _,
                out _,
                out _,
                out _,
                out _))
            {
                handled = true;
                int st = SipServiceProtocol.RpcOk;
                if (op == SipServiceProtocol.CtrlOpAcceptClient)
                {
                    st = AcceptClient();
                }
                else if (op == SipServiceProtocol.CtrlOpShutdown)
                {
                    _running = false;
                }
                else
                {
                    st = SipServiceProtocol.RpcErrInvalid;
                }
                _ = SipServiceProtocol.PushResponseAndSignal(_ctrlEp, _ctrlRingAddr, st, reqId, 0UL, 0UL, 0UL, 0UL);
                if (!_running)
                {
                    break;
                }
            }
            return handled;
        }

        /// <summary>Accepts one brokered client endpoint and 4 KB session ring from Supervisor.</summary>
        /// <returns>Signed RPC status code.</returns>
        private int AcceptClient()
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
            int slot = -1;
            for (int i = 0; i < _maxClients; i++)
            {
                if (_clientEps[i] == 0UL)
                {
                    slot = i;
                    break;
                }
            }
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
            _clientEps[slot] = ep;
            _clientRingVmos[slot] = ringVmo;
            _clientRingAddrs[slot] = mapped;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Drains all queued requests on client slot <paramref name="slot"/> and dispatches them to <paramref name="handler"/>.</summary>
        /// <param name="slot">Zero-based client slot index.</param>
        /// <param name="handler">Active request handler.</param>
        /// <returns>True when at least one request was processed.</returns>
        private bool DrainClient(int slot, IServiceRequestHandler handler)
        {
            ulong ep = _clientEps[slot];
            ulong ring = _clientRingAddrs[slot];
            bool processed = false;
            while (SipServiceProtocol.TryPopRequest(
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
                ServiceRequest req = new ServiceRequest(slot, ep, ring, op, fl, reqId, a0, a1, a2, a3, n0, n1);
                RpcReply reply = handler.HandleRequest(req);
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
            return processed;
        }

        /// <summary>Closes one client session slot and notifies <paramref name="handler"/>.</summary>
        /// <param name="slot">Zero-based client slot index.</param>
        /// <param name="handler">Optional handler notified of disconnection.</param>
        private void CloseClientSlot(int slot, IServiceRequestHandler handler)
        {
            if (_clientEps[slot] != 0UL)
            {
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
            if (handler != null)
            {
                handler.OnClientDisconnected(slot);
            }
        }

        /// <summary>Closes all client sessions, owned services, wait loop, and bootstrap rings deterministically.</summary>
        public void Dispose()
        {
            for (int c = 0; c < _maxClients; c++)
            {
                if (_clientEps[c] != 0UL || _clientRingVmos[c] != 0UL)
                {
                    CloseClientSlot(c, handler: null);
                }
            }
            if (_waitLoop != null)
            {
                _waitLoop.Dispose();
                _waitLoop = null;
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
