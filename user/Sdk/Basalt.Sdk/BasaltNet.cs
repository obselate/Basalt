using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk
{
    /// <summary>Network interface status snapshot returned by `BasaltNet.QueryStatus`.</summary>
    public readonly struct BasaltNetStatus
    {
        /// <summary>Active NIC driver kind constant (see <see cref="InputNetworkProtocol"/> `NicKind*`).</summary>
        public readonly uint NicKind;

        /// <summary>Packed PCI vendor/device identifier (`(deviceId &lt;&lt; 16) | vendorId`).</summary>
        public readonly uint VendorDeviceId;

        /// <summary>Active 48-bit Ethernet MAC address packed little-endian.</summary>
        public readonly ulong Mac48;

        /// <summary>Configured local IPv4 address packed in host big-endian order.</summary>
        public readonly uint LocalIpv4;

        /// <summary>Configured gateway IPv4 address packed in host big-endian order.</summary>
        public readonly uint GatewayIpv4;

        /// <summary>Cumulative received packet count.</summary>
        public readonly uint RxPackets;

        /// <summary>Cumulative transmitted packet count.</summary>
        public readonly uint TxPackets;

        /// <summary>Initializes a new network interface status snapshot.</summary>
        /// <param name="nicKind">NIC driver kind constant.</param>
        /// <param name="vendorDeviceId">Packed PCI vendor/device ID.</param>
        /// <param name="mac48">48-bit MAC address.</param>
        /// <param name="localIpv4">Local IPv4 address.</param>
        /// <param name="gatewayIpv4">Gateway IPv4 address.</param>
        /// <param name="rxPackets">Received packet counter.</param>
        /// <param name="txPackets">Transmitted packet counter.</param>
        public BasaltNetStatus(
            uint nicKind,
            uint vendorDeviceId,
            ulong mac48,
            uint localIpv4,
            uint gatewayIpv4,
            uint rxPackets,
            uint txPackets)
        {
            NicKind = nicKind;
            VendorDeviceId = vendorDeviceId;
            Mac48 = mac48;
            LocalIpv4 = localIpv4;
            GatewayIpv4 = gatewayIpv4;
            RxPackets = rxPackets;
            TxPackets = txPackets;
        }
    }

    /// <summary>Metadata returned by a completed `BasaltNet.HttpGet` TLS 1.3 request.</summary>
    public readonly struct BasaltHttpResponse
    {
        /// <summary>HTTP response status code (such as `200`).</summary>
        public readonly uint HttpStatus;

        /// <summary>Negotiated TLS 1.3 cipher suite identifier (such as `0x1301` or `0x1303`).</summary>
        public readonly ushort TlsCipher;

        /// <summary>Number of decoded HTTP response body bytes written.</summary>
        public readonly uint BodyLength;

        /// <summary>64-bit FNV-1a digest of the response body.</summary>
        public readonly ulong BodyFnv1a;

        /// <summary>Initializes a new HTTP response summary.</summary>
        /// <param name="httpStatus">HTTP status code.</param>
        /// <param name="tlsCipher">Negotiated TLS 1.3 cipher suite.</param>
        /// <param name="bodyLength">Decoded body byte count.</param>
        /// <param name="bodyFnv1a">64-bit FNV-1a body digest.</param>
        public BasaltHttpResponse(uint httpStatus, ushort tlsCipher, uint bodyLength, ulong bodyFnv1a)
        {
            HttpStatus = httpStatus;
            TlsCipher = tlsCipher;
            BodyLength = bodyLength;
            BodyFnv1a = bodyFnv1a;
        }
    }

    /// <summary>Streaming TLS 1.3 HTTPS response reader backed by `NetOpHttpsStreamRead`.</summary>
    public sealed class BasaltHttpsStream : IDisposable
    {
        /// <summary>Underlying `NET.IP` session.</summary>
        private readonly ServiceSession _session;

        /// <summary>Server-assigned stream identifier.</summary>
        private ulong _streamId;

        /// <summary>Initializes an open HTTPS stream handle.</summary>
        /// <param name="session">Connected `NET.IP` session.</param>
        /// <param name="streamId">Active stream identifier.</param>
        /// <param name="httpStatus">HTTP status code.</param>
        /// <param name="tlsCipher">Negotiated TLS 1.3 cipher suite.</param>
        /// <param name="contentLength">Reported Content-Length or unknown sentinel.</param>
        internal BasaltHttpsStream(
            ServiceSession session,
            ulong streamId,
            uint httpStatus,
            ushort tlsCipher,
            ulong contentLength)
        {
            _session = session;
            _streamId = streamId;
            HttpStatus = httpStatus;
            TlsCipher = tlsCipher;
            ContentLength = contentLength;
        }

        /// <summary>Gets the HTTP status code returned by the server.</summary>
        public uint HttpStatus { get; }

        /// <summary>Gets the negotiated TLS 1.3 cipher suite identifier.</summary>
        public ushort TlsCipher { get; }

        /// <summary>Gets the declared Content-Length (or unknown sentinel when chunked).</summary>
        public ulong ContentLength { get; }

        /// <summary>Reads the next decoded body chunk into <paramref name="destination"/>.</summary>
        /// <param name="destination">Target mutable byte span.</param>
        /// <param name="bytesRead">Receives exact decoded bytes written.</param>
        /// <param name="eof">Receives true when end-of-body was reached.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int ReadChunk(Span<byte> destination, out int bytesRead, out bool eof)
        {
            bytesRead = 0;
            eof = false;
            if (_streamId == 0UL || destination.Length == 0)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong reqBytes = (ulong)destination.Length > 4194304UL ? 4194304UL : (ulong)destination.Length;
            ulong vmoBytes = BasaltVaAllocator.AlignUp(reqBytes, 4096UL);
            ulong va = BasaltVaAllocator.Allocate(vmoBytes);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (VmoBuffer.CreateAndMap(vmoBytes, va, MapProt.ReadWrite, out VmoBuffer buf) != BasaltStatus.Ok)
            {
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (buf.GrantReadWrite(out ulong rwGrant) != BasaltStatus.Ok || !_session.SendHandle(rwGrant))
            {
                if (rwGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(rwGrant, 1UL);
                }
                buf.Dispose();
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrIo;
            }
            RpcReply reply = _session.Call(
                InputNetworkProtocol.NetOpHttpsStreamRead,
                0U,
                _streamId,
                reqBytes,
                vmoBytes);
            if (reply.IsOk)
            {
                int got = (int)reply.Res0;
                if (got > destination.Length)
                {
                    got = destination.Length;
                }
                if (got > 0)
                {
                    _ = buf.Read(0UL, destination.Slice(0, got));
                }
                bytesRead = got;
                eof = reply.Res1 != 0UL;
            }
            buf.Dispose();
            BasaltVaAllocator.Release(va, vmoBytes);
            return reply.Status;
        }

        /// <summary>Closes the active HTTPS stream on `NET.IP`.</summary>
        public void Dispose()
        {
            if (_streamId != 0UL)
            {
                _ = _session.Call(InputNetworkProtocol.NetOpHttpsStreamClose, 0U, _streamId);
                _streamId = 0UL;
            }
        }
    }

    /// <summary>Connected concurrent TCP socket handle backed by `NET.IP`.</summary>
    public sealed class BasaltTcpSocket : IDisposable
    {
        /// <summary>Underlying `NET.IP` session.</summary>
        private readonly ServiceSession _session;

        /// <summary>Server-assigned TCP socket slot handle.</summary>
        private ulong _socketHandle;

        /// <summary>Initializes an open TCP socket wrapper.</summary>
        /// <param name="session">Connected `NET.IP` session.</param>
        /// <param name="socketHandle">Server-assigned socket slot handle.</param>
        internal BasaltTcpSocket(ServiceSession session, ulong socketHandle)
        {
            _session = session;
            _socketHandle = socketHandle;
        }

        /// <summary>Gets the underlying `NET.IP` socket slot identifier.</summary>
        public ulong Handle => _socketHandle;

        /// <summary>Transmits <paramref name="data"/> over the connected TCP socket.</summary>
        /// <param name="data">Payload bytes to transmit.</param>
        /// <param name="bytesSent">Receives exact bytes transmitted.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Send(ReadOnlySpan<byte> data, out int bytesSent)
        {
            bytesSent = 0;
            if (_socketHandle == 0UL)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (data.Length == 0)
            {
                return SipServiceProtocol.RpcOk;
            }
            ulong sendBytes = (ulong)data.Length > 4194304UL ? 4194304UL : (ulong)data.Length;
            ulong vmoBytes = BasaltVaAllocator.AlignUp(sendBytes, 4096UL);
            ulong va = BasaltVaAllocator.Allocate(vmoBytes);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (VmoBuffer.CreateAndMap(vmoBytes, va, MapProt.ReadWrite, out VmoBuffer buf) != BasaltStatus.Ok)
            {
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            _ = buf.Write(0UL, data.Slice(0, (int)sendBytes));
            BasaltAbi.MemoryFence();
            if (buf.GrantReadOnly(out ulong roGrant) != BasaltStatus.Ok || !_session.SendHandle(roGrant))
            {
                if (roGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(roGrant, 1UL);
                }
                buf.Dispose();
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrIo;
            }
            RpcReply reply = _session.Call(
                InputNetworkProtocol.NetOpTcpSend,
                0U,
                _socketHandle,
                sendBytes,
                vmoBytes);
            if (reply.IsOk)
            {
                bytesSent = (int)reply.Res0;
            }
            buf.Dispose();
            BasaltVaAllocator.Release(va, vmoBytes);
            return reply.Status;
        }

        /// <summary>Receives available bytes from the connected TCP socket into <paramref name="destination"/>.</summary>
        /// <param name="destination">Target mutable byte span.</param>
        /// <param name="timeoutMs">Receive timeout in milliseconds (0 uses default 2000 ms).</param>
        /// <param name="bytesRead">Receives exact bytes read (0 on clean peer EOF).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Receive(Span<byte> destination, uint timeoutMs, out int bytesRead)
        {
            bytesRead = 0;
            if (_socketHandle == 0UL || destination.Length == 0)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong maxRecv = (ulong)destination.Length > 4194304UL ? 4194304UL : (ulong)destination.Length;
            ulong vmoBytes = BasaltVaAllocator.AlignUp(maxRecv, 4096UL);
            ulong va = BasaltVaAllocator.Allocate(vmoBytes);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (VmoBuffer.CreateAndMap(vmoBytes, va, MapProt.ReadWrite, out VmoBuffer buf) != BasaltStatus.Ok)
            {
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (buf.GrantReadWrite(out ulong rwGrant) != BasaltStatus.Ok || !_session.SendHandle(rwGrant))
            {
                if (rwGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(rwGrant, 1UL);
                }
                buf.Dispose();
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrIo;
            }
            RpcReply reply = _session.Call(
                InputNetworkProtocol.NetOpTcpRecv,
                0U,
                _socketHandle,
                maxRecv,
                timeoutMs,
                vmoBytes);
            if (reply.IsOk)
            {
                int got = (int)reply.Res0;
                if (got > destination.Length)
                {
                    got = destination.Length;
                }
                if (got > 0)
                {
                    _ = buf.Read(0UL, destination.Slice(0, got));
                }
                bytesRead = got;
            }
            buf.Dispose();
            BasaltVaAllocator.Release(va, vmoBytes);
            return reply.Status;
        }

        /// <summary>Performs clean FIN-ACK teardown and releases the socket handle on `NET.IP`.</summary>
        public void Dispose()
        {
            if (_socketHandle != 0UL)
            {
                _ = _session.Call(InputNetworkProtocol.NetOpTcpClose, 0U, _socketHandle);
                _socketHandle = 0UL;
            }
        }
    }

    /// <summary>Listening TCP socket handle backed by `NET.IP`.</summary>
    public sealed class BasaltTcpListener : IDisposable
    {
        /// <summary>Underlying `NET.IP` session.</summary>
        private readonly ServiceSession _session;

        /// <summary>Server-assigned listener socket slot handle.</summary>
        private ulong _listenerHandle;

        /// <summary>Initializes an open TCP listener wrapper.</summary>
        /// <param name="session">Connected `NET.IP` session.</param>
        /// <param name="listenerHandle">Server-assigned listener slot handle.</param>
        internal BasaltTcpListener(ServiceSession session, ulong listenerHandle)
        {
            _session = session;
            _listenerHandle = listenerHandle;
        }

        /// <summary>Awaits and accepts one inbound TCP connection.</summary>
        /// <param name="timeoutMs">Accept timeout in milliseconds (0 uses default 3000 ms).</param>
        /// <param name="client">Receives the accepted <see cref="BasaltTcpSocket"/> on success, or null.</param>
        /// <param name="peerIpv4">Receives the peer IPv4 address for IPv4 connections.</param>
        /// <param name="peerPort">Receives the peer TCP port.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Accept(uint timeoutMs, out BasaltTcpSocket client, out uint peerIpv4, out ushort peerPort)
        {
            client = null;
            peerIpv4 = 0U;
            peerPort = 0;
            if (_listenerHandle == 0UL)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(InputNetworkProtocol.NetOpTcpAccept, 0U, _listenerHandle, timeoutMs);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            peerIpv4 = (uint)(reply.Res1 & 0xFFFFFFFFUL);
            peerPort = (ushort)((reply.Res1 >> 32) & 0xFFFFUL);
            client = new BasaltTcpSocket(_session, reply.Res0);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Closes the listening TCP socket on `NET.IP`.</summary>
        public void Dispose()
        {
            if (_listenerHandle != 0UL)
            {
                _ = _session.Call(InputNetworkProtocol.NetOpTcpClose, 0U, _listenerHandle);
                _listenerHandle = 0UL;
            }
        }
    }

    /// <summary>High-level `NET.IP` client facade supporting dual-stack DNS, ICMP ping, concurrent TCP sockets, and WebPKI TLS 1.3 HTTPS requests.</summary>
    public sealed class BasaltNet : IDisposable
    {
        /// <summary>Underlying `NET.IP` service session.</summary>
        private ServiceSession _session;

        /// <summary>True when disposing this facade also disposes <see cref="_session"/>.</summary>
        private readonly bool _ownsSession;

        /// <summary>Initializes a new `BasaltNet` facade around <paramref name="session"/>.</summary>
        /// <param name="session">Connected `NET.IP` session.</param>
        /// <param name="ownsSession">True to dispose <paramref name="session"/> on teardown.</param>
        private BasaltNet(ServiceSession session, bool ownsSession)
        {
            _session = session;
            _ownsSession = ownsSession;
        }

        /// <summary>Gets the underlying `NET.IP` <see cref="ServiceSession"/>.</summary>
        public ServiceSession Session => _session;

        /// <summary>Connects to `NET.IP` via <paramref name="directory"/>.</summary>
        /// <param name="directory">Connected `SUP.DIR` service session.</param>
        /// <param name="net">Receives the connected <see cref="BasaltNet"/> facade on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int Connect(ServiceSession directory, out BasaltNet net)
        {
            net = null;
            int st = ServiceSession.Connect(directory, ServiceTags.NetIp, out ServiceSession session);
            if (st != SipServiceProtocol.RpcOk)
            {
                return st;
            }
            net = new BasaltNet(session, ownsSession: true);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Queries active NIC hardware metadata, IPv4 configuration, and packet counters.</summary>
        /// <param name="status">Receives the network status snapshot.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int QueryStatus(out BasaltNetStatus status)
        {
            status = default;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(InputNetworkProtocol.NetOpQueryNic);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            status = new BasaltNetStatus(
                (uint)((reply.Res0 >> 32) & 0xFFFFFFFFUL),
                (uint)(reply.Res0 & 0xFFFFFFFFUL),
                reply.Res1,
                (uint)(reply.Res2 & 0xFFFFFFFFUL),
                (uint)((reply.Res2 >> 32) & 0xFFFFFFFFUL),
                (uint)(reply.Res3 & 0xFFFFFFFFUL),
                (uint)((reply.Res3 >> 32) & 0xFFFFFFFFUL));
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Resolves <paramref name="hostname"/> to an IPv4 A record.</summary>
        /// <param name="hostname">ASCII DNS hostname.</param>
        /// <param name="ipv4">Receives resolved IPv4 address packed in host big-endian order.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int ResolveDnsIpv4(string hostname, out uint ipv4)
        {
            ipv4 = 0U;
            if (_session == null || !_session.IsConnected || !_session.WritePath(hostname))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(InputNetworkProtocol.NetOpResolveDns, 0U, (ulong)hostname.Length);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            ipv4 = (uint)(reply.Res0 & 0xFFFFFFFFUL);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Resolves <paramref name="hostname"/> to an IPv6 AAAA record.</summary>
        /// <param name="hostname">ASCII DNS hostname.</param>
        /// <param name="ipv6Hi">Receives upper 64 bits of the resolved IPv6 address.</param>
        /// <param name="ipv6Lo">Receives lower 64 bits of the resolved IPv6 address.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int ResolveDnsIpv6(string hostname, out ulong ipv6Hi, out ulong ipv6Lo)
        {
            ipv6Hi = 0UL;
            ipv6Lo = 0UL;
            if (_session == null || !_session.IsConnected || !_session.WritePath(hostname))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(
                InputNetworkProtocol.NetOpResolveDns,
                InputNetworkProtocol.NetFlagResolveAaaa,
                (ulong)hostname.Length);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            ipv6Hi = reply.Res0;
            ipv6Lo = reply.Res1;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Executes an ICMPv4 Echo Request/Reply ping to <paramref name="ipv4"/>.</summary>
        /// <param name="ipv4">Destination IPv4 address packed big-endian.</param>
        /// <param name="sequence">16-bit ICMP sequence number.</param>
        /// <returns>Signed RPC status code (0 on reply received).</returns>
        public int PingIpv4(uint ipv4, ushort sequence)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(InputNetworkProtocol.NetOpPingIpv4, 0U, ipv4, sequence).Status;
        }

        /// <summary>Executes an ICMPv6 Echo Request/Reply ping to the specified 128-bit IPv6 destination.</summary>
        /// <param name="ipv6Hi">Upper 64 bits of the IPv6 address.</param>
        /// <param name="ipv6Lo">Lower 64 bits of the IPv6 address.</param>
        /// <param name="sequence">16-bit ICMPv6 sequence number.</param>
        /// <returns>Signed RPC status code (0 on reply received).</returns>
        public int PingIpv6(ulong ipv6Hi, ulong ipv6Lo, ushort sequence)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(InputNetworkProtocol.NetOpPingIpv6, 0U, ipv6Hi, ipv6Lo, sequence).Status;
        }

        /// <summary>Executes a complete TLS 1.3 HTTPS GET request and copies the decoded response body into <paramref name="bodyDestination"/>.</summary>
        /// <param name="hostname">SNI and HTTP Host header ASCII hostname.</param>
        /// <param name="port">Remote TCP port (typically `443`).</param>
        /// <param name="path">HTTP request path starting with `/`.</param>
        /// <param name="bodyDestination">Target mutable byte span for the response body.</param>
        /// <param name="response">Receives response status, cipher, length, and digest metadata.</param>
        /// <param name="flags">Optional `NetFlag*` modifiers.</param>
        /// <param name="ipv4Hint">Optional pre-resolved IPv4 address (0 triggers DNS resolution).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int HttpGet(
            string hostname,
            ushort port,
            string path,
            Span<byte> bodyDestination,
            out BasaltHttpResponse response,
            uint flags = 0U,
            uint ipv4Hint = 0U)
        {
            response = default;
            if (_session == null || !_session.IsConnected || bodyDestination.Length == 0 ||
                !StageHostAndPath(hostname, path))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong maxBody = (ulong)bodyDestination.Length > 4194304UL ? 4194304UL : (ulong)bodyDestination.Length;
            ulong vmoBytes = BasaltVaAllocator.AlignUp(maxBody, 4096UL);
            ulong va = BasaltVaAllocator.Allocate(vmoBytes);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (VmoBuffer.CreateAndMap(vmoBytes, va, MapProt.ReadWrite, out VmoBuffer buf) != BasaltStatus.Ok)
            {
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (buf.GrantReadWrite(out ulong rwGrant) != BasaltStatus.Ok || !_session.SendHandle(rwGrant))
            {
                if (rwGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(rwGrant, 1UL);
                }
                buf.Dispose();
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrIo;
            }
            ulong packedPortHost = (ulong)port | ((ulong)hostname.Length << 32);
            RpcReply reply = _session.Call(
                InputNetworkProtocol.NetOpHttpsGet,
                flags,
                ipv4Hint,
                packedPortHost,
                (ulong)path.Length,
                vmoBytes);
            if (reply.IsOk)
            {
                uint bodyLen = (uint)(reply.Res0 & 0xFFFFFFFFUL);
                int copyLen = (int)bodyLen > bodyDestination.Length ? bodyDestination.Length : (int)bodyLen;
                if (copyLen > 0)
                {
                    _ = buf.Read(0UL, bodyDestination.Slice(0, copyLen));
                }
                response = new BasaltHttpResponse(
                    (uint)(reply.Res2 & 0xFFFFFFFFUL),
                    (ushort)((reply.Res2 >> 32) & 0xFFFFUL),
                    bodyLen,
                    reply.Res1);
            }
            buf.Dispose();
            BasaltVaAllocator.Release(va, vmoBytes);
            return reply.Status;
        }

        /// <summary>Opens a streaming TLS 1.3 HTTPS GET response reader.</summary>
        /// <param name="hostname">SNI and HTTP Host header ASCII hostname.</param>
        /// <param name="port">Remote TCP port (typically `443`).</param>
        /// <param name="path">HTTP request path starting with `/`.</param>
        /// <param name="stream">Receives the open <see cref="BasaltHttpsStream"/> on success, or null.</param>
        /// <param name="flags">Optional `NetFlag*` modifiers.</param>
        /// <param name="ipv4Hint">Optional pre-resolved IPv4 address (0 triggers DNS resolution).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int HttpOpenStream(
            string hostname,
            ushort port,
            string path,
            out BasaltHttpsStream stream,
            uint flags = 0U,
            uint ipv4Hint = 0U)
        {
            stream = null;
            if (_session == null || !_session.IsConnected || !StageHostAndPath(hostname, path))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong packedPortHost = (ulong)port | ((ulong)hostname.Length << 32);
            RpcReply reply = _session.Call(
                InputNetworkProtocol.NetOpHttpsStreamOpen,
                flags,
                ipv4Hint,
                packedPortHost,
                (ulong)path.Length);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            stream = new BasaltHttpsStream(
                _session,
                reply.Res0,
                (uint)(reply.Res2 & 0xFFFFFFFFUL),
                (ushort)((reply.Res2 >> 32) & 0xFFFFUL),
                reply.Res1);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Opens a persistent outbound IPv4 TCP connection.</summary>
        /// <param name="ipv4">Destination IPv4 address packed big-endian.</param>
        /// <param name="port">Destination TCP port.</param>
        /// <param name="socket">Receives the connected <see cref="BasaltTcpSocket"/> on success, or null.</param>
        /// <param name="localPort">Optional local ephemeral port (0 auto-assigns).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int TcpConnect(uint ipv4, ushort port, out BasaltTcpSocket socket, ushort localPort = 0)
        {
            socket = null;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong packedPorts = (ulong)port | ((ulong)localPort << 32);
            RpcReply reply = _session.Call(InputNetworkProtocol.NetOpTcpOpen, 0U, ipv4, packedPorts);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            socket = new BasaltTcpSocket(_session, reply.Res0);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Binds a listening TCP socket on <paramref name="localPort"/>.</summary>
        /// <param name="localPort">Local TCP port to bind.</param>
        /// <param name="listener">Receives the open <see cref="BasaltTcpListener"/> on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int TcpListen(ushort localPort, out BasaltTcpListener listener)
        {
            listener = null;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(InputNetworkProtocol.NetOpTcpListen, 0U, localPort);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            listener = new BasaltTcpListener(_session, reply.Res0);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Stages an ASCII hostname at `RingPathOffset` and HTTP path at `UrlPathRingOffset`.</summary>
        /// <param name="hostname">ASCII hostname.</param>
        /// <param name="path">ASCII HTTP path.</param>
        /// <returns>True when both strings fit within ring bounds.</returns>
        private bool StageHostAndPath(string hostname, string path)
        {
            if (hostname == null || hostname.Length == 0 || (uint)hostname.Length > SipServiceProtocol.RingPathMaxBytes ||
                path == null || path.Length == 0 || (uint)path.Length > InputNetworkProtocol.UrlPathMaxBytes)
            {
                return false;
            }
            if (!_session.WritePath(hostname))
            {
                return false;
            }
            ulong pathBase = _session.RingAddress + InputNetworkProtocol.UrlPathRingOffset;
            for (int i = 0; i < path.Length; i++)
            {
                BasaltAbi.WriteU8(pathBase + (ulong)i, (byte)path[i]);
            }
            BasaltAbi.MemoryFence();
            return true;
        }

        /// <summary>Closes the underlying `NET.IP` session if owned by this facade.</summary>
        public void Dispose()
        {
            if (_ownsSession && _session != null)
            {
                _session.Dispose();
            }
            _session = null;
        }
    }
}
