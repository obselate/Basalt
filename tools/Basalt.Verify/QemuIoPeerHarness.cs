using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Basalt.Verify
{
    /// <summary>Host-side L2 Ethernet peer over UDP and QMP HID injector verifying Ring-3 multi-NIC IPv4/IPv6/DHCP/DNS/ICMP/UDP/TCP/TLS 1.3 and xHCI USB HID input.</summary>
    internal sealed class QemuIoPeerHarness : IDisposable
    {
        /// <summary>Host gateway IPv4 address (10.0.2.2) answered by the virtual L2 peer.</summary>
        private const uint GatewayIp = 0x0A000202u;

        /// <summary>Host DNS resolver IPv4 address (10.0.2.3) answered by the virtual L2 peer.</summary>
        private const uint DnsIp = 0x0A000203u;

        /// <summary>DHCPv4 lease address assigned to the guest (10.0.2.42) to verify dynamic IP reconfiguration.</summary>
        internal const uint DhcpAssignedGuestIp = 0x0A00022Au;

        /// <summary>Fixed 6-byte gateway Ethernet MAC address (52:55:0A:00:02:02).</summary>
        private static readonly byte[] GatewayMac = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];

        /// <summary>Fixed 16-byte host link-local IPv6 address (fe80::5055:0aff:fe00:0202).</summary>
        private static readonly byte[] PeerIpv6 =
        [
            0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x50, 0x55, 0x0A, 0xFF, 0xFE, 0x00, 0x02, 0x02
        ];

        /// <summary>Fixed 16-byte host global unicast IPv6 address (2001:db8:ba5a::2) advertised under the SLAAC /64 prefix.</summary>
        private static readonly byte[] PeerGlobalIpv6 =
        [
            0x20, 0x01, 0x0D, 0xB8, 0xBA, 0x5A, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
        ];

        /// <summary>ASCII UDP port 9104 trigger requesting an inbound host-to-guest TCP connection to guest port 9200.</summary>
        private static readonly byte[] DialListenerTrigger = Encoding.ASCII.GetBytes("BASALT_DIAL_9200");

        /// <summary>ASCII UDP port 9104 acknowledgement sent immediately before dialing the guest TCP listener.</summary>
        private static readonly byte[] DialListenerAck = Encoding.ASCII.GetBytes("DIAL_OK");

        /// <summary>ASCII banner transmitted by the host peer after connecting to the guest TCP listener on port 9200.</summary>
        private static readonly byte[] ListenerGreetingPayload = Encoding.ASCII.GetBytes("HELLO_LISTENER");

        /// <summary>Expected ASCII trigger payload sent by the guest over UDP port 9100 to start QMP USB HID injection.</summary>
        private static readonly byte[] HidTriggerPayload = Encoding.ASCII.GetBytes("BASALT_HID_GO");

        /// <summary>ASCII UDP acknowledgement payload sent back to the guest once QMP HID injection completes.</summary>
        private static readonly byte[] HidAckPayload = Encoding.ASCII.GetBytes("UDP_ACK_OK");

        /// <summary>Expected HTTP request payload sent by the guest over TCP port 9101.</summary>
        private static readonly byte[] ExpectedHttpRequest = Encoding.ASCII.GetBytes("GET /basalt?cmd=ls HTTP/1.0\r\n\r\n");

        /// <summary>Deterministic 34-byte HTTP response returned over TCP port 9101.</summary>
        private static readonly byte[] HttpResponsePayload = Encoding.ASCII.GetBytes("HTTP/1.0 200 OK\r\n\r\nBASALT_TCP_OK\r\n");

        /// <summary>Deterministic 4,096-byte payload returned out-of-order after one dropped client segment on TCP port 9102.</summary>
        private static readonly byte[] TcpStressPayload = BuildTcpStressPayload();

        /// <summary>Initial TCP sequence number chosen by the host peer for SYN-ACK replies.</summary>
        private const uint PeerTcpIss = 0x50607080u;

        /// <summary>Bound host UDP socket exchanging raw L2 Ethernet II frames with QEMU -netdev socket,udp.</summary>
        private readonly UdpClient _hostUdp;

        /// <summary>True when UDP port 9100 should drive QMP USB HID injection on <see cref="QmpSocketPath"/>.</summary>
        private readonly bool _enableHidQmp;

        /// <summary>Cancellation source signaling the background L2 receive thread to exit.</summary>
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();

        /// <summary>Background worker thread processing incoming Ethernet II frames from QEMU.</summary>
        private readonly Thread _workerThread;

        /// <summary>Active per-(clientPort, serverPort) TCP session state table.</summary>
        private readonly Dictionary<uint, TcpSessionState> _tcpSessions = new Dictionary<uint, TcpSessionState>();

        /// <summary>Monotonic IPv4 identification counter for host-generated packets.</summary>
        private ushort _ipIdent = 1;

        /// <summary>Flag tracking whether QMP HID injection has already been executed for this QEMU run.</summary>
        private int _hidInjected;

        /// <summary>Cumulative count of completed valid port-443 HTTPS responses emitted by this harness.</summary>
        private int _completedHttpsResponses;

        /// <summary>Local UDP port bound by this harness (passed to QEMU udp=127.0.0.1:HostPort).</summary>
        internal int HostPort { get; }

        /// <summary>Ephemeral local UDP port reserved for QEMU (passed to QEMU localaddr=127.0.0.1:QemuPort).</summary>
        internal int QemuPort { get; }

        /// <summary>Unix domain socket path bound by QEMU QMP (-qmp unix:QmpSocketPath,server=on,wait=off).</summary>
        internal string QmpSocketPath { get; }

        /// <summary>Number of completed valid HTTPS responses served on port 443.</summary>
        internal int CompletedHttpsResponses => Volatile.Read(ref _completedHttpsResponses);

        /// <summary>Allocates loopback UDP ports and optional QMP socket path, and starts the background L2 peer loop.</summary>
        /// <param name="repoRoot">Repository root directory hosting the artifacts folder.</param>
        /// <param name="enableHidQmp">True to enable UDP 9100 QMP USB HID injection (set false for standalone console QMP checks).</param>
        internal QemuIoPeerHarness(string repoRoot, bool enableHidQmp = true)
        {
            _enableHidQmp = enableHidQmp;
            _hostUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            _hostUdp.Client.ReceiveBufferSize = 1048576;
            _hostUdp.Client.SendBufferSize = 1048576;
            _hostUdp.Client.ReceiveTimeout = 50;
            HostPort = ((IPEndPoint)_hostUdp.Client.LocalEndPoint!).Port;

            using (var udpProbe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
            {
                QemuPort = ((IPEndPoint)udpProbe.Client.LocalEndPoint!).Port;
            }

            QmpSocketPath = Path.Combine(repoRoot, "artifacts", $"qmp-boot-{HostPort}.sock");
            if (_enableHidQmp && File.Exists(QmpSocketPath))
            {
                File.Delete(QmpSocketPath);
            }

            _workerThread = new Thread(ReceiveLoop)
            {
                IsBackground = true,
                Name = "Basalt.QemuIoPeerHarness"
            };
            _workerThread.Start();
        }

        /// <summary>Waits until at least <paramref name="minCount"/> valid HTTPS responses have been sent on port 443, or throws on timeout.</summary>
        /// <param name="minCount">Required minimum completed HTTPS response count.</param>
        /// <param name="timeoutMs">Maximum wait time in milliseconds.</param>
        internal void WaitForHttpsResponses(int minCount, int timeoutMs)
        {
            long deadline = Environment.TickCount64 + timeoutMs;
            while (Environment.TickCount64 < deadline)
            {
                if (CompletedHttpsResponses >= minCount)
                {
                    Thread.Sleep(250);
                    return;
                }
                Thread.Sleep(25);
            }
            throw new TimeoutException($"Timed out waiting for {minCount} HTTPS response(s) from guest (observed {CompletedHttpsResponses})");
        }

        /// <summary>Stops the background receive thread, closes sockets, and removes the temporary QMP socket file.</summary>
        public void Dispose()
        {
            _cts.Cancel();
            try
            {
                _hostUdp.Close();
            }
            catch
            {
            }
            _hostUdp.Dispose();
            if (_workerThread.IsAlive)
            {
                _workerThread.Join(1000);
            }
            _cts.Dispose();
            foreach (TcpSessionState sess in _tcpSessions.Values)
            {
                sess.Dispose();
            }
            _tcpSessions.Clear();
            if (_enableHidQmp)
            {
                try
                {
                    if (File.Exists(QmpSocketPath))
                    {
                        File.Delete(QmpSocketPath);
                    }
                }
                catch
                {
                }
            }
        }

        /// <summary>Continuously receives raw L2 Ethernet II frames from QEMU over loopback UDP and dispatches protocol replies.</summary>
        private void ReceiveLoop()
        {
            var remoteEp = new IPEndPoint(IPAddress.Any, 0);
            while (!_cts.IsCancellationRequested)
            {
                byte[] frame;
                try
                {
                    frame = _hostUdp.Receive(ref remoteEp);
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
                {
                    CheckTcpRetransmissions();
                    continue;
                }
                catch (SocketException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }

                if (frame.Length < 14)
                {
                    continue;
                }

                try
                {
                    HandleEthernetFrame(frame, remoteEp);
                }
                catch
                {
                }
            }
        }

        /// <summary>Dispatches one raw Ethernet II frame to ARP, IPv6, ICMP, DHCP, DNS, UDP, or TCP responders.</summary>
        /// <param name="frame">Raw Ethernet II frame bytes received from QEMU.</param>
        /// <param name="remoteEp">Loopback UDP endpoint of QEMU's socket netdev.</param>
        private void HandleEthernetFrame(byte[] frame, IPEndPoint remoteEp)
        {
            ushort etherType = ReadBe16(frame, 12);
            if (etherType == 0x0806 && frame.Length >= 42)
            {
                HandleArp(frame, remoteEp);
                return;
            }
            if (etherType == 0x86DD && frame.Length >= 62)
            {
                HandleIpv6(frame, remoteEp);
                return;
            }
            if (etherType != 0x0800 || frame.Length < 34)
            {
                return;
            }

            int ihl = (frame[14] & 0x0F) * 4;
            if (ihl < 20 || frame.Length < 14 + ihl)
            {
                return;
            }

            ushort ipTotalLen = ReadBe16(frame, 16);
            if (ipTotalLen < ihl || 14 + ipTotalLen > frame.Length)
            {
                return;
            }

            uint srcIp = ReadBe32(frame, 26);
            uint dstIp = ReadBe32(frame, 30);
            if (dstIp != GatewayIp && dstIp != DnsIp && dstIp != 0xFFFFFFFFu)
            {
                return;
            }

            byte[] guestMac = new byte[6];
            Buffer.BlockCopy(frame, 6, guestMac, 0, 6);
            uint localResponderIp = dstIp == DnsIp ? DnsIp : GatewayIp;

            byte proto = frame[23];
            int l4Off = 14 + ihl;
            int l4Len = ipTotalLen - ihl;

            if (proto == 1 && l4Len >= 8)
            {
                HandleIcmp(frame, l4Off, l4Len, guestMac, srcIp, localResponderIp, remoteEp);
            }
            else if (proto == 17 && l4Len >= 8)
            {
                HandleUdp(frame, l4Off, l4Len, guestMac, srcIp, localResponderIp, remoteEp);
            }
            else if (proto == 6 && l4Len >= 20)
            {
                HandleTcp(frame, l4Off, l4Len, guestMac, srcIp, localResponderIp, remoteEp);
            }
        }

        /// <summary>Replies to an ARP Request targeting <see cref="GatewayIp"/> or <see cref="DnsIp"/> with <see cref="GatewayMac"/>.</summary>
        /// <param name="frame">Incoming 42+ byte Ethernet+ARP frame.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void HandleArp(byte[] frame, IPEndPoint remoteEp)
        {
            ushort op = ReadBe16(frame, 20);
            uint targetIp = ReadBe32(frame, 38);
            if (op != 1 || (targetIp != GatewayIp && targetIp != DnsIp))
            {
                return;
            }

            byte[] senderMac = new byte[6];
            Buffer.BlockCopy(frame, 22, senderMac, 0, 6);
            uint senderIp = ReadBe32(frame, 28);

            byte[] reply = new byte[42];
            Buffer.BlockCopy(senderMac, 0, reply, 0, 6);
            Buffer.BlockCopy(GatewayMac, 0, reply, 6, 6);
            WriteBe16(reply, 12, 0x0806);
            WriteBe16(reply, 14, 1);
            WriteBe16(reply, 16, 0x0800);
            reply[18] = 6;
            reply[19] = 4;
            WriteBe16(reply, 20, 2);
            Buffer.BlockCopy(GatewayMac, 0, reply, 22, 6);
            WriteBe32(reply, 28, targetIp);
            Buffer.BlockCopy(senderMac, 0, reply, 32, 6);
            WriteBe32(reply, 38, senderIp);

            _hostUdp.Send(reply, reply.Length, remoteEp);
        }

        /// <summary>Handles IPv6 ICMPv6 Router Solicitations (Type 133), Neighbor Solicitations (Type 135), Echo Requests (Type 128), and IPv6 TCP (Next Header 6).</summary>
        /// <param name="frame">Incoming Ethernet+IPv6 frame.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void HandleIpv6(byte[] frame, IPEndPoint remoteEp)
        {
            if (frame.Length < 62)
            {
                return;
            }
            byte nextHdr = frame[20];
            int payLen = ReadBe16(frame, 18);
            if (payLen < 8 || 54 + payLen > frame.Length)
            {
                return;
            }
            byte[] guestMac = frame[6..12];
            byte[] guestIpv6 = frame[22..38];
            byte[] dstIpv6 = frame[38..54];

            if (nextHdr == 6 && payLen >= 20)
            {
                byte[]? localV6 = null;
                if (dstIpv6.AsSpan().SequenceEqual(PeerGlobalIpv6))
                {
                    localV6 = PeerGlobalIpv6;
                }
                else if (dstIpv6.AsSpan().SequenceEqual(PeerIpv6))
                {
                    localV6 = PeerIpv6;
                }
                if (localV6 != null)
                {
                    HandleTcpCore(frame, 54, payLen, guestMac, isIpv6: true, 0u, 0u, guestIpv6, localV6, remoteEp);
                }
                return;
            }

            if (nextHdr != 58)
            {
                return;
            }
            byte icmpType = frame[54];

            if (icmpType == 133)
            {
                const int raLen = 16 + 8 + 32 + 24;
                byte[] reply = new byte[54 + raLen];
                WriteEthIpv6HeaderFrom(reply, guestMac, PeerIpv6, guestIpv6, 58, raLen, 255);
                reply[54] = 134;
                reply[55] = 0;
                reply[58] = 64;
                reply[59] = 0;
                WriteBe16(reply, 60, 1800);
                int opt = 54 + 16;
                reply[opt] = 1;
                reply[opt + 1] = 1;
                GatewayMac.CopyTo(reply, opt + 2);
                opt += 8;
                reply[opt] = 3;
                reply[opt + 1] = 4;
                reply[opt + 2] = 64;
                reply[opt + 3] = 0xC0;
                WriteBe32(reply, opt + 4, 86400u);
                WriteBe32(reply, opt + 8, 14400u);
                Buffer.BlockCopy(PeerGlobalIpv6, 0, reply, opt + 16, 8);
                opt += 32;
                reply[opt] = 25;
                reply[opt + 1] = 3;
                WriteBe32(reply, opt + 4, 3600u);
                PeerGlobalIpv6.CopyTo(reply, opt + 8);
                WriteBe16(reply, 56, ComputeIpv6Checksum(PeerIpv6, guestIpv6, 58, reply, 54, raLen));
                _hostUdp.Send(reply, reply.Length, remoteEp);
                return;
            }

            if (icmpType == 135 && payLen >= 24)
            {
                byte[]? matchedTarget = null;
                if (frame.AsSpan(54 + 8, 16).SequenceEqual(PeerIpv6))
                {
                    matchedTarget = PeerIpv6;
                }
                else if (frame.AsSpan(54 + 8, 16).SequenceEqual(PeerGlobalIpv6))
                {
                    matchedTarget = PeerGlobalIpv6;
                }
                if (matchedTarget == null)
                {
                    return;
                }
                const int naLen = 32;
                byte[] reply = new byte[54 + naLen];
                WriteEthIpv6HeaderFrom(reply, guestMac, matchedTarget, guestIpv6, 58, naLen, 255);
                reply[54] = 136;
                reply[55] = 0;
                WriteBe32(reply, 58, 0x60000000u);
                matchedTarget.CopyTo(reply, 62);
                reply[78] = 2;
                reply[79] = 1;
                GatewayMac.CopyTo(reply, 80);
                WriteBe16(reply, 56, ComputeIpv6Checksum(matchedTarget, guestIpv6, 58, reply, 54, naLen));
                _hostUdp.Send(reply, reply.Length, remoteEp);
                return;
            }

            if (icmpType == 128)
            {
                byte[]? matchedLocal = null;
                if (dstIpv6.AsSpan().SequenceEqual(PeerIpv6))
                {
                    matchedLocal = PeerIpv6;
                }
                else if (dstIpv6.AsSpan().SequenceEqual(PeerGlobalIpv6))
                {
                    matchedLocal = PeerGlobalIpv6;
                }
                if (matchedLocal == null)
                {
                    return;
                }
                byte[] reply = new byte[54 + payLen];
                WriteEthIpv6HeaderFrom(reply, guestMac, matchedLocal, guestIpv6, 58, payLen, 64);
                Buffer.BlockCopy(frame, 54, reply, 54, payLen);
                reply[54] = 129;
                reply[55] = 0;
                WriteBe16(reply, 56, 0);
                WriteBe16(reply, 56, ComputeIpv6Checksum(matchedLocal, guestIpv6, 58, reply, 54, payLen));
                if (matchedLocal == PeerGlobalIpv6 && payLen >= 8 && ReadBe16(frame, 60) == 12)
                {
                    const int rogueRaLen = 16 + 32;
                    byte[] rogueRa = new byte[54 + rogueRaLen];
                    WriteEthIpv6HeaderFrom(rogueRa, guestMac, PeerIpv6, guestIpv6, 58, rogueRaLen, 64);
                    rogueRa[54] = 134;
                    rogueRa[58] = 64;
                    WriteBe16(rogueRa, 60, 1800);
                    int rOpt = 54 + 16;
                    rogueRa[rOpt] = 3;
                    rogueRa[rOpt + 1] = 4;
                    rogueRa[rOpt + 2] = 64;
                    rogueRa[rOpt + 3] = 0xC0;
                    WriteBe32(rogueRa, rOpt + 4, 86400u);
                    WriteBe32(rogueRa, rOpt + 8, 14400u);
                    byte[] roguePrefix = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0x12, 0x34];
                    Buffer.BlockCopy(roguePrefix, 0, rogueRa, rOpt + 16, 8);
                    WriteBe16(rogueRa, 56, ComputeIpv6Checksum(PeerIpv6, guestIpv6, 58, rogueRa, 54, rogueRaLen));
                    _hostUdp.Send(rogueRa, rogueRa.Length, remoteEp);
                }
                _hostUdp.Send(reply, reply.Length, remoteEp);
            }
        }

        /// <summary>Replies to an ICMPv4 Echo Request with a checksummed ICMPv4 Echo Reply.</summary>
        /// <param name="frame">Incoming Ethernet frame.</param>
        /// <param name="icmpOff">Byte offset of the ICMP header within <paramref name="frame"/>.</param>
        /// <param name="icmpLen">Byte length of the ICMP message.</param>
        /// <param name="guestMac">6-byte guest MAC address.</param>
        /// <param name="guestIp">Guest IPv4 address.</param>
        /// <param name="localIp">Host source IPv4 address.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void HandleIcmp(byte[] frame, int icmpOff, int icmpLen, byte[] guestMac, uint guestIp, uint localIp, IPEndPoint remoteEp)
        {
            if (frame[icmpOff] != 8 || frame[icmpOff + 1] != 0)
            {
                return;
            }

            byte[] reply = new byte[34 + icmpLen];
            WriteEthIpv4Header(reply, guestMac, localIp, guestIp, 1, icmpLen);
            Buffer.BlockCopy(frame, icmpOff, reply, 34, icmpLen);
            reply[34] = 0;
            reply[35] = 0;
            WriteBe16(reply, 36, 0);
            WriteBe16(reply, 36, ComputeChecksum16(reply, 34, icmpLen));

            _hostUdp.Send(reply, reply.Length, remoteEp);
        }

        /// <summary>Dispatches UDP port 67 (DHCPv4), port 53 (DNS), and port 9100 (QMP HID trigger) datagrams.</summary>
        /// <param name="frame">Incoming Ethernet frame.</param>
        /// <param name="udpOff">Byte offset of the UDP header within <paramref name="frame"/>.</param>
        /// <param name="udpAvail">Available L4 bytes.</param>
        /// <param name="guestMac">6-byte guest MAC address.</param>
        /// <param name="guestIp">Guest IPv4 address.</param>
        /// <param name="localIp">Host source IPv4 address.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void HandleUdp(byte[] frame, int udpOff, int udpAvail, byte[] guestMac, uint guestIp, uint localIp, IPEndPoint remoteEp)
        {
            ushort srcPort = ReadBe16(frame, udpOff);
            ushort dstPort = ReadBe16(frame, udpOff + 2);
            ushort udpLen = ReadBe16(frame, udpOff + 4);
            if (udpLen < 8 || udpLen > udpAvail)
            {
                return;
            }
            int payOff = udpOff + 8;
            int payLen = udpLen - 8;

            if (dstPort == 67 && payLen >= 244)
            {
                HandleDhcp(frame, payOff, payLen, guestMac, remoteEp);
                return;
            }

            if (dstPort == 53 && payLen >= 12)
            {
                byte[] dnsResp = BuildDnsReply(frame.AsSpan(payOff, payLen), isTcp: false);
                if (dnsResp.Length > 0)
                {
                    SendUdpPacket(guestMac, localIp, guestIp, 53, srcPort, dnsResp, remoteEp);
                }
                return;
            }

            if (dstPort == 123 && payLen >= 48)
            {
                byte[] ntpResp = new byte[48];
                ntpResp[0] = 0x24;
                ntpResp[1] = 2;
                ntpResp[2] = 6;
                ntpResp[3] = 0xEC;
                ntpResp[12] = (byte)'B';
                ntpResp[13] = (byte)'S';
                ntpResp[14] = (byte)'L';
                ntpResp[15] = (byte)'T';
                uint deterministicNtpSec = localIp == DnsIp ? 3820000000u : 4006497600u;
                WriteBe32(ntpResp, 16, deterministicNtpSec);
                Buffer.BlockCopy(frame, payOff + 40, ntpResp, 24, 8);
                WriteBe32(ntpResp, 32, deterministicNtpSec);
                WriteBe32(ntpResp, 40, deterministicNtpSec);
                SendUdpPacket(guestMac, localIp, guestIp, 123, srcPort, ntpResp, remoteEp);
                return;
            }

            if (dstPort == 9104 && payLen == DialListenerTrigger.Length && frame.AsSpan(payOff, payLen).SequenceEqual(DialListenerTrigger))
            {
                SendUdpPacket(guestMac, localIp, guestIp, dstPort, srcPort, DialListenerAck, remoteEp);
                const ushort hostPort = 54321;
                const ushort guestListenerPort = 9200;
                uint key = ((uint)guestListenerPort << 16) | hostPort;
                var sess = new TcpSessionState
                {
                    ServerSeq = PeerTcpIss + 1u,
                    ServerAckedSeq = PeerTcpIss,
                    ClientExpectedSeq = 0u,
                    LocalIp = GatewayIp,
                    GuestIp = guestIp,
                    ServerPort = hostPort,
                    ClientPort = guestListenerPort,
                    RemoteEp = remoteEp,
                    IsHostInitiated = true,
                    AwaitingGuestSynAck = true
                };
                Buffer.BlockCopy(guestMac, 0, sess.GuestMac, 0, 6);
                _tcpSessions[key] = sess;
                SendTcpSegment(guestMac, GatewayIp, guestIp, hostPort, guestListenerPort, PeerTcpIss, 0u, 0x02, Array.Empty<byte>(), remoteEp);
                return;
            }

            if (dstPort != 9100 || payLen != HidTriggerPayload.Length)
            {
                return;
            }
            for (int i = 0; i < payLen; i++)
            {
                if (frame[payOff + i] != HidTriggerPayload[i])
                {
                    return;
                }
            }

            if (_enableHidQmp && Interlocked.Exchange(ref _hidInjected, 1) == 0)
            {
                InjectHidSequenceOverQmp();
            }

            SendUdpPacket(guestMac, localIp, guestIp, dstPort, srcPort, HidAckPayload, remoteEp);
        }

        /// <summary>Replies to DHCPv4 DISCOVER with OFFER and to REQUEST with ACK assigning <see cref="DhcpAssignedGuestIp"/>.</summary>
        /// <param name="frame">Incoming Ethernet frame.</param>
        /// <param name="dhcpOff">Offset of BOOTP/DHCP payload.</param>
        /// <param name="dhcpLen">Byte length of BOOTP/DHCP payload.</param>
        /// <param name="guestMac">6-byte guest MAC address.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void HandleDhcp(byte[] frame, int dhcpOff, int dhcpLen, byte[] guestMac, IPEndPoint remoteEp)
        {
            if (frame[dhcpOff] != 1 || ReadBe32(frame, dhcpOff + 236) != 0x63825363u)
            {
                return;
            }
            uint xid = ReadBe32(frame, dhcpOff + 4);
            byte reqMsgType = 0;
            int off = 240;
            while (off < dhcpLen)
            {
                byte opt = frame[dhcpOff + off++];
                if (opt == 0)
                {
                    continue;
                }
                if (opt == 255 || off >= dhcpLen)
                {
                    break;
                }
                int len = frame[dhcpOff + off++];
                if (off + len > dhcpLen)
                {
                    break;
                }
                if (opt == 53 && len >= 1)
                {
                    reqMsgType = frame[dhcpOff + off];
                }
                off += len;
            }
            if (reqMsgType != 1 && reqMsgType != 3)
            {
                return;
            }

            uint ciaddr = ReadBe32(frame, dhcpOff + 12);
            ushort bootpFlags = ReadBe16(frame, dhcpOff + 10);
            bool isRenew = reqMsgType == 3 && ciaddr == DhcpAssignedGuestIp;
            uint leaseSec = isRenew ? 7200u : 3600u;

            byte replyType = reqMsgType == 1 ? (byte)2 : (byte)5;
            byte[] dhcp = new byte[300];
            dhcp[0] = 2;
            dhcp[1] = 1;
            dhcp[2] = 6;
            WriteBe32(dhcp, 4, xid);
            WriteBe16(dhcp, 10, isRenew ? bootpFlags : (ushort)0x8000);
            if (isRenew)
            {
                WriteBe32(dhcp, 12, ciaddr);
            }
            WriteBe32(dhcp, 16, DhcpAssignedGuestIp);
            WriteBe32(dhcp, 20, GatewayIp);
            Buffer.BlockCopy(guestMac, 0, dhcp, 28, 6);
            WriteBe32(dhcp, 236, 0x63825363u);

            int p = 240;
            dhcp[p++] = 53;
            dhcp[p++] = 1;
            dhcp[p++] = replyType;
            dhcp[p++] = 54;
            dhcp[p++] = 4;
            WriteBe32(dhcp, p, GatewayIp);
            p += 4;
            dhcp[p++] = 1;
            dhcp[p++] = 4;
            WriteBe32(dhcp, p, 0xFFFFFF00u);
            p += 4;
            dhcp[p++] = 3;
            dhcp[p++] = 4;
            WriteBe32(dhcp, p, GatewayIp);
            p += 4;
            dhcp[p++] = 6;
            dhcp[p++] = 4;
            WriteBe32(dhcp, p, DnsIp);
            p += 4;
            dhcp[p++] = 51;
            dhcp[p++] = 4;
            WriteBe32(dhcp, p, leaseSec);
            p += 4;
            dhcp[p] = 255;

            uint dstReplyIp = (isRenew && (bootpFlags & 0x8000) == 0) ? DhcpAssignedGuestIp : 0xFFFFFFFFu;
            SendUdpPacket(guestMac, GatewayIp, dstReplyIp, 67, 68, dhcp, remoteEp);
        }

        /// <summary>Builds an RFC 1035 DNS answer for pkg.basalt.os, api.basalt.os, tcpdns.basalt.os (TC=1 on UDP), or NXDOMAIN.</summary>
        /// <param name="query">Raw DNS query bytes.</param>
        /// <param name="isTcp">True when answering over TCP port 53 (suppresses TC truncation).</param>
        /// <returns>Encoded DNS response bytes, or empty array if malformed.</returns>
        private static byte[] BuildDnsReply(ReadOnlySpan<byte> query, bool isTcp)
        {
            if (query.Length < 12)
            {
                return Array.Empty<byte>();
            }
            ushort qid = (ushort)((query[0] << 8) | query[1]);
            int pos = 12;
            var nameSb = new StringBuilder();
            while (pos < query.Length)
            {
                int lbl = query[pos++];
                if (lbl == 0)
                {
                    break;
                }
                if (lbl > 63 || pos + lbl > query.Length)
                {
                    return Array.Empty<byte>();
                }
                if (nameSb.Length > 0)
                {
                    nameSb.Append('.');
                }
                nameSb.Append(Encoding.ASCII.GetString(query.Slice(pos, lbl)));
                pos += lbl;
            }
            if (pos + 4 > query.Length)
            {
                return Array.Empty<byte>();
            }
            ushort qtype = (ushort)((query[pos] << 8) | query[pos + 1]);
            int qEnd = pos + 4;
            string qname = nameSb.ToString().ToLowerInvariant();

            using var ms = new MemoryStream();
            if (qname == "tcpdns.basalt.os" && !isTcp)
            {
                byte[] trunc = new byte[qEnd];
                query[..qEnd].CopyTo(trunc);
                trunc[2] = 0x83;
                trunc[3] = 0x80;
                trunc[6] = 0;
                trunc[7] = 0;
                return trunc;
            }

            if (qname == "loop.dns.invalid")
            {
                ms.WriteByte((byte)(qid >> 8));
                ms.WriteByte((byte)(qid & 0xFF));
                ms.Write([0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                ms.Write([0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
                ms.Write([0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 0x0A, 0x00, 0x02, 0x02]);
                return ms.ToArray();
            }

            bool knownHost = qname is "pkg.basalt.os" or "api.basalt.os" or "tcpdns.basalt.os" or "basalt.os" or "v6.basalt.os";
            if (!knownHost)
            {
                byte[] nx = new byte[qEnd];
                query[..qEnd].CopyTo(nx);
                nx[2] = 0x81;
                nx[3] = 0x83;
                nx[6] = 0;
                nx[7] = 0;
                return nx;
            }

            ms.WriteByte((byte)(qid >> 8));
            ms.WriteByte((byte)(qid & 0xFF));
            ms.Write([0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
            ms.Write(query[12..qEnd]);

            ms.Write([0xC0, 0x0C]);
            if (qtype == 28)
            {
                ms.Write([0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10]);
                ms.Write(qname == "v6.basalt.os" ? PeerGlobalIpv6 : PeerIpv6);
            }
            else
            {
                ms.Write([0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04]);
                ms.Write([0x0A, 0x00, 0x02, 0x02]);
            }
            return ms.ToArray();
        }

        /// <summary>Routes an IPv4 TCP segment into <see cref="HandleTcpCore"/>.</summary>
        /// <param name="frame">Incoming Ethernet frame.</param>
        /// <param name="tcpOff">Byte offset of the TCP header within <paramref name="frame"/>.</param>
        /// <param name="tcpLen">Total TCP segment byte length.</param>
        /// <param name="guestMac">6-byte guest MAC address.</param>
        /// <param name="guestIp">Guest IPv4 address.</param>
        /// <param name="localIp">Host source IPv4 address.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void HandleTcp(byte[] frame, int tcpOff, int tcpLen, byte[] guestMac, uint guestIp, uint localIp, IPEndPoint remoteEp) =>
            HandleTcpCore(frame, tcpOff, tcpLen, guestMac, isIpv6: false, guestIp, localIp, Array.Empty<byte>(), Array.Empty<byte>(), remoteEp);

        /// <summary>Serves stateful dual-stack IPv4/IPv6 TCP connections across plaintext echo/stress/DNS, host-dialed listener sessions, and TLS 1.3 ports 443 and 8443..8450.</summary>
        /// <param name="frame">Incoming Ethernet frame.</param>
        /// <param name="tcpOff">Byte offset of the TCP header within <paramref name="frame"/>.</param>
        /// <param name="tcpLen">Total TCP segment byte length.</param>
        /// <param name="guestMac">6-byte guest MAC address.</param>
        /// <param name="isIpv6">True when carried inside IPv6.</param>
        /// <param name="guestIp">Guest IPv4 address when IPv4.</param>
        /// <param name="localIp">Host IPv4 address when IPv4.</param>
        /// <param name="guestIpv6">Guest 16-byte IPv6 address when IPv6.</param>
        /// <param name="localIpv6">Host 16-byte IPv6 address when IPv6.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void HandleTcpCore(
            byte[] frame,
            int tcpOff,
            int tcpLen,
            byte[] guestMac,
            bool isIpv6,
            uint guestIp,
            uint localIp,
            byte[] guestIpv6,
            byte[] localIpv6,
            IPEndPoint remoteEp)
        {
            ushort srcPort = ReadBe16(frame, tcpOff);
            ushort dstPort = ReadBe16(frame, tcpOff + 2);
            bool supported = dstPort is 9101 or 9102 or 9103 or 53 or 443 or 8443 or 8444 or 8445 or 8446 or 8447 or 8448 or 8449 or 8450 or 8451 or 8452 or 8453 or 8454 or 54321;
            if (!supported)
            {
                return;
            }

            uint seq = ReadBe32(frame, tcpOff + 4);
            int dataOff = ((frame[tcpOff + 12] >> 4) & 0x0F) * 4;
            if (dataOff < 20 || dataOff > tcpLen)
            {
                return;
            }
            byte flags = frame[tcpOff + 13];
            int dataLen = tcpLen - dataOff;
            uint key = ((uint)srcPort << 16) | dstPort;

            if (dstPort == 54321 && _tcpSessions.TryGetValue(key, out TcpSessionState? dialState) && dialState.IsHostInitiated)
            {
                Buffer.BlockCopy(guestMac, 0, dialState.GuestMac, 0, 6);
                dialState.RemoteEp = remoteEp;
                if (dialState.AwaitingGuestSynAck && (flags & 0x12) == 0x12)
                {
                    dialState.AwaitingGuestSynAck = false;
                    dialState.ServerAckedSeq = dialState.ServerSeq;
                    dialState.ClientExpectedSeq = seq + 1u;
                    SendSessionTcpSegment(dialState, dialState.ServerSeq, dialState.ClientExpectedSeq, 0x10, Array.Empty<byte>());
                    SendTcpStreamChunked(dialState, ListenerGreetingPayload, appendFin: false);
                    return;
                }
                if (dataLen > 0 && seq == dialState.ClientExpectedSeq)
                {
                    dialState.ClientExpectedSeq += (uint)dataLen;
                    SendSessionTcpSegment(dialState, dialState.ServerSeq, dialState.ClientExpectedSeq, 0x11, Array.Empty<byte>());
                    dialState.ServerSeq += 1u;
                    return;
                }
                if ((flags & 0x04) != 0)
                {
                    RemoveAndDisposeSession(key);
                    return;
                }
                if ((flags & 0x01) != 0)
                {
                    dialState.ClientExpectedSeq += 1u;
                    SendSessionTcpSegment(dialState, dialState.ServerSeq, dialState.ClientExpectedSeq, 0x10, Array.Empty<byte>());
                    RemoveAndDisposeSession(key);
                }
                return;
            }

            if ((flags & 0x02) != 0)
            {
                var sess = new TcpSessionState
                {
                    IsIpv6 = isIpv6,
                    ServerSeq = PeerTcpIss + 1u,
                    ServerAckedSeq = PeerTcpIss + 1u,
                    ClientExpectedSeq = seq + 1u,
                    LocalIp = localIp,
                    GuestIp = guestIp,
                    ServerPort = dstPort,
                    ClientPort = srcPort,
                    RemoteEp = remoteEp
                };
                Buffer.BlockCopy(guestMac, 0, sess.GuestMac, 0, 6);
                if (isIpv6)
                {
                    Buffer.BlockCopy(guestIpv6, 0, sess.GuestIpv6, 0, 16);
                    Buffer.BlockCopy(localIpv6, 0, sess.LocalIpv6, 0, 16);
                }
                sess.TlsServer = dstPort is 443 or 8443 or 8444 or 8445 or 8446 or 8447 or 8448 or 8449 or 8450 or 8451 or 8452 or 8453 or 8454
                    ? new Tls13TestServer(dstPort, () => sess.PendingHttpsCompletion = true)
                    : null;
                RemoveAndDisposeSession(key);
                _tcpSessions[key] = sess;
                SendSessionTcpSegment(sess, PeerTcpIss, seq + 1u, 0x12, Array.Empty<byte>());
                return;
            }

            if (!_tcpSessions.TryGetValue(key, out TcpSessionState? state))
            {
                return;
            }

            if ((flags & 0x04) != 0)
            {
                RemoveAndDisposeSession(key);
                return;
            }

            Buffer.BlockCopy(guestMac, 0, state.GuestMac, 0, 6);
            state.LocalIp = localIp;
            state.GuestIp = guestIp;
            if (isIpv6)
            {
                Buffer.BlockCopy(guestIpv6, 0, state.GuestIpv6, 0, 16);
                Buffer.BlockCopy(localIpv6, 0, state.LocalIpv6, 0, 16);
            }
            state.ServerPort = dstPort;
            state.ClientPort = srcPort;
            state.RemoteEp = remoteEp;

            if ((flags & 0x10) != 0)
            {
                uint ackNum = ReadBe32(frame, tcpOff + 8);
                int ackAdvance = unchecked((int)(ackNum - state.ServerAckedSeq));
                if (ackAdvance > 0 && unchecked((int)(ackNum - state.ServerSeq)) <= 0)
                {
                    state.ServerAckedSeq = ackNum;
                    state.DupAckCount = 0;
                    state.RetransmitCount = 0;
                    state.LastTxTickMs = Environment.TickCount64;
                }
                else if (ackAdvance == 0 &&
                    dataLen == 0 &&
                    (flags & 0x03) == 0 &&
                    state.TxStreamData != null &&
                    state.ServerAckedSeq != state.ServerSeq)
                {
                    state.DupAckCount++;
                    if (state.DupAckCount >= 2)
                    {
                        RewindAndRetransmit(state);
                        return;
                    }
                }
            }

            if (state.TxStreamData != null && dataLen > 0)
            {
                PumpPendingTcpTx(state);
            }

            if (dataLen > 0)
            {
                if (dstPort == 9102 && !state.DroppedFirstData)
                {
                    state.DroppedFirstData = true;
                    return;
                }

                if (seq != state.ClientExpectedSeq)
                {
                    SendSessionTcpSegment(state, state.ServerSeq, state.ClientExpectedSeq, 0x10, Array.Empty<byte>());
                    return;
                }
                state.ClientExpectedSeq += (uint)dataLen;
                ReadOnlySpan<byte> payload = frame.AsSpan(tcpOff + dataOff, dataLen);

                if (dstPort == 9101)
                {
                    if (payload.SequenceEqual(ExpectedHttpRequest))
                    {
                        SendSessionTcpSegment(state, state.ServerSeq, state.ClientExpectedSeq, 0x19, HttpResponsePayload);
                        state.ServerSeq += (uint)HttpResponsePayload.Length + 1u;
                    }
                    return;
                }

                if (dstPort == 9102)
                {
                    uint baseSeq = state.ServerSeq;
                    byte[] rogueArp = new byte[42];
                    Buffer.BlockCopy(guestMac, 0, rogueArp, 0, 6);
                    byte[] rogueMac = [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x00];
                    Buffer.BlockCopy(rogueMac, 0, rogueArp, 6, 6);
                    WriteBe16(rogueArp, 12, 0x0806);
                    WriteBe16(rogueArp, 14, 1);
                    WriteBe16(rogueArp, 16, 0x0800);
                    rogueArp[18] = 6;
                    rogueArp[19] = 4;
                    WriteBe16(rogueArp, 20, 2);
                    Buffer.BlockCopy(rogueMac, 0, rogueArp, 22, 6);
                    WriteBe32(rogueArp, 28, GatewayIp);
                    Buffer.BlockCopy(guestMac, 0, rogueArp, 32, 6);
                    WriteBe32(rogueArp, 38, guestIp);
                    _hostUdp.Send(rogueArp, rogueArp.Length, remoteEp);
                    SendSessionTcpSegment(state, baseSeq + 0x10000000u, state.ClientExpectedSeq, 0x04, Array.Empty<byte>());
                    byte[] seg0 = TcpStressPayload[0..1400];
                    byte[] seg1 = TcpStressPayload[1400..2800];
                    byte[] seg2 = TcpStressPayload[2800..4096];
                    SendSessionTcpSegment(state, baseSeq + 1400u, state.ClientExpectedSeq, 0x18, seg1);
                    SendSessionTcpSegment(state, baseSeq + 2800u, state.ClientExpectedSeq, 0x19, seg2);
                    SendSessionTcpSegment(state, baseSeq, state.ClientExpectedSeq, 0x18, seg0);
                    state.ServerSeq = baseSeq + (uint)TcpStressPayload.Length + 1u;
                    return;
                }

                if (dstPort == 9103)
                {
                    if ((state.TxStreamData?.Length ?? 0) + 5 + payload.Length > MaxEchoTxStreamBytes)
                    {
                        SendSessionTcpSegment(state, state.ServerSeq, state.ClientExpectedSeq, 0x04, Array.Empty<byte>());
                        RemoveAndDisposeSession(key);
                        return;
                    }
                    byte[] echoResp = new byte[5 + payload.Length];
                    Encoding.ASCII.GetBytes("ECHO:").CopyTo(echoResp, 0);
                    payload.CopyTo(echoResp.AsSpan(5));
                    SendTcpStreamChunked(state, echoResp, appendFin: false);
                    return;
                }

                if (dstPort == 53)
                {
                    if (state.DnsTcpRx.Length + payload.Length > MaxDnsTcpBytes)
                    {
                        SendSessionTcpSegment(state, state.ServerSeq, state.ClientExpectedSeq, 0x04, Array.Empty<byte>());
                        RemoveAndDisposeSession(key);
                        return;
                    }
                    state.DnsTcpRx.Write(payload);
                    if (state.DnsTcpRx.TryGetBuffer(out ArraySegment<byte> dnsSeg) && dnsSeg.Count >= 2)
                    {
                        int reqLen = (dnsSeg.Array![dnsSeg.Offset] << 8) | dnsSeg.Array[dnsSeg.Offset + 1];
                        if (dnsSeg.Count >= 2 + reqLen)
                        {
                            byte[] dnsAns = BuildDnsReply(dnsSeg.AsSpan(2, reqLen), isTcp: true);
                            state.DnsTcpRx.SetLength(0);
                            byte[] framed = new byte[2 + dnsAns.Length];
                            framed[0] = (byte)(dnsAns.Length >> 8);
                            framed[1] = (byte)(dnsAns.Length & 0xFF);
                            dnsAns.CopyTo(framed, 2);
                            SendSessionTcpSegment(state, state.ServerSeq, state.ClientExpectedSeq, 0x19, framed);
                            state.ServerSeq += (uint)framed.Length + 1u;
                        }
                    }
                    return;
                }

                if (state.TlsServer != null)
                {
                    byte[] outBytes = state.TlsServer.OnTcpData(payload, out bool sendFin);
                    if (outBytes.Length == 0 && !sendFin)
                    {
                        SendSessionTcpSegment(state, state.ServerSeq, state.ClientExpectedSeq, 0x10, Array.Empty<byte>());
                    }
                    else
                    {
                        SendTcpStreamChunked(state, outBytes, sendFin);
                    }
                    return;
                }
            }

            if (state.TxStreamData != null)
            {
                PumpPendingTcpTx(state);
            }

            if ((flags & 0x01) != 0)
            {
                if (state.PendingHttpsCompletion)
                {
                    state.PendingHttpsCompletion = false;
                    Interlocked.Increment(ref _completedHttpsResponses);
                }
                state.ClientExpectedSeq += 1u;
                SendSessionTcpSegment(state, state.ServerSeq, state.ClientExpectedSeq, 0x10, Array.Empty<byte>());
                RemoveAndDisposeSession(key);
            }
        }

        /// <summary>Maximum buffered TCP DNS message bytes per RFC 1035 (2-byte length prefix plus 65,535-byte payload).</summary>
        private const int MaxDnsTcpBytes = 65537;

        /// <summary>Maximum retained outbound TCP echo stream bytes per session (16 KB).</summary>
        private const int MaxEchoTxStreamBytes = 16384;

        /// <summary>Removes and disposes the TCP session state associated with <paramref name="key"/> if present.</summary>
        /// <param name="key">Session lookup key.</param>
        private void RemoveAndDisposeSession(uint key)
        {
            if (_tcpSessions.Remove(key, out TcpSessionState? removed))
            {
                removed.Dispose();
            }
        }

        /// <summary>Queues an outbound TCP byte stream with optional trailing FIN and transmits within the bounded ACK-clocked window.</summary>
        /// <param name="state">Active TCP session tracking sequence numbers, peer endpoint, and unacknowledged stream bytes.</param>
        /// <param name="data">Outbound byte payload.</param>
        /// <param name="appendFin">True to set FIN after the final payload byte.</param>
        private void SendTcpStreamChunked(TcpSessionState state, byte[] data, bool appendFin)
        {
            if (data.Length == 0 && !appendFin)
            {
                return;
            }
            if (state.TxStreamData != null)
            {
                int ackedOff = Math.Clamp(unchecked((int)(state.ServerAckedSeq - state.TxStreamStartSeq)), 0, state.TxStreamData.Length);
                int remain = state.TxStreamData.Length - ackedOff;
                byte[] merged = new byte[remain + data.Length];
                if (remain > 0)
                {
                    Buffer.BlockCopy(state.TxStreamData, ackedOff, merged, 0, remain);
                }
                if (data.Length > 0)
                {
                    Buffer.BlockCopy(data, 0, merged, remain, data.Length);
                }
                state.TxStreamData = merged;
                state.TxStreamStartSeq = state.ServerAckedSeq;
                state.TxStreamSentOff = Math.Clamp(unchecked((int)(state.ServerSeq - state.ServerAckedSeq)), 0, merged.Length);
                state.TxStreamFin = state.TxStreamFin || appendFin;
            }
            else
            {
                state.TxStreamData = data;
                state.TxStreamStartSeq = state.ServerSeq;
                state.TxStreamSentOff = 0;
                state.TxStreamFin = appendFin;
                state.TxStreamFinSent = false;
                state.DupAckCount = 0;
                state.RetransmitCount = 0;
            }
            PumpPendingTcpTx(state);
        }

        /// <summary>Transmits queued outbound TCP segments up to an 8-segment ACK-clocked window and retains bytes until acknowledged.</summary>
        /// <param name="state">Active TCP session tracking queued stream data and peer ACK state.</param>
        private void PumpPendingTcpTx(TcpSessionState state)
        {
            int segMax = state.IsIpv6 ? 1360 : 1400;
            int maxInFlight = 8 * segMax;
            byte[]? data = state.TxStreamData;
            if (data == null || state.RemoteEp == null)
            {
                return;
            }
            int ackedSpan = unchecked((int)(state.ServerAckedSeq - state.TxStreamStartSeq));
            if (state.PendingHttpsCompletion && ackedSpan >= data.Length)
            {
                state.PendingHttpsCompletion = false;
                Interlocked.Increment(ref _completedHttpsResponses);
            }
            int totalSeqSpan = data.Length + (state.TxStreamFin ? 1 : 0);
            if (ackedSpan >= totalSeqSpan)
            {
                state.TxStreamData = null;
                state.TxStreamSentOff = 0;
                state.TxStreamFin = false;
                state.TxStreamFinSent = false;
                state.DupAckCount = 0;
                state.RetransmitCount = 0;
                return;
            }
            if (ackedSpan > 0 && ackedSpan >= data.Length / 2 && data.Length >= 65536)
            {
                int remain = data.Length - ackedSpan;
                byte[] trimmed = new byte[remain];
                Buffer.BlockCopy(data, ackedSpan, trimmed, 0, remain);
                state.TxStreamData = trimmed;
                state.TxStreamStartSeq = state.ServerAckedSeq;
                state.TxStreamSentOff = Math.Clamp(state.TxStreamSentOff - ackedSpan, 0, remain);
                data = trimmed;
            }
            while (state.TxStreamSentOff < data.Length || (state.TxStreamFin && !state.TxStreamFinSent))
            {
                int inFlight = unchecked((int)(state.ServerSeq - state.ServerAckedSeq));
                if (inFlight >= maxInFlight)
                {
                    break;
                }
                int chunk = Math.Min(segMax, data.Length - state.TxStreamSentOff);
                bool isLast = state.TxStreamSentOff + chunk == data.Length;
                bool sendFinNow = isLast && state.TxStreamFin && !state.TxStreamFinSent;
                if (chunk == 0 && !sendFinNow)
                {
                    break;
                }
                byte fl = (byte)((chunk > 0 ? 0x18 : 0x10) | (sendFinNow ? 0x01 : 0x00));
                byte[] payload = chunk > 0 ? data[state.TxStreamSentOff..(state.TxStreamSentOff + chunk)] : Array.Empty<byte>();
                SendSessionTcpSegment(state, state.ServerSeq, state.ClientExpectedSeq, fl, payload);
                state.ServerSeq += (uint)chunk + (sendFinNow ? 1u : 0u);
                state.TxStreamSentOff += chunk;
                if (sendFinNow)
                {
                    state.TxStreamFinSent = true;
                }
                state.LastTxTickMs = Environment.TickCount64;
            }
        }

        /// <summary>Rewinds an active outbound TCP stream to the guest's highest acknowledged sequence number and retransmits one window.</summary>
        /// <param name="state">Active TCP session with unacknowledged outbound stream bytes.</param>
        private void RewindAndRetransmit(TcpSessionState state)
        {
            byte[]? data = state.TxStreamData;
            if (data == null || state.RemoteEp == null)
            {
                return;
            }
            int ackedOff = Math.Clamp(unchecked((int)(state.ServerAckedSeq - state.TxStreamStartSeq)), 0, data.Length);
            state.ServerSeq = state.TxStreamStartSeq + (uint)ackedOff;
            state.TxStreamSentOff = ackedOff;
            state.TxStreamFinSent = false;
            state.DupAckCount = 0;
            PumpPendingTcpTx(state);
        }

        /// <summary>Checks active TCP sessions on UDP receive timeout and retransmits unacknowledged streams idle for at least 100 ms.</summary>
        private void CheckTcpRetransmissions()
        {
            long nowMs = Environment.TickCount64;
            foreach (TcpSessionState state in _tcpSessions.Values)
            {
                if (state.TxStreamData != null && state.RemoteEp != null && (nowMs - state.LastTxTickMs) >= 100)
                {
                    if (state.RetransmitCount < 30)
                    {
                        state.RetransmitCount++;
                        RewindAndRetransmit(state);
                    }
                    else
                    {
                        state.TxStreamData = null;
                        state.TxStreamSentOff = 0;
                        state.TxStreamFin = false;
                        state.TxStreamFinSent = false;
                    }
                }
            }
        }

        /// <summary>Constructs and sends one checksummed Ethernet+IPv4+UDP datagram to QEMU.</summary>
        /// <param name="guestMac">Destination 6-byte guest MAC.</param>
        /// <param name="srcIp">Host source IPv4 address.</param>
        /// <param name="dstIp">Destination IPv4 address.</param>
        /// <param name="srcPort">Source UDP port.</param>
        /// <param name="dstPort">Destination UDP port.</param>
        /// <param name="payload">UDP payload bytes.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void SendUdpPacket(byte[] guestMac, uint srcIp, uint dstIp, ushort srcPort, ushort dstPort, byte[] payload, IPEndPoint remoteEp)
        {
            int udpLen = 8 + payload.Length;
            byte[] reply = new byte[34 + udpLen];
            WriteEthIpv4Header(reply, guestMac, srcIp, dstIp, 17, udpLen);
            WriteBe16(reply, 34, srcPort);
            WriteBe16(reply, 36, dstPort);
            WriteBe16(reply, 38, (ushort)udpLen);
            WriteBe16(reply, 40, 0);
            Buffer.BlockCopy(payload, 0, reply, 42, payload.Length);
            ushort csum = ComputeTransportChecksum(srcIp, dstIp, 17, reply, 34, udpLen);
            WriteBe16(reply, 40, csum == 0 ? (ushort)0xFFFF : csum);
            _hostUdp.Send(reply, reply.Length, remoteEp);
        }

        /// <summary>Connects to QEMU's QMP Unix domain socket and injects real USB HID keystrokes (l, s, ret) and mouse move + left click.</summary>
        private void InjectHidSequenceOverQmp()
        {
            using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            sock.ReceiveTimeout = 5000;
            sock.SendTimeout = 5000;
            sock.Connect(new UnixDomainSocketEndPoint(QmpSocketPath));

            using var stream = new NetworkStream(sock, ownsSocket: false);
            using var reader = new StreamReader(stream, Encoding.ASCII);
            using var writer = new StreamWriter(stream, Encoding.ASCII) { NewLine = "\n", AutoFlush = true };

            _ = reader.ReadLine();
            SendQmpCommand(writer, reader, "{\"execute\":\"qmp_capabilities\"}");

            string[] events =
            [
                "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"key\":{\"type\":\"qcode\",\"data\":\"l\"},\"down\":true}}]}}",
                "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"key\":{\"type\":\"qcode\",\"data\":\"l\"},\"down\":false}}]}}",
                "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"key\":{\"type\":\"qcode\",\"data\":\"s\"},\"down\":true}}]}}",
                "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"key\":{\"type\":\"qcode\",\"data\":\"s\"},\"down\":false}}]}}",
                "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"key\":{\"type\":\"qcode\",\"data\":\"ret\"},\"down\":true}}]}}",
                "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"key\":{\"type\":\"qcode\",\"data\":\"ret\"},\"down\":false}}]}}",
                "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"rel\",\"data\":{\"axis\":\"x\",\"value\":60}},{\"type\":\"rel\",\"data\":{\"axis\":\"y\",\"value\":50}}]}}",
                "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"btn\",\"data\":{\"button\":\"left\",\"down\":true}}]}}",
                "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"btn\",\"data\":{\"button\":\"left\",\"down\":false}}]}}"
            ];

            foreach (string cmd in events)
            {
                SendQmpCommand(writer, reader, cmd);
                Thread.Sleep(20);
            }
        }

        /// <summary>Writes one QMP JSON command and consumes QMP responses until a return or error reply arrives.</summary>
        /// <param name="writer">ASCII QMP stream writer.</param>
        /// <param name="reader">ASCII QMP stream reader.</param>
        /// <param name="json">Single-line QMP JSON command.</param>
        private static void SendQmpCommand(StreamWriter writer, StreamReader reader, string json)
        {
            writer.WriteLine(json);
            for (int i = 0; i < 8; i++)
            {
                string? line = reader.ReadLine();
                if (line == null || line.Contains("\"return\"", StringComparison.Ordinal) || line.Contains("\"error\"", StringComparison.Ordinal))
                {
                    break;
                }
            }
        }

        /// <summary>Sends a checksummed IPv4 or IPv6 TCP segment for <paramref name="state"/>.</summary>
        /// <param name="state">Active dual-stack TCP session state.</param>
        /// <param name="seq">TCP sequence number.</param>
        /// <param name="ack">TCP acknowledgement number.</param>
        /// <param name="flags">TCP flags byte.</param>
        /// <param name="payload">TCP payload bytes.</param>
        private void SendSessionTcpSegment(TcpSessionState state, uint seq, uint ack, byte flags, byte[] payload)
        {
            if (state.RemoteEp == null)
            {
                return;
            }
            if (state.IsIpv6)
            {
                SendTcpSegmentIpv6(state.GuestMac, state.LocalIpv6, state.GuestIpv6, state.ServerPort, state.ClientPort, seq, ack, flags, payload, state.RemoteEp);
            }
            else
            {
                SendTcpSegment(state.GuestMac, state.LocalIp, state.GuestIp, state.ServerPort, state.ClientPort, seq, ack, flags, payload, state.RemoteEp);
            }
        }

        /// <summary>Constructs and transmits a checksummed Ethernet+IPv6+TCP segment to QEMU.</summary>
        /// <param name="guestMac">Destination 6-byte guest MAC address.</param>
        /// <param name="srcIpv6">Host 16-byte source IPv6 address.</param>
        /// <param name="guestIpv6">Destination 16-byte guest IPv6 address.</param>
        /// <param name="srcPort">Source TCP port.</param>
        /// <param name="dstPort">Destination TCP port.</param>
        /// <param name="seq">TCP sequence number.</param>
        /// <param name="ack">TCP acknowledgement number.</param>
        /// <param name="flags">TCP control flags byte.</param>
        /// <param name="payload">TCP payload bytes.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void SendTcpSegmentIpv6(
            byte[] guestMac,
            byte[] srcIpv6,
            byte[] guestIpv6,
            ushort srcPort,
            ushort dstPort,
            uint seq,
            uint ack,
            byte flags,
            byte[] payload,
            IPEndPoint remoteEp)
        {
            int tcpLen = 20 + payload.Length;
            byte[] frame = new byte[54 + tcpLen];
            WriteEthIpv6HeaderFrom(frame, guestMac, srcIpv6, guestIpv6, 6, tcpLen, 64);
            WriteBe16(frame, 54, srcPort);
            WriteBe16(frame, 56, dstPort);
            WriteBe32(frame, 58, seq);
            WriteBe32(frame, 62, ack);
            frame[66] = 0x50;
            frame[67] = flags;
            WriteBe16(frame, 68, 32768);
            WriteBe16(frame, 70, 0);
            WriteBe16(frame, 72, 0);
            if (payload.Length > 0)
            {
                Buffer.BlockCopy(payload, 0, frame, 74, payload.Length);
            }
            WriteBe16(frame, 70, ComputeIpv6Checksum(srcIpv6, guestIpv6, 6, frame, 54, tcpLen));
            _hostUdp.Send(frame, frame.Length, remoteEp);
        }

        /// <summary>Constructs and transmits a checksummed Ethernet+IPv4+TCP segment to QEMU.</summary>
        /// <param name="guestMac">Destination 6-byte guest MAC address.</param>
        /// <param name="srcIp">Host source IPv4 address.</param>
        /// <param name="guestIp">Destination guest IPv4 address.</param>
        /// <param name="srcPort">Source TCP port.</param>
        /// <param name="dstPort">Destination TCP port.</param>
        /// <param name="seq">TCP sequence number.</param>
        /// <param name="ack">TCP acknowledgement number.</param>
        /// <param name="flags">TCP control flags byte.</param>
        /// <param name="payload">TCP payload bytes.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void SendTcpSegment(
            byte[] guestMac,
            uint srcIp,
            uint guestIp,
            ushort srcPort,
            ushort dstPort,
            uint seq,
            uint ack,
            byte flags,
            byte[] payload,
            IPEndPoint remoteEp)
        {
            int tcpLen = 20 + payload.Length;
            byte[] frame = new byte[34 + tcpLen];
            WriteEthIpv4Header(frame, guestMac, srcIp, guestIp, 6, tcpLen);
            WriteBe16(frame, 34, srcPort);
            WriteBe16(frame, 36, dstPort);
            WriteBe32(frame, 38, seq);
            WriteBe32(frame, 42, ack);
            frame[46] = 0x50;
            frame[47] = flags;
            WriteBe16(frame, 48, 32768);
            WriteBe16(frame, 50, 0);
            WriteBe16(frame, 52, 0);
            if (payload.Length > 0)
            {
                Buffer.BlockCopy(payload, 0, frame, 54, payload.Length);
            }
            WriteBe16(frame, 50, ComputeTransportChecksum(srcIp, guestIp, 6, frame, 34, tcpLen));
            _hostUdp.Send(frame, frame.Length, remoteEp);
        }

        /// <summary>Populates a 14-byte Ethernet II header and 20-byte IPv4 header with valid checksum.</summary>
        /// <param name="frame">Target frame buffer (at least 34 bytes).</param>
        /// <param name="dstMac">Destination 6-byte Ethernet MAC address.</param>
        /// <param name="srcIp">Source IPv4 address.</param>
        /// <param name="dstIp">Destination IPv4 address.</param>
        /// <param name="proto">IPv4 protocol identifier (1=ICMP, 6=TCP, 17=UDP).</param>
        /// <param name="l4Len">Length of the L4 payload following the 20-byte IPv4 header.</param>
        private void WriteEthIpv4Header(byte[] frame, byte[] dstMac, uint srcIp, uint dstIp, byte proto, int l4Len)
        {
            Buffer.BlockCopy(dstMac, 0, frame, 0, 6);
            Buffer.BlockCopy(GatewayMac, 0, frame, 6, 6);
            WriteBe16(frame, 12, 0x0800);

            frame[14] = 0x45;
            frame[15] = 0x00;
            WriteBe16(frame, 16, (ushort)(20 + l4Len));
            WriteBe16(frame, 18, _ipIdent++);
            WriteBe16(frame, 20, 0x4000);
            frame[22] = 64;
            frame[23] = proto;
            WriteBe16(frame, 24, 0);
            WriteBe32(frame, 26, srcIp);
            WriteBe32(frame, 30, dstIp);
            WriteBe16(frame, 24, ComputeChecksum16(frame, 14, 20));
        }

        /// <summary>Populates a 14-byte Ethernet II header and 40-byte IPv6 header from an explicit <paramref name="srcIpv6"/>.</summary>
        /// <param name="frame">Target frame buffer (at least 54 bytes).</param>
        /// <param name="dstMac">Destination 6-byte Ethernet MAC address.</param>
        /// <param name="srcIpv6">Source 16-byte IPv6 address.</param>
        /// <param name="dstIpv6">Destination 16-byte IPv6 address.</param>
        /// <param name="nextHdr">Upper-layer Next Header protocol number (58=ICMPv6, 6=TCP).</param>
        /// <param name="payLen">Payload byte length following the 40-byte IPv6 header.</param>
        /// <param name="hopLimit">IPv6 Hop Limit.</param>
        private static void WriteEthIpv6HeaderFrom(byte[] frame, byte[] dstMac, byte[] srcIpv6, byte[] dstIpv6, byte nextHdr, int payLen, byte hopLimit)
        {
            Buffer.BlockCopy(dstMac, 0, frame, 0, 6);
            Buffer.BlockCopy(GatewayMac, 0, frame, 6, 6);
            WriteBe16(frame, 12, 0x86DD);
            WriteBe32(frame, 14, 0x60000000u);
            WriteBe16(frame, 18, (ushort)payLen);
            frame[20] = nextHdr;
            frame[21] = hopLimit;
            srcIpv6.CopyTo(frame, 22);
            dstIpv6.CopyTo(frame, 38);
        }

        /// <summary>Computes an RFC 1071 16-bit ones-complement checksum over a slice of <paramref name="buf"/>.</summary>
        /// <param name="buf">Byte array containing header or payload bytes.</param>
        /// <param name="off">Starting byte offset.</param>
        /// <param name="len">Number of bytes to checksum.</param>
        /// <returns>16-bit internet checksum in host byte order.</returns>
        private static ushort ComputeChecksum16(byte[] buf, int off, int len)
        {
            uint sum = 0;
            int i = 0;
            while (i + 1 < len)
            {
                sum += ((uint)buf[off + i] << 8) | buf[off + i + 1];
                i += 2;
            }
            if (i < len)
            {
                sum += (uint)buf[off + i] << 8;
            }
            while ((sum >> 16) != 0)
            {
                sum = (sum & 0xFFFFu) + (sum >> 16);
            }
            return (ushort)(~sum & 0xFFFFu);
        }

        /// <summary>Computes an IPv4 pseudo-header plus transport checksum for UDP or TCP segments.</summary>
        /// <param name="srcIp">Source IPv4 address.</param>
        /// <param name="dstIp">Destination IPv4 address.</param>
        /// <param name="proto">IPv4 protocol identifier (6=TCP, 17=UDP).</param>
        /// <param name="buf">Frame buffer containing the transport segment.</param>
        /// <param name="segOff">Starting byte offset of the transport header.</param>
        /// <param name="segLen">Total byte length of the transport header and payload.</param>
        /// <returns>16-bit transport checksum in host byte order.</returns>
        private static ushort ComputeTransportChecksum(uint srcIp, uint dstIp, uint proto, byte[] buf, int segOff, int segLen)
        {
            uint sum = ((srcIp >> 16) & 0xFFFFu) + (srcIp & 0xFFFFu)
                + ((dstIp >> 16) & 0xFFFFu) + (dstIp & 0xFFFFu)
                + proto + (uint)segLen;
            int i = 0;
            while (i + 1 < segLen)
            {
                sum += ((uint)buf[segOff + i] << 8) | buf[segOff + i + 1];
                i += 2;
            }
            if (i < segLen)
            {
                sum += (uint)buf[segOff + i] << 8;
            }
            while ((sum >> 16) != 0)
            {
                sum = (sum & 0xFFFFu) + (sum >> 16);
            }
            return (ushort)(~sum & 0xFFFFu);
        }

        /// <summary>Computes an IPv6 pseudo-header plus upper-layer 16-bit checksum.</summary>
        /// <param name="srcIpv6">16-byte source IPv6 address.</param>
        /// <param name="dstIpv6">16-byte destination IPv6 address.</param>
        /// <param name="nextHdr">Upper-layer Next Header protocol number.</param>
        /// <param name="buf">Frame buffer.</param>
        /// <param name="segOff">Upper-layer payload starting offset.</param>
        /// <param name="segLen">Upper-layer payload byte length.</param>
        /// <returns>16-bit checksum in host byte order.</returns>
        private static ushort ComputeIpv6Checksum(byte[] srcIpv6, byte[] dstIpv6, uint nextHdr, byte[] buf, int segOff, int segLen)
        {
            uint sum = nextHdr + (uint)segLen;
            for (int i = 0; i < 16; i += 2)
            {
                sum += ((uint)srcIpv6[i] << 8) | srcIpv6[i + 1];
                sum += ((uint)dstIpv6[i] << 8) | dstIpv6[i + 1];
            }
            int p = 0;
            while (p + 1 < segLen)
            {
                sum += ((uint)buf[segOff + p] << 8) | buf[segOff + p + 1];
                p += 2;
            }
            if (p < segLen)
            {
                sum += (uint)buf[segOff + p] << 8;
            }
            while ((sum >> 16) != 0)
            {
                sum = (sum & 0xFFFFu) + (sum >> 16);
            }
            return (ushort)(~sum & 0xFFFFu);
        }

        /// <summary>Builds the deterministic 4,096-byte TCP port 9102 out-of-order stress test payload.</summary>
        /// <returns>4,096-byte deterministic pattern array.</returns>
        private static byte[] BuildTcpStressPayload()
        {
            byte[] buf = new byte[4096];
            for (int i = 0; i < buf.Length; i++)
            {
                buf[i] = (byte)((i * 37 + 19) & 0xFF);
            }
            return buf;
        }

        /// <summary>Reads a 16-bit big-endian integer from <paramref name="buf"/>.</summary>
        /// <param name="buf">Source byte array.</param>
        /// <param name="off">Byte offset.</param>
        /// <returns>Host-order 16-bit integer.</returns>
        private static ushort ReadBe16(byte[] buf, int off) => (ushort)((buf[off] << 8) | buf[off + 1]);

        /// <summary>Reads a 32-bit big-endian integer from <paramref name="buf"/>.</summary>
        /// <param name="buf">Source byte array.</param>
        /// <param name="off">Byte offset.</param>
        /// <returns>Host-order 32-bit integer.</returns>
        private static uint ReadBe32(byte[] buf, int off) =>
            ((uint)buf[off] << 24) | ((uint)buf[off + 1] << 16) | ((uint)buf[off + 2] << 8) | buf[off + 3];

        /// <summary>Writes a 16-bit big-endian integer into <paramref name="buf"/>.</summary>
        /// <param name="buf">Destination byte array.</param>
        /// <param name="off">Byte offset.</param>
        /// <param name="val">Host-order 16-bit value.</param>
        private static void WriteBe16(byte[] buf, int off, ushort val)
        {
            buf[off] = (byte)(val >> 8);
            buf[off + 1] = (byte)(val & 0xFF);
        }

        /// <summary>Writes a 32-bit big-endian integer into <paramref name="buf"/>.</summary>
        /// <param name="buf">Destination byte array.</param>
        /// <param name="off">Byte offset.</param>
        /// <param name="val">Host-order 32-bit value.</param>
        private static void WriteBe32(byte[] buf, int off, uint val)
        {
            buf[off] = (byte)(val >> 24);
            buf[off + 1] = (byte)((val >> 16) & 0xFF);
            buf[off + 2] = (byte)((val >> 8) & 0xFF);
            buf[off + 3] = (byte)(val & 0xFF);
        }

        /// <summary>Tracks per-connection TCP sequence numbers, loss-injection state, and optional TLS 1.3 session state.</summary>
        private sealed class TcpSessionState : IDisposable
        {
            /// <summary>Initializes an empty per-connection TCP and optional TLS session state.</summary>
            internal TcpSessionState()
            {
            }

            /// <summary>True when this TCP session runs over IPv6 rather than IPv4.</summary>
            internal bool IsIpv6;

            /// <summary>True when the host peer initiated this connection to a guest TCP listener.</summary>
            internal bool IsHostInitiated;

            /// <summary>True while a host-initiated connection is awaiting the guest's SYN-ACK.</summary>
            internal bool AwaitingGuestSynAck;

            /// <summary>Cached 16-byte host IPv6 address when <see cref="IsIpv6"/> is true.</summary>
            internal byte[] LocalIpv6 = new byte[16];

            /// <summary>Cached 16-byte guest IPv6 address when <see cref="IsIpv6"/> is true.</summary>
            internal byte[] GuestIpv6 = new byte[16];

            /// <summary>Next outbound TCP sequence number sent by the host peer.</summary>
            internal uint ServerSeq;

            /// <summary>Highest host TCP sequence number acknowledged by the guest.</summary>
            internal uint ServerAckedSeq;

            /// <summary>Cached 6-byte guest Ethernet MAC address for RTO retransmissions.</summary>
            internal byte[] GuestMac = new byte[6];

            /// <summary>Cached host IPv4 address for RTO retransmissions.</summary>
            internal uint LocalIp;

            /// <summary>Cached guest IPv4 address for RTO retransmissions.</summary>
            internal uint GuestIp;

            /// <summary>Cached host TCP port for RTO retransmissions.</summary>
            internal ushort ServerPort;

            /// <summary>Cached guest TCP port for RTO retransmissions.</summary>
            internal ushort ClientPort;

            /// <summary>Cached QEMU loopback UDP endpoint for RTO retransmissions.</summary>
            internal IPEndPoint? RemoteEp;

            /// <summary>Retained unacknowledged outbound TCP payload bytes, or null when idle.</summary>
            internal byte[]? TxStreamData;

            /// <summary>Starting TCP sequence number corresponding to byte 0 of <see cref="TxStreamData"/>.</summary>
            internal uint TxStreamStartSeq;

            /// <summary>Byte offset into <see cref="TxStreamData"/> of the next unsent segment.</summary>
            internal int TxStreamSentOff;

            /// <summary>True when FIN should follow the final byte of <see cref="TxStreamData"/>.</summary>
            internal bool TxStreamFin;

            /// <summary>True once the trailing FIN segment for <see cref="TxStreamData"/> has been sent.</summary>
            internal bool TxStreamFinSent;

            /// <summary>True when port 443 completed generating an HTTPS response awaiting guest acknowledgement.</summary>
            internal bool PendingHttpsCompletion;

            /// <summary>Consecutive duplicate pure ACK count at <see cref="ServerAckedSeq"/>.</summary>
            internal int DupAckCount;

            /// <summary>Cumulative RTO retransmission count since the last ACK advancement.</summary>
            internal int RetransmitCount;

            /// <summary>Monotonic Environment.TickCount64 timestamp of the last transmission or ACK progress.</summary>
            internal long LastTxTickMs;

            /// <summary>Next expected inbound TCP sequence number from the guest.</summary>
            internal uint ClientExpectedSeq;

            /// <summary>True once port 9102 has dropped the client's first PSH data segment to test guest RTO retransmission.</summary>
            internal bool DroppedFirstData;

            /// <summary>Accumulated TCP DNS bytes received on port 53.</summary>
            internal MemoryStream DnsTcpRx { get; } = new MemoryStream();

            /// <summary>Active TLS 1.3 server session for ports 443 and 8443..8446, or null for plaintext ports.</summary>
            internal Tls13TestServer? TlsServer;

            /// <summary>Releases managed buffers owned by this TCP session.</summary>
            public void Dispose()
            {
                DnsTcpRx.Dispose();
                TlsServer?.Dispose();
                TlsServer = null;
                TxStreamData = null;
            }
        }
    }
}
