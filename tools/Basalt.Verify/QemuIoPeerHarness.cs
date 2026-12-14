using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Basalt.Verify
{
    /// <summary>Host-side L2 Ethernet peer over UDP and QMP HID injector verifying Ring-3 VirtIO-Net IPv4/ARP/ICMP/UDP/TCP and xHCI USB HID input.</summary>
    internal sealed class QemuIoPeerHarness : IDisposable
    {
        /// <summary>Host gateway IPv4 address (10.0.2.2) answered by the virtual L2 peer.</summary>
        private const uint GatewayIp = 0x0A000202u;

        /// <summary>Fixed 6-byte gateway Ethernet MAC address (52:55:0A:00:02:02).</summary>
        private static readonly byte[] GatewayMac = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];

        /// <summary>Expected ASCII trigger payload sent by the guest over UDP port 9100 to start QMP USB HID injection.</summary>
        private static readonly byte[] HidTriggerPayload = Encoding.ASCII.GetBytes("BASALT_HID_GO");

        /// <summary>ASCII UDP acknowledgement payload sent back to the guest once QMP HID injection completes.</summary>
        private static readonly byte[] HidAckPayload = Encoding.ASCII.GetBytes("UDP_ACK_OK");

        /// <summary>Expected HTTP request payload sent by the guest over TCP port 9101.</summary>
        private static readonly byte[] ExpectedHttpRequest = Encoding.ASCII.GetBytes("GET /basalt?cmd=ls HTTP/1.0\r\n\r\n");

        /// <summary>Deterministic 34-byte HTTP response returned over TCP port 9101.</summary>
        private static readonly byte[] HttpResponsePayload = Encoding.ASCII.GetBytes("HTTP/1.0 200 OK\r\n\r\nBASALT_TCP_OK\r\n");

        /// <summary>Initial TCP sequence number chosen by the host peer for SYN-ACK replies.</summary>
        private const uint PeerTcpIss = 0x50607080u;

        /// <summary>Bound host UDP socket exchanging raw L2 Ethernet II frames with QEMU -netdev socket,udp.</summary>
        private readonly UdpClient _hostUdp;

        /// <summary>Cancellation source signaling the background L2 receive thread to exit.</summary>
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();

        /// <summary>Background worker thread processing incoming Ethernet II frames from QEMU.</summary>
        private readonly Thread _workerThread;

        /// <summary>Monotonic IPv4 identification counter for host-generated packets.</summary>
        private ushort _ipIdent = 1;

        /// <summary>Flag tracking whether QMP HID injection has already been executed for this QEMU run.</summary>
        private int _hidInjected;

        /// <summary>Local UDP port bound by this harness (passed to QEMU udp=127.0.0.1:HostPort).</summary>
        internal int HostPort { get; }

        /// <summary>Ephemeral local UDP port reserved for QEMU (passed to QEMU localaddr=127.0.0.1:QemuPort).</summary>
        internal int QemuPort { get; }

        /// <summary>Unix domain socket path bound by QEMU QMP (-qmp unix:QmpSocketPath,server=on,wait=off).</summary>
        internal string QmpSocketPath { get; }

        /// <summary>Allocates loopback UDP ports and QMP socket path, and starts the background L2 peer loop.</summary>
        /// <param name="repoRoot">Repository root directory hosting the artifacts folder.</param>
        internal QemuIoPeerHarness(string repoRoot)
        {
            _hostUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            HostPort = ((IPEndPoint)_hostUdp.Client.LocalEndPoint!).Port;

            using (var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
            {
                QemuPort = ((IPEndPoint)probe.Client.LocalEndPoint!).Port;
            }

            QmpSocketPath = Path.Combine(repoRoot, "artifacts", $"qmp-boot-{HostPort}.sock");
            if (File.Exists(QmpSocketPath))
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

        /// <summary>Dispatches one raw Ethernet II frame to ARP, ICMP, UDP, or TCP responders.</summary>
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
            if (dstIp != GatewayIp)
            {
                return;
            }

            byte[] guestMac = new byte[6];
            Buffer.BlockCopy(frame, 6, guestMac, 0, 6);

            byte proto = frame[23];
            int l4Off = 14 + ihl;
            int l4Len = ipTotalLen - ihl;

            if (proto == 1 && l4Len >= 8)
            {
                HandleIcmp(frame, l4Off, l4Len, guestMac, srcIp, remoteEp);
            }
            else if (proto == 17 && l4Len >= 8)
            {
                HandleUdp(frame, l4Off, l4Len, guestMac, srcIp, remoteEp);
            }
            else if (proto == 6 && l4Len >= 20)
            {
                HandleTcp(frame, l4Off, l4Len, guestMac, srcIp, remoteEp);
            }
        }

        /// <summary>Replies to an ARP Request targeting <see cref="GatewayIp"/> with <see cref="GatewayMac"/>.</summary>
        /// <param name="frame">Incoming 42+ byte Ethernet+ARP frame.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void HandleArp(byte[] frame, IPEndPoint remoteEp)
        {
            ushort op = ReadBe16(frame, 20);
            uint targetIp = ReadBe32(frame, 38);
            if (op != 1 || targetIp != GatewayIp)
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
            WriteBe32(reply, 28, GatewayIp);
            Buffer.BlockCopy(senderMac, 0, reply, 32, 6);
            WriteBe32(reply, 38, senderIp);

            _hostUdp.Send(reply, reply.Length, remoteEp);
        }

        /// <summary>Replies to an ICMP Echo Request with a checksummed ICMP Echo Reply.</summary>
        /// <param name="frame">Incoming Ethernet frame.</param>
        /// <param name="icmpOff">Byte offset of the ICMP header within <paramref name="frame"/>.</param>
        /// <param name="icmpLen">Byte length of the ICMP message.</param>
        /// <param name="guestMac">6-byte guest MAC address.</param>
        /// <param name="guestIp">Guest IPv4 address.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void HandleIcmp(byte[] frame, int icmpOff, int icmpLen, byte[] guestMac, uint guestIp, IPEndPoint remoteEp)
        {
            if (frame[icmpOff] != 8 || frame[icmpOff + 1] != 0)
            {
                return;
            }

            byte[] reply = new byte[34 + icmpLen];
            WriteEthIpv4Header(reply, guestMac, guestIp, 1, icmpLen);
            Buffer.BlockCopy(frame, icmpOff, reply, 34, icmpLen);
            reply[34] = 0;
            reply[35] = 0;
            WriteBe16(reply, 36, 0);
            WriteBe16(reply, 36, ComputeChecksum16(reply, 34, icmpLen));

            _hostUdp.Send(reply, reply.Length, remoteEp);
        }

        /// <summary>Handles UDP port 9100 trigger datagrams by injecting USB keyboard and mouse events over QMP and returning UDP_ACK_OK.</summary>
        /// <param name="frame">Incoming Ethernet frame.</param>
        /// <param name="udpOff">Byte offset of the UDP header within <paramref name="frame"/>.</param>
        /// <param name="udpAvail">Available L4 bytes.</param>
        /// <param name="guestMac">6-byte guest MAC address.</param>
        /// <param name="guestIp">Guest IPv4 address.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void HandleUdp(byte[] frame, int udpOff, int udpAvail, byte[] guestMac, uint guestIp, IPEndPoint remoteEp)
        {
            ushort srcPort = ReadBe16(frame, udpOff);
            ushort dstPort = ReadBe16(frame, udpOff + 2);
            ushort udpLen = ReadBe16(frame, udpOff + 4);
            if (dstPort != 9100 || udpLen < 8 || udpLen > udpAvail)
            {
                return;
            }

            int payLen = udpLen - 8;
            if (payLen != HidTriggerPayload.Length)
            {
                return;
            }
            for (int i = 0; i < payLen; i++)
            {
                if (frame[udpOff + 8 + i] != HidTriggerPayload[i])
                {
                    return;
                }
            }

            if (Interlocked.Exchange(ref _hidInjected, 1) == 0)
            {
                InjectHidSequenceOverQmp();
            }

            int respUdpLen = 8 + HidAckPayload.Length;
            byte[] reply = new byte[34 + respUdpLen];
            WriteEthIpv4Header(reply, guestMac, guestIp, 17, respUdpLen);
            WriteBe16(reply, 34, dstPort);
            WriteBe16(reply, 36, srcPort);
            WriteBe16(reply, 38, (ushort)respUdpLen);
            WriteBe16(reply, 40, 0);
            Buffer.BlockCopy(HidAckPayload, 0, reply, 42, HidAckPayload.Length);
            ushort csum = ComputeTransportChecksum(GatewayIp, guestIp, 17, reply, 34, respUdpLen);
            WriteBe16(reply, 40, csum == 0 ? (ushort)0xFFFF : csum);

            _hostUdp.Send(reply, reply.Length, remoteEp);
        }

        /// <summary>Serves the deterministic HTTP/1.0 TCP transaction on port 9101 (SYN-ACK, PSH-ACK response + FIN-ACK, and final ACK).</summary>
        /// <param name="frame">Incoming Ethernet frame.</param>
        /// <param name="tcpOff">Byte offset of the TCP header within <paramref name="frame"/>.</param>
        /// <param name="tcpLen">Total TCP segment byte length.</param>
        /// <param name="guestMac">6-byte guest MAC address.</param>
        /// <param name="guestIp">Guest IPv4 address.</param>
        /// <param name="remoteEp">QEMU UDP endpoint.</param>
        private void HandleTcp(byte[] frame, int tcpOff, int tcpLen, byte[] guestMac, uint guestIp, IPEndPoint remoteEp)
        {
            ushort srcPort = ReadBe16(frame, tcpOff);
            ushort dstPort = ReadBe16(frame, tcpOff + 2);
            if (dstPort != 9101)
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

            if ((flags & 0x02) != 0)
            {
                SendTcpSegment(guestMac, guestIp, dstPort, srcPort, PeerTcpIss, seq + 1u, 0x12, Array.Empty<byte>(), remoteEp);
                return;
            }

            if (dataLen > 0)
            {
                if (dataLen == ExpectedHttpRequest.Length)
                {
                    bool matched = true;
                    for (int i = 0; i < dataLen; i++)
                    {
                        if (frame[tcpOff + dataOff + i] != ExpectedHttpRequest[i])
                        {
                            matched = false;
                            break;
                        }
                    }
                    if (matched)
                    {
                        SendTcpSegment(guestMac, guestIp, dstPort, srcPort, PeerTcpIss + 1u, seq + (uint)dataLen, 0x19, HttpResponsePayload, remoteEp);
                        return;
                    }
                }
            }

            if ((flags & 0x01) != 0)
            {
                SendTcpSegment(guestMac, guestIp, dstPort, srcPort, PeerTcpIss + 1u + (uint)HttpResponsePayload.Length + 1u, seq + 1u, 0x10, Array.Empty<byte>(), remoteEp);
            }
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

        /// <summary>Constructs and transmits a checksummed Ethernet+IPv4+TCP segment to QEMU.</summary>
        /// <param name="guestMac">Destination 6-byte guest MAC address.</param>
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
            WriteEthIpv4Header(frame, guestMac, guestIp, 6, tcpLen);
            WriteBe16(frame, 34, srcPort);
            WriteBe16(frame, 36, dstPort);
            WriteBe32(frame, 38, seq);
            WriteBe32(frame, 42, ack);
            frame[46] = 0x50;
            frame[47] = flags;
            WriteBe16(frame, 48, 16384);
            WriteBe16(frame, 50, 0);
            WriteBe16(frame, 52, 0);
            if (payload.Length > 0)
            {
                Buffer.BlockCopy(payload, 0, frame, 54, payload.Length);
            }
            WriteBe16(frame, 50, ComputeTransportChecksum(GatewayIp, guestIp, 6, frame, 34, tcpLen));
            _hostUdp.Send(frame, frame.Length, remoteEp);
        }

        /// <summary>Populates a 14-byte Ethernet II header and 20-byte IPv4 header with valid checksum.</summary>
        /// <param name="frame">Target frame buffer (at least 34 bytes).</param>
        /// <param name="dstMac">Destination 6-byte Ethernet MAC address.</param>
        /// <param name="dstIp">Destination IPv4 address.</param>
        /// <param name="proto">IPv4 protocol identifier (1=ICMP, 6=TCP, 17=UDP).</param>
        /// <param name="l4Len">Length of the L4 payload following the 20-byte IPv4 header.</param>
        private void WriteEthIpv4Header(byte[] frame, byte[] dstMac, uint dstIp, byte proto, int l4Len)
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
            WriteBe32(frame, 26, GatewayIp);
            WriteBe32(frame, 30, dstIp);
            WriteBe16(frame, 24, ComputeChecksum16(frame, 14, 20));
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
    }
}
