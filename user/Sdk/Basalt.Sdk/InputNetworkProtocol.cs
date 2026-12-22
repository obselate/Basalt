namespace Basalt.Sip.Common
{
    /// <summary>Shared session-ring RPC opcodes, image tags, service tags, and networking constants for Ring-3 USB HID input and multi-NIC TLS 1.3 networking services.</summary>
    public static class InputNetworkProtocol
    {
        /// <summary>8-byte little-endian uppercase ASCII image tag identifying XHCI.EXE in BasaltBootInfo.</summary>
        public const ulong ImageTagXhci = 0x0000000049434858UL;

        /// <summary>8-byte little-endian uppercase ASCII image tag identifying NET.EXE in BasaltBootInfo.</summary>
        public const ulong ImageTagNet = 0x000000000054454EUL;

        /// <summary>8-byte little-endian ASCII service tag for the Ring-3 USB xHCI HID input service ("HID.IN").</summary>
        public const ulong ServiceTagHidIn = 0x00004E492E444948UL;

        /// <summary>8-byte little-endian ASCII service tag for the Ring-3 IPv4/IPv6 UDP/TCP/TLS service ("NET.IP").</summary>
        public const ulong ServiceTagNetIp = 0x000050492E54454EUL;

        /// <summary>8-byte little-endian ASCII service tag for the optional Ring-3 Wi-Fi station service ("SVC.WIFI").</summary>
        public const ulong ServiceTagSvcWifi = 0x494649572E435653UL;

        /// <summary>HID.IN RPC querying enumerated USB devices, cursor coordinates, and cumulative event counters.</summary>
        public const uint HidOpQueryStatus = 0x601U;

        /// <summary>HID.IN RPC waiting asynchronously until at least arg0 keyboard events and arg1 pointer button presses arrive.</summary>
        public const uint HidOpAwaitInput = 0x602U;

        /// <summary>HID.IN RPC configuring the active desktop cursor clamp bounds (arg0 = width, arg1 = height) and centering the cursor.</summary>
        public const uint HidOpSetBounds = 0x603U;

        /// <summary>HID.IN RPC popping up to two keyboard events plus latest cursor and button state, optionally blocking ticklessly when arg0 != 0.</summary>
        public const uint HidOpAwaitEvents = 0x604U;

        /// <summary>HID.IN RPC injecting keyboard, relative motion, or button events from an external Ring-3 input package (flags: 1=key, 2=motion, 4=buttons).</summary>
        public const uint HidOpInjectEvent = 0x605U;

        /// <summary>HID.IN RPC querying (flags=0) or selecting (flags=1, arg0=layoutId) the active keyboard layout table.</summary>
        public const uint HidOpSetKeymap = 0x606U;

        /// <summary>Special non-ASCII key code for forward Delete.</summary>
        public const uint KeyDelete = 0x101U;

        /// <summary>Special non-ASCII key code for Home.</summary>
        public const uint KeyHome = 0x102U;

        /// <summary>Special non-ASCII key code for End.</summary>
        public const uint KeyEnd = 0x103U;

        /// <summary>Special non-ASCII key code for Page Up.</summary>
        public const uint KeyPageUp = 0x104U;

        /// <summary>Special non-ASCII key code for Page Down.</summary>
        public const uint KeyPageDown = 0x105U;

        /// <summary>Special non-ASCII key code for Right Arrow.</summary>
        public const uint KeyRight = 0x106U;

        /// <summary>Special non-ASCII key code for Left Arrow.</summary>
        public const uint KeyLeft = 0x107U;

        /// <summary>Special non-ASCII key code for Down Arrow.</summary>
        public const uint KeyDown = 0x108U;

        /// <summary>Special non-ASCII key code for Up Arrow.</summary>
        public const uint KeyUp = 0x109U;

        /// <summary>Special non-ASCII key code for function key F1.</summary>
        public const uint KeyF1 = 0x10AU;

        /// <summary>Special non-ASCII key code for function key F2.</summary>
        public const uint KeyF2 = 0x10BU;

        /// <summary>Special non-ASCII key code for function key F3.</summary>
        public const uint KeyF3 = 0x10CU;

        /// <summary>Special non-ASCII key code for function key F4.</summary>
        public const uint KeyF4 = 0x10DU;

        /// <summary>Special non-ASCII key code for function key F5.</summary>
        public const uint KeyF5 = 0x10EU;

        /// <summary>Special non-ASCII key code for function key F6.</summary>
        public const uint KeyF6 = 0x10FU;

        /// <summary>Special non-ASCII key code for function key F7.</summary>
        public const uint KeyF7 = 0x110U;

        /// <summary>Special non-ASCII key code for function key F8.</summary>
        public const uint KeyF8 = 0x111U;

        /// <summary>Special non-ASCII key code for function key F9.</summary>
        public const uint KeyF9 = 0x112U;

        /// <summary>Special non-ASCII key code for function key F10.</summary>
        public const uint KeyF10 = 0x113U;

        /// <summary>Special non-ASCII key code for function key F11.</summary>
        public const uint KeyF11 = 0x114U;

        /// <summary>Special non-ASCII key code for function key F12.</summary>
        public const uint KeyF12 = 0x115U;

        /// <summary>Special standalone modifier key code for Super press and release detection.</summary>
        public const uint KeySuper = 0x116U;

        /// <summary>Special standalone modifier key code for Alt press and release detection.</summary>
        public const uint KeyAlt = 0x117U;

        /// <summary>Keyboard modifier bit indicating Left or Right Shift is held.</summary>
        public const uint ModShift = 1U;

        /// <summary>Keyboard modifier bit indicating Left or Right Control is held.</summary>
        public const uint ModCtrl = 2U;

        /// <summary>Keyboard modifier bit indicating Left or Right Alt is held.</summary>
        public const uint ModAlt = 4U;

        /// <summary>Keyboard modifier bit indicating Left or Right Super is held.</summary>
        public const uint ModSuper = 8U;

        /// <summary>High modifier bit (bit 15 of the 16-bit modifier field) indicating a key release event in packed HID key words.</summary>
        public const uint ModRelease = 0x8000U;

        /// <summary>HidOpInjectEvent flag bit injecting a packed keyboard press or release event in arg0.</summary>
        public const uint HidInjectFlagKey = 1U;

        /// <summary>HidOpInjectEvent flag bit injecting relative pointer motion (dx, dy) in arg1.</summary>
        public const uint HidInjectFlagMotion = 2U;

        /// <summary>HidOpInjectEvent flag bit injecting pointer button state in arg2.</summary>
        public const uint HidInjectFlagButtons = 4U;

        /// <summary>HidOpInjectEvent flag bit injecting signed scroll wheel deltas (wheelX, wheelY) in arg3.</summary>
        public const uint HidInjectFlagWheel = 8U;

        /// <summary>Returns true when packed 32-bit HID key event <paramref name="packedKey"/> represents a key release.</summary>
        /// <param name="packedKey">Packed 32-bit HID key word (`(mods &lt;&lt; 16) | keyCode`).</param>
        /// <returns>True when <see cref="ModRelease"/> is set.</returns>
        public static bool IsHidKeyRelease(uint packedKey) => (packedKey & (ModRelease << 16)) != 0U;

        /// <summary>Packs signed horizontal and vertical scroll wheel deltas into bits 40..63 of a `HidOpAwaitEvents` Res2 word.</summary>
        /// <param name="wheelX">Signed horizontal scroll delta clamped to `-127..127`.</param>
        /// <param name="wheelY">Signed vertical scroll delta clamped to `-32767..32767`.</param>
        /// <returns>Bitfield shifted into bits 40..63 ready to OR into `Res2`.</returns>
        public static ulong PackHidWheelBits(int wheelX, int wheelY)
        {
            int cx = wheelX < -127 ? -127 : (wheelX > 127 ? 127 : wheelX);
            int cy = wheelY < -32767 ? -32767 : (wheelY > 32767 ? 32767 : wheelY);
            ulong wx = (ulong)(byte)(sbyte)cx;
            ulong wy = (ulong)(ushort)(short)cy;
            return (wx << 40) | (wy << 48);
        }

        /// <summary>Unpacks the signed horizontal scroll wheel delta from bits 40..47 of a `HidOpAwaitEvents` Res2 word.</summary>
        /// <param name="res2">Third reply word returned by `HidOpAwaitEvents`.</param>
        /// <returns>Signed horizontal wheel delta.</returns>
        public static int UnpackHidWheelX(ulong res2) => (int)(sbyte)(byte)((res2 >> 40) & 0xFFUL);

        /// <summary>Unpacks the signed vertical scroll wheel delta from bits 48..63 of a `HidOpAwaitEvents` Res2 word.</summary>
        /// <param name="res2">Third reply word returned by `HidOpAwaitEvents`.</param>
        /// <returns>Signed vertical wheel delta.</returns>
        public static int UnpackHidWheelY(ulong res2) => (int)(short)(ushort)((res2 >> 48) & 0xFFFFUL);

        /// <summary>NET.IP RPC querying PCI vendor/device ID, 48-bit MAC address, local/gateway IPv4, and RX/TX packet counts.</summary>
        public const uint NetOpQueryNic = 0x701U;

        /// <summary>NET.IP RPC resolving ARP if needed and executing an ICMP Echo Request/Reply ping to arg0 with sequence arg1.</summary>
        public const uint NetOpPingIpv4 = 0x702U;

        /// <summary>NET.IP RPC sending an inline up-to-16-byte UDP datagram and awaiting one UDP reply datagram on localPort.</summary>
        public const uint NetOpUdpExchange = 0x703U;

        /// <summary>NET.IP RPC performing a full 3-way TCP handshake, sending reqLen bytes from a transferred 4 KB VMO, receiving response bytes at +2048, and closing via FIN-ACK.</summary>
        public const uint NetOpTcpExchange = 0x704U;

        /// <summary>NET.IP RPC resolving a UTF-8 hostname stored at RingPathOffset into an IPv4 A record or IPv6 AAAA record (when NetFlagResolveAaaa is set).</summary>
        public const uint NetOpResolveDns = 0x705U;

        /// <summary>NET.IP RPC resolving IPv6 Neighbor Discovery if needed and executing an ICMPv6 Echo Request/Reply ping.</summary>
        public const uint NetOpPingIpv6 = 0x706U;

        /// <summary>NET.IP RPC executing a verified TLS 1.3 HTTPS GET request using SNI hostname at RingPathOffset and HTTP path at UrlPathRingOffset, writing the response body into a transferred VMO.</summary>
        public const uint NetOpHttpsGet = 0x707U;

        /// <summary>NET.IP RPC running deterministic cryptographic, X.509, NCM framing, and Realtek descriptor-ring self-tests inside NET.EXE.</summary>
        public const uint NetOpCryptoSelfTest = 0x708U;

        /// <summary>NET.IP RPC executing a full DHCPv4 DISCOVER/OFFER/REQUEST/ACK exchange and updating local IPv4, subnet mask, gateway, and DNS server state.</summary>
        public const uint NetOpDhcpConfigure = 0x709U;

        /// <summary>NET.IP RPC executing an RFC 4330 SNTPv4 UDP port 123 clock query and anchoring the monotonic UTC wall clock.</summary>
        public const uint NetOpSntpSync = 0x70AU;

        /// <summary>NET.IP RPC querying the current monotonic Unix UTC seconds, clock source flags, and CSPRNG entropy source flags.</summary>
        public const uint NetOpQueryClock = 0x70BU;

        /// <summary>NET.IP RPC opening a streaming HTTPS GET over TLS 1.3 with bounded redirect following and returning status, cipher, content length, and stream ID.</summary>
        public const uint NetOpHttpsStreamOpen = 0x70CU;

        /// <summary>NET.IP RPC reading the next decoded response body chunk from an open HTTPS stream into a caller-transferred chunk VMO.</summary>
        public const uint NetOpHttpsStreamRead = 0x70DU;

        /// <summary>NET.IP RPC closing an active streaming HTTPS session and releasing its underlying TCP socket.</summary>
        public const uint NetOpHttpsStreamClose = 0x70EU;

        /// <summary>NET.IP RPC opening a persistent concurrent client TCP socket (IPv4 or IPv6) and returning its socket handle.</summary>
        public const uint NetOpTcpOpen = 0x70FU;

        /// <summary>NET.IP RPC binding a concurrent listening TCP socket on a local port and returning its listener handle.</summary>
        public const uint NetOpTcpListen = 0x710U;

        /// <summary>NET.IP RPC awaiting and accepting an inbound TCP connection on a listening socket handle.</summary>
        public const uint NetOpTcpAccept = 0x711U;

        /// <summary>NET.IP RPC transmitting bytes from a caller-transferred VMO over an open concurrent TCP socket handle.</summary>
        public const uint NetOpTcpSend = 0x712U;

        /// <summary>NET.IP RPC receiving available bytes into a caller-transferred VMO from an open concurrent TCP socket handle.</summary>
        public const uint NetOpTcpRecv = 0x713U;

        /// <summary>NET.IP RPC performing clean FIN-ACK teardown and releasing an open concurrent TCP socket handle.</summary>
        public const uint NetOpTcpClose = 0x714U;

        /// <summary>NET.IP RPC triggering ICMPv6 Router Solicitation / Router Advertisement SLAAC global prefix configuration.</summary>
        public const uint NetOpIpv6Slaac = 0x715U;

        /// <summary>NET.IP RPC loading one or more concatenated DER X.509v3 Root CA certificates from a caller-transferred VMO into the WebPKI trust store.</summary>
        public const uint NetOpLoadCaBundle = 0x716U;

        /// <summary>NIC driver kind constant indicating no active network interface.</summary>
        public const uint NicKindNone = 0U;

        /// <summary>NIC driver kind constant identifying a PCIe VirtIO-Net 1.0 interface.</summary>
        public const uint NicKindVirtio = 1U;

        /// <summary>NIC driver kind constant identifying an Intel e1000e (82574L / I217 / I218 / I219) PCIe NIC.</summary>
        public const uint NicKindIntelE1000e = 2U;

        /// <summary>NIC driver kind constant identifying an Intel igb/igc (82576 / I210 / I211 / I225 / I226) PCIe NIC.</summary>
        public const uint NicKindIntelIgbIgc = 3U;

        /// <summary>NIC driver kind constant identifying a Realtek PCIe (RTL8111 / RTL8168 / RTL8125) NIC.</summary>
        public const uint NicKindRealtekPci = 4U;

        /// <summary>NIC driver kind constant identifying a USB CDC-ECM Ethernet adapter bridged from XHCI.EXE.</summary>
        public const uint NicKindUsbCdcEcm = 5U;

        /// <summary>NIC driver kind constant identifying a USB CDC-NCM / RTL8153 Ethernet adapter bridged from XHCI.EXE.</summary>
        public const uint NicKindUsbCdcNcm = 6U;

        /// <summary>NIC driver kind constant identifying an external Ring-3 L2 Ethernet packet-ring bridge attached by a packaged network driver.</summary>
        public const uint NicKindExternalBridge = 7U;

        /// <summary>NET.IP request flag forcing TLS 1.3 ClientHello to offer only TLS_AES_128_GCM_SHA256 (0x1301).</summary>
        public const uint NetFlagForceAes128Gcm = 2U;

        /// <summary>NET.IP request flag forcing TLS 1.3 ClientHello to offer only TLS_CHACHA20_POLY1305_SHA256 (0x1303).</summary>
        public const uint NetFlagForceChaCha20 = 4U;

        /// <summary>NET.IP request flag supplying an explicit 32-byte Ed25519 trust anchor public key at PinnedKeyRingOffset.</summary>
        public const uint NetFlagPinnedRootKey = 8U;

        /// <summary>NET.IP request flag instructing NetOpResolveDns to request an IPv6 AAAA record instead of IPv4 A.</summary>
        public const uint NetFlagResolveAaaa = 16U;

        /// <summary>NET.IP request flag instructing TCP and HTTPS operations to connect over IPv6.</summary>
        public const uint NetFlagUseIpv6 = 32U;

        /// <summary>NET.IP request flag instructing NetOpDhcpConfigure to perform a RFC 2131 T1/T2 lease renewal rather than a cold DISCOVER.</summary>
        public const uint NetFlagDhcpRenew = 64U;

        /// <summary>NET.IP request flag disabling automatic HTTP 301/302/307/308 redirect following on HTTPS GET requests.</summary>
        public const uint NetFlagNoRedirects = 128U;

        /// <summary>Byte offset inside a 4 KB client session ring storing an optional 32-byte pinned Ed25519 root CA public key.</summary>
        public const ulong PinnedKeyRingOffset = 0xC40UL;

        /// <summary>Byte offset inside a 4 KB client session ring storing an optional 16-byte IPv6 destination address (hi64 at +0, lo64 at +8).</summary>
        public const ulong Ipv6AddrRingOffset = 0xC60UL;

        /// <summary>Byte offset inside a 4 KB client session ring storing up to 512 bytes of UTF-8 HTTPS request path.</summary>
        public const ulong UrlPathRingOffset = 0xC80UL;

        /// <summary>Maximum byte length of a UTF-8 HTTPS request path stored at UrlPathRingOffset.</summary>
        public const uint UrlPathMaxBytes = 512U;

        /// <summary>Deterministic Ed25519 Root CA public key word 0 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").</summary>
        public const ulong DefaultRootCaPub0 = 0xA33E30DE9827724AUL;

        /// <summary>Deterministic Ed25519 Root CA public key word 1 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").</summary>
        public const ulong DefaultRootCaPub1 = 0xF5BFD718F5771E13UL;

        /// <summary>Deterministic Ed25519 Root CA public key word 2 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").</summary>
        public const ulong DefaultRootCaPub2 = 0xE5426F8CDD6E2325UL;

        /// <summary>Deterministic Ed25519 Root CA public key word 3 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").</summary>
        public const ulong DefaultRootCaPub3 = 0x6E2868096A352246UL;

        /// <summary>Byte size of the shared NET.USB SPSC Ethernet packet ring VMO (128 KB).</summary>
        public const ulong UsbNetRingVmoBytes = 131072UL;

        /// <summary>Magic signature validating an initialized NET.USB 128 KB packet ring VMO header.</summary>
        public const ulong UsbNetRingMagic = 0xBA5A174E45545553UL;

        /// <summary>Slot count for both RX and TX Ethernet frame rings inside the NET.USB shared VMO.</summary>
        public const uint UsbNetSlotCount = 16U;

        /// <summary>Slot index bitmask for 16-entry power-of-two NET.USB RX and TX rings.</summary>
        public const uint UsbNetSlotMask = 15U;

        /// <summary>Byte stride of each NET.USB packet slot (16-byte header + up to 2032-byte Ethernet frame).</summary>
        public const ulong UsbNetSlotStride = 2048UL;

        /// <summary>Byte offset to the 16-slot RX Ethernet ring (XHCI.EXE producer, NET.EXE consumer) inside NET.USB VMO.</summary>
        public const ulong UsbNetRxRingOffset = 0x1000UL;

        /// <summary>Byte offset to the 16-slot TX Ethernet ring (NET.EXE producer, XHCI.EXE consumer) inside NET.USB VMO.</summary>
        public const ulong UsbNetTxRingOffset = 0x9000UL;

        /// <summary>Default static guest IPv4 address (10.0.2.15) packed in big-endian host order.</summary>
        public const uint GuestIpv4 = 0x0A00020FU;

        /// <summary>Default static gateway/peer IPv4 address (10.0.2.2) packed in big-endian host order.</summary>
        public const uint GatewayIpv4 = 0x0A000202U;

        /// <summary>Expected deterministic 64-bit FNV-1a digest of the 34-byte TCP HTTP response payload.</summary>
        public const ulong ExpectedTcpRespFnv = 0x71605B6F1545D0ECUL;

        /// <summary>Expected packed 3-byte ASCII command received via hardware USB HID keyboard ("ls\n").</summary>
        public const ulong ExpectedUsbKeyAscii = 0x00000000000A736CUL;

        /// <summary>Combined deterministic 64-bit interactive I/O verification digest validated by QemuStageRunner.</summary>
        public const ulong ExpectedIoDigest = 0x71635C6F154FA380UL;
    }
}
