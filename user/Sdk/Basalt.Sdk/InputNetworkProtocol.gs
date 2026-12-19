package Basalt.Sip.Common

/// Shared session-ring RPC opcodes, image tags, service tags, and networking constants for Ring-3 USB HID input and multi-NIC TLS 1.3 networking services.
public shared class InputNetworkProtocol {
    /// 8-byte little-endian uppercase ASCII image tag identifying XHCI.EXE in BasaltBootInfo.
    public const ImageTagXhci uint64 = 0x0000000049434858UL

    /// 8-byte little-endian uppercase ASCII image tag identifying NET.EXE in BasaltBootInfo.
    public const ImageTagNet uint64 = 0x000000000054454EUL

    /// 8-byte little-endian ASCII service tag for the Ring-3 USB xHCI HID input service ("HID.IN").
    public const ServiceTagHidIn uint64 = 0x00004E492E444948UL

    /// 8-byte little-endian ASCII service tag for the Ring-3 VirtIO-Net IPv4/UDP/TCP service ("NET.IP").
    public const ServiceTagNetIp uint64 = 0x000050492E54454EUL

    /// HID.IN RPC querying enumerated USB devices, cursor coordinates, and cumulative event counters.
    public const HidOpQueryStatus uint32 = 0x601U

    /// HID.IN RPC waiting asynchronously until at least arg0 keyboard events and arg1 pointer button presses arrive.
    public const HidOpAwaitInput uint32 = 0x602U

    /// HID.IN RPC configuring the active desktop cursor clamp bounds (arg0 = width, arg1 = height) and centering the cursor.
    public const HidOpSetBounds uint32 = 0x603U

    /// HID.IN RPC popping up to two keyboard events plus latest cursor and button state, optionally blocking ticklessly when arg0 != 0.
    public const HidOpAwaitEvents uint32 = 0x604U

    /// HID.IN RPC injecting keyboard, relative motion, or button events from an external Ring-3 input package (flags: 1=key, 2=motion, 4=buttons).
    public const HidOpInjectEvent uint32 = 0x605U

    /// HID.IN RPC querying (flags=0) or selecting (flags=1, arg0=layoutId) the active keyboard layout table.
    public const HidOpSetKeymap uint32 = 0x606U

    /// Special non-ASCII key code for forward Delete.
    public const KeyDelete uint32 = 0x101U

    /// Special non-ASCII key code for Home.
    public const KeyHome uint32 = 0x102U

    /// Special non-ASCII key code for End.
    public const KeyEnd uint32 = 0x103U

    /// Special non-ASCII key code for Page Up.
    public const KeyPageUp uint32 = 0x104U

    /// Special non-ASCII key code for Page Down.
    public const KeyPageDown uint32 = 0x105U

    /// Special non-ASCII key code for Right Arrow.
    public const KeyRight uint32 = 0x106U

    /// Special non-ASCII key code for Left Arrow.
    public const KeyLeft uint32 = 0x107U

    /// Special non-ASCII key code for Down Arrow.
    public const KeyDown uint32 = 0x108U

    /// Special non-ASCII key code for Up Arrow.
    public const KeyUp uint32 = 0x109U

    /// Keyboard modifier bit indicating Left or Right Shift is held.
    public const ModShift uint32 = 1U

    /// Keyboard modifier bit indicating Left or Right Control is held.
    public const ModCtrl uint32 = 2U

    /// Keyboard modifier bit indicating Left or Right Alt is held.
    public const ModAlt uint32 = 4U

    /// NET.IP RPC querying PCI vendor/device ID, 48-bit MAC address, local/gateway IPv4, and RX/TX packet counts.
    public const NetOpQueryNic uint32 = 0x701U

    /// NET.IP RPC resolving ARP if needed and executing an ICMP Echo Request/Reply ping to arg0 with sequence arg1.
    public const NetOpPingIpv4 uint32 = 0x702U

    /// NET.IP RPC sending an inline up-to-16-byte UDP datagram and awaiting one UDP reply datagram on localPort.
    public const NetOpUdpExchange uint32 = 0x703U

    /// NET.IP RPC performing a full 3-way TCP handshake, sending reqLen bytes from a transferred 4 KB VMO, receiving response bytes at +2048, and closing via FIN-ACK.
    public const NetOpTcpExchange uint32 = 0x704U

    /// NET.IP RPC resolving a UTF-8 hostname stored at RingPathOffset into an IPv4 A record or IPv6 AAAA record (when NetFlagResolveAaaa is set).
    public const NetOpResolveDns uint32 = 0x705U

    /// NET.IP RPC resolving IPv6 Neighbor Discovery if needed and executing an ICMPv6 Echo Request/Reply ping.
    public const NetOpPingIpv6 uint32 = 0x706U

    /// NET.IP RPC executing a verified TLS 1.3 HTTPS GET request using SNI hostname at RingPathOffset and HTTP path at UrlPathRingOffset, writing the response body into a transferred VMO.
    public const NetOpHttpsGet uint32 = 0x707U

    /// NET.IP RPC running deterministic cryptographic, X.509, NCM framing, and Realtek descriptor-ring self-tests inside NET.EXE.
    public const NetOpCryptoSelfTest uint32 = 0x708U

    /// NET.IP RPC executing a full DHCPv4 DISCOVER/OFFER/REQUEST/ACK exchange and updating local IPv4, subnet mask, gateway, and DNS server state.
    public const NetOpDhcpConfigure uint32 = 0x709U

    /// NET.IP RPC executing an RFC 4330 SNTPv4 UDP port 123 clock query and anchoring the monotonic UTC wall clock.
    public const NetOpSntpSync uint32 = 0x70AU

    /// NET.IP RPC querying the current monotonic Unix UTC seconds, clock source flags, and CSPRNG entropy source flags.
    public const NetOpQueryClock uint32 = 0x70BU

    /// NET.IP RPC opening a streaming HTTPS GET over TLS 1.3 with bounded redirect following and returning status, cipher, content length, and stream ID.
    public const NetOpHttpsStreamOpen uint32 = 0x70CU

    /// NET.IP RPC reading the next decoded response body chunk from an open HTTPS stream into a caller-transferred chunk VMO.
    public const NetOpHttpsStreamRead uint32 = 0x70DU

    /// NET.IP RPC closing an active streaming HTTPS session and releasing its underlying TCP socket.
    public const NetOpHttpsStreamClose uint32 = 0x70EU

    /// NET.IP RPC opening a persistent concurrent client TCP socket (IPv4 or IPv6) and returning its socket handle.
    public const NetOpTcpOpen uint32 = 0x70FU

    /// NET.IP RPC binding a concurrent listening TCP socket on a local port and returning its listener handle.
    public const NetOpTcpListen uint32 = 0x710U

    /// NET.IP RPC awaiting and accepting an inbound TCP connection on a listening socket handle.
    public const NetOpTcpAccept uint32 = 0x711U

    /// NET.IP RPC transmitting bytes from a caller-transferred VMO over an open concurrent TCP socket handle.
    public const NetOpTcpSend uint32 = 0x712U

    /// NET.IP RPC receiving available bytes into a caller-transferred VMO from an open concurrent TCP socket handle.
    public const NetOpTcpRecv uint32 = 0x713U

    /// NET.IP RPC performing clean FIN-ACK teardown and releasing an open concurrent TCP socket handle.
    public const NetOpTcpClose uint32 = 0x714U

    /// NET.IP RPC triggering ICMPv6 Router Solicitation / Router Advertisement SLAAC global prefix configuration.
    public const NetOpIpv6Slaac uint32 = 0x715U

    /// NET.IP RPC loading one or more concatenated DER X.509v3 Root CA certificates from a caller-transferred VMO into the WebPKI trust store.
    public const NetOpLoadCaBundle uint32 = 0x716U

    /// NIC driver kind constant indicating no active network interface.
    public const NicKindNone uint32 = 0U

    /// NIC driver kind constant identifying a PCIe VirtIO-Net 1.0 interface.
    public const NicKindVirtio uint32 = 1U

    /// NIC driver kind constant identifying an Intel e1000e (82574L / I217 / I218 / I219) PCIe NIC.
    public const NicKindIntelE1000e uint32 = 2U

    /// NIC driver kind constant identifying an Intel igb/igc (82576 / I210 / I211 / I225 / I226) PCIe NIC.
    public const NicKindIntelIgbIgc uint32 = 3U

    /// NIC driver kind constant identifying a Realtek PCIe (RTL8111 / RTL8168 / RTL8125) NIC.
    public const NicKindRealtekPci uint32 = 4U

    /// NIC driver kind constant identifying a USB CDC-ECM Ethernet adapter bridged from XHCI.EXE.
    public const NicKindUsbCdcEcm uint32 = 5U

    /// NIC driver kind constant identifying a USB CDC-NCM / RTL8153 Ethernet adapter bridged from XHCI.EXE.
    public const NicKindUsbCdcNcm uint32 = 6U

    /// NIC driver kind constant identifying an external Ring-3 L2 Ethernet packet-ring bridge attached by a packaged network driver.
    public const NicKindExternalBridge uint32 = 7U

    /// NET.IP request flag forcing TLS 1.3 ClientHello to offer only TLS_AES_128_GCM_SHA256 (0x1301).
    public const NetFlagForceAes128Gcm uint32 = 2U

    /// NET.IP request flag forcing TLS 1.3 ClientHello to offer only TLS_CHACHA20_POLY1305_SHA256 (0x1303).
    public const NetFlagForceChaCha20 uint32 = 4U

    /// NET.IP request flag supplying an explicit 32-byte Ed25519 trust anchor public key at PinnedKeyRingOffset.
    public const NetFlagPinnedRootKey uint32 = 8U

    /// NET.IP request flag instructing NetOpResolveDns to request an IPv6 AAAA record instead of IPv4 A.
    public const NetFlagResolveAaaa uint32 = 16U

    /// NET.IP request flag instructing TCP and HTTPS operations to connect over IPv6 (explicit address at Ipv6AddrRingOffset or AAAA DNS lookup).
    public const NetFlagUseIpv6 uint32 = 32U

    /// NET.IP request flag instructing NetOpDhcpConfigure to perform a RFC 2131 T1/T2 lease renewal rather than a cold DISCOVER.
    public const NetFlagDhcpRenew uint32 = 64U

    /// NET.IP request flag disabling automatic HTTP 301/302/307/308 redirect following on HTTPS GET requests.
    public const NetFlagNoRedirects uint32 = 128U

    /// Byte offset inside a 4 KB client session ring storing an optional 32-byte pinned Ed25519 root CA public key.
    public const PinnedKeyRingOffset uint64 = 0xC40UL

    /// Byte offset inside a 4 KB client session ring storing an optional 16-byte IPv6 destination address (hi64 at +0, lo64 at +8).
    public const Ipv6AddrRingOffset uint64 = 0xC60UL

    /// Byte offset inside a 4 KB client session ring storing up to 512 bytes of UTF-8 HTTPS request path.
    public const UrlPathRingOffset uint64 = 0xC80UL

    /// Maximum byte length of a UTF-8 HTTPS request path stored at UrlPathRingOffset.
    public const UrlPathMaxBytes uint32 = 512U

    /// Deterministic Ed25519 Root CA public key word 0 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").
    public const DefaultRootCaPub0 uint64 = 0xA33E30DE9827724AUL

    /// Deterministic Ed25519 Root CA public key word 1 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").
    public const DefaultRootCaPub1 uint64 = 0xF5BFD718F5771E13UL

    /// Deterministic Ed25519 Root CA public key word 2 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").
    public const DefaultRootCaPub2 uint64 = 0xE5426F8CDD6E2325UL

    /// Deterministic Ed25519 Root CA public key word 3 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").
    public const DefaultRootCaPub3 uint64 = 0x6E2868096A352246UL

    /// Byte size of the shared NET.USB SPSC Ethernet packet ring VMO (128 KB).
    public const UsbNetRingVmoBytes uint64 = 131072UL

    /// Magic signature validating an initialized NET.USB 128 KB packet ring VMO header.
    public const UsbNetRingMagic uint64 = 0xBA5A174E45545553UL

    /// Slot count for both RX and TX Ethernet frame rings inside the NET.USB shared VMO.
    public const UsbNetSlotCount uint32 = 16U

    /// Slot index bitmask for 16-entry power-of-two NET.USB RX and TX rings.
    public const UsbNetSlotMask uint32 = 15U

    /// Byte stride of each NET.USB packet slot (16-byte header + up to 2032-byte Ethernet frame).
    public const UsbNetSlotStride uint64 = 2048UL

    /// Byte offset to the 16-slot RX Ethernet ring (XHCI.EXE producer, NET.EXE consumer) inside NET.USB VMO.
    public const UsbNetRxRingOffset uint64 = 0x1000UL

    /// Byte offset to the 16-slot TX Ethernet ring (NET.EXE producer, XHCI.EXE consumer) inside NET.USB VMO.
    public const UsbNetTxRingOffset uint64 = 0x9000UL

    /// Default static guest IPv4 address (10.0.2.15) packed in big-endian host order.
    public const GuestIpv4 uint32 = 0x0A00020FU

    /// Default static gateway/peer IPv4 address (10.0.2.2) packed in big-endian host order.
    public const GatewayIpv4 uint32 = 0x0A000202U

    /// Expected deterministic 64-bit FNV-1a digest of the 34-byte TCP HTTP response payload ("HTTP/1.0 200 OK\r\n\r\nBASALT_TCP_OK\r\n").
    public const ExpectedTcpRespFnv uint64 = 0x71605B6F1545D0ECUL

    /// Expected packed 3-byte ASCII command received via hardware USB HID keyboard ("ls\n").
    public const ExpectedUsbKeyAscii uint64 = 0x00000000000A736CUL

    /// Combined deterministic 64-bit interactive I/O verification digest validated by QemuStageRunner.
    public const ExpectedIoDigest uint64 = 0x71635C6F154FA380UL
}
