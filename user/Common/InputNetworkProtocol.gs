package Basalt.Sip.Common

/// Shared session-ring RPC opcodes, image tags, service tags, and IPv4 constants for Ring-3 USB HID input and VirtIO-Net networking services.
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

    /// NET.IP RPC querying PCI vendor/device ID, 48-bit MAC address, local/gateway IPv4, and RX/TX packet counts.
    public const NetOpQueryNic uint32 = 0x701U

    /// NET.IP RPC resolving ARP if needed and executing an ICMP Echo Request/Reply ping to arg0 with sequence arg1.
    public const NetOpPingIpv4 uint32 = 0x702U

    /// NET.IP RPC sending an inline up-to-16-byte UDP datagram and awaiting one UDP reply datagram on localPort.
    public const NetOpUdpExchange uint32 = 0x703U

    /// NET.IP RPC performing a full 3-way TCP handshake, sending reqLen bytes from a transferred 4 KiB VMO, receiving response bytes at +2048, and closing via FIN-ACK.
    public const NetOpTcpExchange uint32 = 0x704U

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
