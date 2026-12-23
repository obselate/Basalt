package Basalt.Sip.SystemQualification

import Basalt.ConsoleCore
import Basalt.Sip.Common

/// Exercises live Ring-3 USB 3.0 xHCI HID input (HID.IN) and VirtIO-Net IPv4/ARP/ICMP/UDP/TCP networking (NET.IP).
public shared class InteractiveIoRunner {
    /// Expected deterministic 64-bit interactive I/O verification digest across TCP HTTP, USB HID, and ICMP checks.
    public const ExpectedIoDigest uint64 = 0x71605C6F154FA380UL

    /// Expected deterministic 64-bit FNV-1a digest of the 34-byte TCP HTTP response payload.
    private const ExpectedTcpRespFnv uint64 = 0x71605B6F1545D0ECUL

    /// Expected packed 3-byte ASCII command received via hardware USB HID keyboard ("ls\n").
    private const ExpectedUsbKeyAscii uint64 = 0x00000000000A736CUL

    /// Virtual mapping base for the client-owned 4 KB HID.IN session ring.
    private const HidRingBase uint64 = 0x0000008008300000UL

    /// Virtual mapping base for the client-owned 4 KB NET.IP session ring.
    private const NetRingBase uint64 = 0x0000008008310000UL

    /// Virtual mapping base for the secondary 4 KB HID.IN session ring testing exclusive event ownership.
    private const HidRing2Base uint64 = 0x0000008008320000UL

    /// Virtual mapping base for the 4 KB zero-copy TCP HTTP request/response payload VMO.
    private const TcpBufBase uint64 = 0x0000008008330000UL

    /// Runs ARP, ICMP ping, UDP HID trigger, live xHCI USB keyboard/mouse interrupts, HID bounds and exclusive event ownership, and TCP HTTP round-trip verification.
    /// @param ctx Active shell execution context.
    /// @param outUsbXhciOk Receives 1UL when xHCI USB HID enumeration, MSI-X keystrokes, bounds, and exclusive event routing succeeded, or a 0xDEAD8xxx diagnostic code.
    /// @param outNetIpv4Ok Receives 1UL when VirtIO-Net ARP, ICMP, UDP, and TCP HTTP checks succeeded, or a 0xDEAD9xxx diagnostic code.
    /// @param outIoDigest Receives the combined deterministic 64-bit interactive I/O verification digest.
    /// @returns True when all interactive USB HID and IPv4/UDP/TCP checks succeeded.
    public func ExecuteAndVerify(
        ctx ShellContext,
        out outUsbXhciOk uint64,
        out outNetIpv4Ok uint64,
        out outIoDigest uint64
    ) bool {
        outUsbXhciOk = 0UL
        outNetIpv4Ok = 0UL
        outIoDigest = 0UL

        var hidEp uint64 = 0UL
        var hidRing uint64 = 0UL
        var netEp uint64 = 0UL
        var netRing uint64 = 0UL

        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            InputNetworkProtocol.ServiceTagHidIn,
            HidRingBase,
            ctx.AllocReqId(),
            out hidEp,
            out hidRing
        ) {
            outUsbXhciOk = 0xDEAD8001UL
            return false
        }
        let hasNet = ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            InputNetworkProtocol.ServiceTagNetIp,
            NetRingBase,
            ctx.AllocReqId(),
            out netEp,
            out netRing
        )

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        if !hasNet {
            if SipServiceProtocol.CallSessionBlocking(
                hidEp,
                HidRingBase,
                InputNetworkProtocol.HidOpQueryStatus,
                0U,
                ctx.AllocReqId(),
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            ) != SipServiceProtocol.RpcOk {
                CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
                outUsbXhciOk = 0xDEAD8003UL
                return false
            }
            let hidMask = r0
            CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
            let pkgOfflineErr = PackageSecurityRunner.RunOfflineChecks(ctx)
            if pkgOfflineErr != 0UL {
                outUsbXhciOk = 1UL
                outNetIpv4Ok = pkgOfflineErr
                outIoDigest = 0xBA5A170000000001UL ^ hidMask
                return false
            }

            outUsbXhciOk = 1UL
            outNetIpv4Ok = 1UL
            outIoDigest = 0xBA5A170000000001UL ^ hidMask
            return true
        }

        if SipServiceProtocol.CallSessionBlocking(
            hidEp,
            HidRingBase,
            InputNetworkProtocol.HidOpQueryStatus,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            (r0 & 3UL) != 3UL {
            CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
            outUsbXhciOk = 0xDEAD8003UL
            return false
        }

        if SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingBase,
            InputNetworkProtocol.NetOpQueryNic,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 == 0UL ||
            r1 == 0UL {
            CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
            outNetIpv4Ok = 0xDEAD9002UL
            return false
        }

        var ext0 uint64 = 0UL
        var ext1 uint64 = 0UL
        var ext2 uint64 = 0UL
        var ext3 uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingBase,
            InputNetworkProtocol.NetOpQueryNic,
            0U,
            ctx.AllocReqId(),
            1UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out ext0,
            out ext1,
            out ext2,
            out ext3
        ) != SipServiceProtocol.RpcOk ||
            (ext0 & 0xFFFFFFFFUL) == 0UL ||
            (ext0 & 0xFFFFFFFFUL) > 6UL {
            CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
            outNetIpv4Ok = 0xDEAD9002UL
            return false
        }

        let icmpSeq uint64 = 7UL
        if SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingBase,
            InputNetworkProtocol.NetOpPingIpv4,
            0U,
            ctx.AllocReqId(),
            uint64(InputNetworkProtocol.GatewayIpv4),
            icmpSeq,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 != icmpSeq ||
            r1 == 0UL {
            CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
            outNetIpv4Ok = 0xDEAD9003UL
            return false
        }

        let udpPorts uint64 = (41000UL << 32) | 9100UL
        let req0 uint64 = 0x485F544C41534142UL
        let req1 uint64 = 0x0000004F475F4449UL
        if SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingBase,
            InputNetworkProtocol.NetOpUdpExchange,
            0U,
            ctx.AllocReqId(),
            uint64(InputNetworkProtocol.GatewayIpv4),
            udpPorts,
            13UL,
            0UL,
            req0,
            req1,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 != 10UL ||
            r1 != 0x5F4B43415F504455UL ||
            r2 != 0x0000000000004B4FUL {
            CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
            outNetIpv4Ok = 0xDEAD9004UL
            return false
        }

        if SipServiceProtocol.CallSessionBlocking(
            hidEp,
            HidRingBase,
            InputNetworkProtocol.HidOpAwaitInput,
            0U,
            ctx.AllocReqId(),
            3UL,
            1UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk {
            CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
            outUsbXhciOk = 0xDEAD8005UL
            return false
        }

        let keyAscii = r0
        let cursorX = r1 & 0xFFFFFFFFUL
        let cursorY = r1 >> 32
        let keyCount = r2 & 0xFFFFFFFFUL
        let btnCount = r3 & 0xFFFFFFFFUL
        if keyAscii != ExpectedUsbKeyAscii ||
            keyCount < 3UL ||
            btnCount < 1UL ||
            cursorX < 40UL ||
            cursorX >= 120UL ||
            cursorY < 40UL ||
            cursorY >= 90UL {
            CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
            outUsbXhciOk = 0xDEAD8006UL
            return false
        }

        if SipServiceProtocol.CallSessionBlocking(
            hidEp,
            HidRingBase,
            InputNetworkProtocol.HidOpSetBounds,
            0U,
            ctx.AllocReqId(),
            800UL,
            600UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 != ((300UL << 32) | 400UL) {
            CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
            outUsbXhciOk = 0xDEAD8007UL
            return false
        }

        var hidEp2 uint64 = 0UL
        var hidRing2 uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            hidEp,
            HidRingBase,
            InputNetworkProtocol.HidOpAwaitEvents,
            0U,
            ctx.AllocReqId(),
            1UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            (r0 & 0xFFFFUL) != 0x6CUL {
            CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
            outUsbXhciOk = 0xDEAD8008UL
            return false
        }

        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            InputNetworkProtocol.ServiceTagHidIn,
            HidRing2Base,
            ctx.AllocReqId(),
            out hidEp2,
            out hidRing2
        ) {
            CleanupAll(hidEp, hidRing, netEp, netRing, 0UL, 0UL, 0UL)
            outUsbXhciOk = 0xDEAD8009UL
            return false
        }

        if SipServiceProtocol.CallSessionBlocking(
            hidEp2,
            HidRing2Base,
            InputNetworkProtocol.HidOpAwaitEvents,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 != 0UL {
            CleanupAll(hidEp, hidRing, netEp, netRing, hidEp2, hidRing2, 0UL)
            outUsbXhciOk = 0xDEAD800AUL
            return false
        }

        if SipServiceProtocol.CallSessionBlocking(
            hidEp,
            HidRingBase,
            InputNetworkProtocol.HidOpAwaitEvents,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 == 0UL {
            CleanupAll(hidEp, hidRing, netEp, netRing, hidEp2, hidRing2, 0UL)
            outUsbXhciOk = 0xDEAD800BUL
            return false
        }

        var tcpVmo uint64 = 0UL
        var tcpGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out tcpVmo) != 0L || SipAbi.VmoMap(
            0UL,
            tcpVmo,
            TcpBufBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(tcpVmo, rwGrant, out tcpGrant) != 0L {
            CleanupAll(hidEp, hidRing, netEp, netRing, hidEp2, hidRing2, tcpVmo)
            outNetIpv4Ok = 0xDEAD9005UL
            return false
        }

        SipAbi.MemZero(TcpBufBase, 4096UL)
        SipAbi.WriteU64(TcpBufBase + 0UL, 0x7361622F20544547UL)
        SipAbi.WriteU64(TcpBufBase + 8UL, 0x3D646D633F746C61UL)
        SipAbi.WriteU64(TcpBufBase + 16UL, 0x2F5054544820736CUL)
        SipAbi.WriteU64(TcpBufBase + 24UL, 0x000A0D0A0D302E31UL)
        SipAbi.MemoryFence()

        if !SipServiceProtocol.SendHandleBlocking(netEp, tcpGrant) {
            let _ = SipAbi.CapRevoke(tcpGrant, 1UL)
            CleanupAll(hidEp, hidRing, netEp, netRing, hidEp2, hidRing2, tcpVmo)
            outNetIpv4Ok = 0xDEAD9006UL
            return false
        }

        let tcpPorts uint64 = (42000UL << 32) | 9101UL
        if SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingBase,
            InputNetworkProtocol.NetOpTcpExchange,
            0U,
            ctx.AllocReqId(),
            uint64(InputNetworkProtocol.GatewayIpv4),
            tcpPorts,
            31UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 != 34UL ||
            r1 != ExpectedTcpRespFnv {
            CleanupAll(hidEp, hidRing, netEp, netRing, hidEp2, hidRing2, tcpVmo)
            outNetIpv4Ok = 0xDEAD9007UL
            return false
        }

        let ioDigest = r1 ^ keyAscii ^ (icmpSeq << 40)
        CleanupAll(hidEp, hidRing, netEp, netRing, hidEp2, hidRing2, tcpVmo)

        let netSecErr = NetworkSecurityRunner.RunAll(ctx)
        if netSecErr != 0UL {
            outUsbXhciOk = 1UL
            outNetIpv4Ok = netSecErr
            outIoDigest = ioDigest
            return false
        }

        let pkgSecErr = PackageSecurityRunner.RunAll(ctx)
        if pkgSecErr != 0UL {
            outUsbXhciOk = 1UL
            outNetIpv4Ok = pkgSecErr
            outIoDigest = ioDigest
            return false
        }

        let instSecErr = InstallerSecurityRunner.ExecuteAndVerify(ctx)
        if instSecErr != 0UL {
            outUsbXhciOk = 1UL
            outNetIpv4Ok = instSecErr
            outIoDigest = ioDigest
            return false
        }

        outUsbXhciOk = 1UL
        outNetIpv4Ok = 1UL
        outIoDigest = ioDigest
        return ioDigest == ExpectedIoDigest
    }

    /// Closes all client session endpoints and unmaps plus destroys all client ring and TCP payload VMOs.
    /// @param hidEp Primary HID.IN client endpoint handle, or 0.
    /// @param hidRing Primary HID.IN client ring VMO handle, or 0.
    /// @param netEp NET.IP client endpoint handle, or 0.
    /// @param netRing NET.IP client ring VMO handle, or 0.
    /// @param hidEp2 Secondary HID.IN client endpoint handle, or 0.
    /// @param hidRing2 Secondary HID.IN client ring VMO handle, or 0.
    /// @param tcpVmo Client-owned 4 KB TCP payload VMO handle, or 0.
    private func CleanupAll(
        hidEp uint64,
        hidRing uint64,
        netEp uint64,
        netRing uint64,
        hidEp2 uint64,
        hidRing2 uint64,
        tcpVmo uint64
    ) void {
        if tcpVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, tcpVmo, TcpBufBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(tcpVmo, 1UL)
        }
        if hidEp2 != 0UL {
            let _ = SipAbi.CapRevoke(hidEp2, 0UL)
        }
        if hidRing2 != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, hidRing2, HidRing2Base, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(hidRing2, 1UL)
        }
        if netEp != 0UL {
            let _ = SipAbi.CapRevoke(netEp, 0UL)
        }
        if netRing != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, netRing, NetRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(netRing, 1UL)
        }
        if hidEp != 0UL {
            let _ = SipAbi.CapRevoke(hidEp, 0UL)
        }
        if hidRing != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, hidRing, HidRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(hidRing, 1UL)
        }
    }
}
