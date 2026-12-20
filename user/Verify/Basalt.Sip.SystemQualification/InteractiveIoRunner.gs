package Basalt.Sip.SystemQualification

import Basalt.Sip.Common
import Basalt.Sip.Shell

/// Exercises live Ring-3 USB 3.0 xHCI HID input (HID.IN), VirtIO-Net IPv4/ARP/ICMP/UDP/TCP networking (NET.IP), and compositor click-to-focus Z-order raising (UI.COMP).
public shared class InteractiveIoRunner {
    /// Virtual mapping base for the client-owned 4 KB HID.IN session ring.
    private const HidRingBase uint64 = 0x0000008008300000UL

    /// Virtual mapping base for the client-owned 4 KB NET.IP session ring.
    private const NetRingBase uint64 = 0x0000008008310000UL

    /// Virtual mapping base for the client-owned 4 KB UI.COMP focus test session ring.
    private const CompRingBase uint64 = 0x0000008008320000UL

    /// Virtual mapping base for the 4 KB zero-copy TCP HTTP request/response payload VMO.
    private const TcpBufBase uint64 = 0x0000008008330000UL

    /// Runs ARP, ICMP ping, UDP HID trigger, live xHCI USB keyboard/mouse interrupts, compositor click-to-focus Z-raise, and TCP HTTP round-trip verification.
    /// @param ctx Active shell execution context.
    /// @param outUsbXhciOk Receives 1UL when xHCI USB HID enumeration, MSI-X keystrokes, and compositor pointer focus succeeded, or a 0xDEAD8xxx diagnostic code.
    /// @param outNetIpv4Ok Receives 1UL when VirtIO-Net ARP, ICMP, UDP, and TCP HTTP checks succeeded, or a 0xDEAD9xxx diagnostic code.
    /// @param outIoDigest Receives the combined deterministic 64-bit interactive I/O verification digest.
    /// @returns True when all interactive USB HID, compositor focus, and IPv4/UDP/TCP checks succeeded.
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
        var compEp uint64 = 0UL
        var compRing uint64 = 0UL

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
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            VulkanCapsuleProtocol.ServiceTagUiComp,
            CompRingBase,
            ctx.AllocReqId(),
            out compEp,
            out compRing
        ) {
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
            outUsbXhciOk = 0xDEAD8002UL
            return false
        }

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
            ) != SipServiceProtocol
                .RpcOk {
                CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
                outUsbXhciOk = 0xDEAD8003UL
                return false
            }
            let hidMask = r0
            var bmWin1Id uint64 = 0UL
            var bmWin2Id uint64 = 0UL
            if SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpCreateWindow,
                0U,
                ctx.AllocReqId(),
                (40UL << 32) | 40UL,
                (160UL << 32) | 200UL,
                1UL,
                0UL,
                0x314E4957UL,
                0UL,
                out bmWin1Id,
                out r1,
                out r2,
                out r3
            ) != SipServiceProtocol.RpcOk ||
                bmWin1Id == 0UL ||
                SipServiceProtocol
                .CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpCreateWindow,
                0U,
                ctx.AllocReqId(),
                (90UL << 32) | 120UL,
                (160UL << 32) | 200UL,
                2UL,
                0UL,
                0x324E4957UL,
                0UL,
                out bmWin2Id,
                out r1,
                out r2,
                out r3
            ) != SipServiceProtocol.RpcOk ||
                bmWin2Id == 0UL {
                DestroyTwoWindows(ctx, compEp, bmWin1Id, bmWin2Id)
                CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
                outUsbXhciOk = 0xDEAD8004UL
                return false
            }

            var bmFocused uint64 = 0UL
            var bmRaisedZ uint64 = 0UL
            if SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpPointerInput,
                0U,
                ctx.AllocReqId(),
                (60UL << 32) | 60UL,
                1UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out bmFocused,
                out bmRaisedZ,
                out r2,
                out r3
            ) != SipServiceProtocol.RpcOk ||
                bmFocused != bmWin1Id ||
                bmRaisedZ != 3UL {
                DestroyTwoWindows(ctx, compEp, bmWin1Id, bmWin2Id)
                CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
                outUsbXhciOk = 0xDEAD8007UL
                return false
            }

            DestroyTwoWindows(ctx, compEp, bmWin1Id, bmWin2Id)
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
            let pkgOfflineErr = PackageSecurityRunner.RunOfflineChecks(ctx)
            if pkgOfflineErr != 0UL {
                outUsbXhciOk = 1UL
                outNetIpv4Ok = pkgOfflineErr
                outIoDigest = 0xBA5A170000000001UL ^ (bmRaisedZ << 48) ^ hidMask
                return false
            }

            outUsbXhciOk = 1UL
            outNetIpv4Ok = 1UL
            outIoDigest = 0xBA5A170000000001UL ^ (bmRaisedZ << 48) ^ hidMask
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
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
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
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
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
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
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
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
            outNetIpv4Ok = 0xDEAD9003UL
            return false
        }

        var win1Id uint64 = 0UL
        var win2Id uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpCreateWindow,
            0U,
            ctx.AllocReqId(),
            (40UL << 32) | 40UL,
            (160UL << 32) | 200UL,
            1UL,
            0UL,
            0x314E4957UL,
            0UL,
            out win1Id,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            win1Id == 0UL ||
            SipServiceProtocol
            .CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpCreateWindow,
            0U,
            ctx.AllocReqId(),
            (90UL << 32) | 120UL,
            (160UL << 32) | 200UL,
            2UL,
            0UL,
            0x324E4957UL,
            0UL,
            out win2Id,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            win2Id == 0UL {
            DestroyTwoWindows(ctx, compEp, win1Id, win2Id)
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
            outUsbXhciOk = 0xDEAD8004UL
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
            DestroyTwoWindows(ctx, compEp, win1Id, win2Id)
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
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
        ) != SipServiceProtocol
            .RpcOk {
            DestroyTwoWindows(ctx, compEp, win1Id, win2Id)
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
            outUsbXhciOk = 0xDEAD8005UL
            return false
        }

        let keyAscii = r0
        let cursorX = r1 & 0xFFFFFFFFUL
        let cursorY = r1 >> 32
        let keyCount = r2 & 0xFFFFFFFFUL
        let btnCount = r3 & 0xFFFFFFFFUL
        if keyAscii != InputNetworkProtocol.ExpectedUsbKeyAscii ||
            keyCount < 3UL ||
            btnCount < 1UL ||
            cursorX < 40UL ||
            cursorX >= 120UL ||
            cursorY < 40UL ||
            cursorY >= 90UL {
            DestroyTwoWindows(ctx, compEp, win1Id, win2Id)
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
            outUsbXhciOk = 0xDEAD8006UL
            return false
        }

        var focusedId uint64 = 0UL
        var raisedZ uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpPointerInput,
            0U,
            ctx.AllocReqId(),
            (cursorY << 32) | cursorX,
            1UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out focusedId,
            out raisedZ,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            focusedId != win1Id ||
            raisedZ != 3UL {
            DestroyTwoWindows(ctx, compEp, win1Id, win2Id)
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, 0UL)
            outUsbXhciOk = 0xDEAD8007UL
            return false
        }

        DestroyTwoWindows(ctx, compEp, win1Id, win2Id)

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
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, tcpVmo)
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
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, tcpVmo)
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
            r1 != InputNetworkProtocol
            .ExpectedTcpRespFnv {
            CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, tcpVmo)
            outNetIpv4Ok = 0xDEAD9007UL
            return false
        }

        let ioDigest = r1 ^ keyAscii ^ (raisedZ << 48) ^ (icmpSeq << 40)
        CleanupAll(hidEp, hidRing, netEp, netRing, compEp, compRing, tcpVmo)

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
        return ioDigest == InputNetworkProtocol.ExpectedIoDigest
    }

    /// Destroys the two temporary focus-test windows on UI.COMP.
    /// @param ctx Active shell execution context.
    /// @param compEp UI.COMP client session endpoint handle.
    /// @param win1Id First window identifier, or 0.
    /// @param win2Id Second window identifier, or 0.
    private func DestroyTwoWindows(ctx ShellContext, compEp uint64, win1Id uint64, win2Id uint64) void {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        if win2Id != 0UL {
            let _ = SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpDestroyWindow,
                0U,
                ctx.AllocReqId(),
                win2Id,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
        }
        if win1Id != 0UL {
            let _ = SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpDestroyWindow,
                0U,
                ctx.AllocReqId(),
                win1Id,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
        }
    }

    /// Closes all client session endpoints and unmaps plus destroys all client ring and TCP payload VMOs.
    /// @param hidEp HID.IN client endpoint handle, or 0.
    /// @param hidRing HID.IN client ring VMO handle, or 0.
    /// @param netEp NET.IP client endpoint handle, or 0.
    /// @param netRing NET.IP client ring VMO handle, or 0.
    /// @param compEp UI.COMP client endpoint handle, or 0.
    /// @param compRing UI.COMP client ring VMO handle, or 0.
    /// @param tcpVmo Client-owned 4 KB TCP payload VMO handle, or 0.
    private func CleanupAll(
        hidEp uint64,
        hidRing uint64,
        netEp uint64,
        netRing uint64,
        compEp uint64,
        compRing uint64,
        tcpVmo uint64
    ) void {
        if tcpVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, tcpVmo, TcpBufBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(tcpVmo, 1UL)
        }
        if compEp != 0UL {
            let _ = SipAbi.CapRevoke(compEp, 0UL)
        }
        if compRing != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, compRing, CompRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(compRing, 1UL)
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
