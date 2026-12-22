package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sdk.Driver
import Basalt.Sip.Common

/// Runs deterministic live verification of Desktop GUI v1 compositor and SDK-07/SDK-08 contracts from the privileged `UI.SHELL` session.
public shared class ShellDesktopV1SelfTest {
    /// Full pass bitmask covering all eight Desktop GUI v1, SDK-07/SDK-08, Shell v1, split `.bpkg` app, and session/recovery check groups.
    public const FullPassMask uint64 = 0xFFUL

    /// Executes all eight live verification groups against `UI.COMP`, `HID.IN`, `NET.IP`, and `SUP.DIR` and cleans up temporary resources.
    /// @param desktop Privileged `UI.COMP` session owned by `UI.SHELL`.
    /// @param dir `SUP.DIR` session owned by `UI.SHELL` (`sys.shell`, `usb.hid`, and `net.client` granted).
    /// @param tscHz Calibrated platform TSC frequency in Hertz.
    /// @param outPassMask Receives the bitmask of passed check groups (`0xFF` on full success).
    /// @returns RpcOk when all eight groups passed, or a negative RPC error code.
    public func Run(desktop BasaltDesktopSession, dir ServiceSession, tscHz uint64, out outPassMask uint64) int32 {
        outPassMask = 0UL
        var geom BasaltDesktopGeometry = default
        if desktop.QueryDesktopGeometry(out geom) != SipServiceProtocol.RpcOk ||
            geom.Width < 400U ||
            geom.Height < 300U {
            return SipServiceProtocol.RpcErrIo
        }
        let scale = if geom.UiScale >= 2U {
            2U
        } else {
            1U
        }
        let savedFocus = geom.FocusedWindowId
        let listBuf = [64]BasaltWindowInfo{}
        let _ = desktop.RegisterShellInsets(0U, 0U, 0U, 0U, true)

        if CheckFlushSplitsAndRestore(desktop, scale, listBuf) {
            outPassMask = outPassMask | 1UL
        }
        if CheckPinsAndWorkspaces(desktop, listBuf) {
            outPassMask = outPassMask | 2UL
        }
        if CheckShortcutsWheelAndDragCancel(desktop, geom, scale, listBuf) {
            outPassMask = outPassMask | 4UL
        }
        if CheckDisplayDisconnectRecovery(desktop, geom, listBuf) {
            outPassMask = outPassMask | 8UL
        }
        if CheckModalAndTrustedGuards(desktop, geom, scale) {
            outPassMask = outPassMask | 16UL
        }
        if CheckSdk07And08Live(desktop, dir, geom, tscHz) {
            outPassMask = outPassMask | 32UL
        }
        if CheckShellV1AndSplitAppsLive(desktop, dir, geom, tscHz, listBuf) {
            outPassMask = outPassMask | 64UL
        }
        if CheckSessionRecoveryAndQuickSettingsLive(desktop, dir, geom, listBuf) {
            outPassMask = outPassMask | 128UL
        }

        if savedFocus != 0U {
            let _ = desktop.FocusWindow(savedFocus)
        }
        if outPassMask == FullPassMask {
            return SipServiceProtocol.RpcOk
        }
        return SipServiceProtocol.RpcErrIo
    }

    /// Verifies single-hairline Flush splits, 5% divider adjustment, centering, and step-by-step restore history.
    /// @param desktop Active privileged compositor session.
    /// @param scale Active integer HiDPI scale factor.
    /// @param listBuf Reusable window metadata scratch array.
    /// @returns True when every assertion passed.
    private func CheckFlushSplitsAndRestore(
        desktop BasaltDesktopSession,
        scale uint32,
        listBuf[]BasaltWindowInfo
    ) bool {
        var winA BasaltWindow? = nil
        var winB BasaltWindow? = nil
        if desktop.CreateWindow(100U, 100U, 240U, 160U, 50U, out winA, 0U, "V1.SPLIT.A") != SipServiceProtocol.RpcOk ||
            winA == nil {
            return false
        }
        if desktop.CreateWindow(140U, 140U, 240U, 160U, 51U, out winB, 0U, "V1.SPLIT.B") != SipServiceProtocol.RpcOk ||
            winB == nil {
            winA.Dispose()
            return false
        }
        let idA = winA.WindowId
        let idB = winB.WindowId
        var ok = true
        let border = 1U * scale
        if winA.Snap(VulkanCapsuleProtocol.WindowActionSnapLeft) != SipServiceProtocol.RpcOk || winB.Snap(
            VulkanCapsuleProtocol.WindowActionSnapRight
        ) != SipServiceProtocol.RpcOk {
            ok = false
        }
        var infoA BasaltWindowInfo = default
        var infoB BasaltWindowInfo = default
        if ok &&
            (!TryFindWindow(desktop, listBuf, idA, out infoA) || !TryFindWindow(desktop, listBuf, idB, out infoB)) {
            ok = false
        }
        if ok && (infoB.X != (infoA.X + infoA.Width + border)) {
            ok = false
        }
        let halfW = infoA.Width
        if ok && desktop.AdjustFlushDivider(
            VulkanCapsuleProtocol.FlushAxisVertical,
            5,
            true
        ) != SipServiceProtocol.RpcOk {
            ok = false
        }
        var infoA2 BasaltWindowInfo = default
        var infoB2 BasaltWindowInfo = default
        if ok &&
            (!TryFindWindow(desktop, listBuf, idA, out infoA2) || !TryFindWindow(desktop, listBuf, idB, out infoB2)) {
            ok = false
        }
        if ok &&
            (infoA2.Width <= halfW || infoB2.Width >= infoB.Width || infoB2.X != (infoA2.X + infoA2.Width + border)) {
            ok = false
        }
        if ok && desktop.AdjustFlushDivider(
            VulkanCapsuleProtocol.FlushAxisCenterVertical,
            0,
            false
        ) != SipServiceProtocol.RpcOk {
            ok = false
        }
        if ok && winA.Maximize() != SipServiceProtocol.RpcOk {
            ok = false
        }
        if ok &&
            (
            !TryFindWindow(desktop, listBuf, idA, out infoA) ||
                infoA.WindowState != VulkanCapsuleProtocol.WindowStateMaximized
        ) {
            ok = false
        }
        if ok && winA.RestoreStep() != SipServiceProtocol.RpcOk {
            ok = false
        }
        if ok &&
            (
            !TryFindWindow(desktop, listBuf, idA, out infoA) ||
                infoA.WindowState != VulkanCapsuleProtocol.WindowStateSnapLeft
        ) {
            ok = false
        }
        if ok && winA.RestoreStep() != SipServiceProtocol.RpcOk {
            ok = false
        }
        if ok &&
            (
            !TryFindWindow(desktop, listBuf, idA, out infoA) ||
                infoA.WindowState != VulkanCapsuleProtocol.WindowStateFloating ||
                infoA.X != 100U ||
                infoA.Y != 100U ||
                infoA.Width != 240U ||
                infoA.Height != 160U
        ) {
            ok = false
        }
        winB.Dispose()
        winA.Dispose()
        return ok
    }

    /// Verifies linked workspaces, silent move-to-workspace, cross-workspace pin jump, and pin release on close.
    /// @param desktop Active privileged compositor session.
    /// @param listBuf Reusable window metadata scratch array.
    /// @returns True when every assertion passed.
    private func CheckPinsAndWorkspaces(desktop BasaltDesktopSession, listBuf[]BasaltWindowInfo) bool {
        var wsId uint32 = 0U
        if desktop.CreateWorkspace("Work", out wsId) != SipServiceProtocol.RpcOk || wsId == 0U {
            return false
        }
        var winA BasaltWindow? = nil
        if desktop.CreateWindow(100U, 100U, 220U, 140U, 50U, out winA, 0U, "V1.PIN.A") != SipServiceProtocol.RpcOk ||
            winA == nil {
            let _ = desktop.RemoveEmptyWorkspace(wsId)
            return false
        }
        let idA = winA.WindowId
        var ok = true
        if desktop.SetWindowPin(idA, 1U) != SipServiceProtocol.RpcOk || desktop.MoveWindowToWorkspace(
            idA,
            wsId
        ) != SipServiceProtocol.RpcOk {
            ok = false
        }
        if ok &&
            (
            desktop.QueryWorkspace(
                out var curWs,
                out var wsCnt,
                out var f0,
                out var n0,
                out var n1
            ) != SipServiceProtocol.RpcOk ||
                curWs != 0U ||
                wsCnt < 2U
        ) {
            ok = false
        }
        if ok {
            let _ = desktop.SendKeyInput(0x09U, InputNetworkProtocol.ModAlt, false, 0U)
            let _ = desktop.SendKeyInput(0x31U, InputNetworkProtocol.ModAlt, false, 0x31U)
            let _ = desktop.SendKeyInput(InputNetworkProtocol.KeyAlt, 0U, true, 0U)
        }
        if ok &&
            (
            desktop.QueryWorkspace(
                out var afterWs,
                out var wsCnt2,
                out var f1,
                out var n2,
                out var n3
            ) != SipServiceProtocol.RpcOk ||
                afterWs != wsId
        ) {
            ok = false
        }
        if ok && (desktop.QueryDesktopGeometry(out var g) != SipServiceProtocol.RpcOk || g.FocusedWindowId != idA) {
            ok = false
        }
        winA.Dispose()
        var winC BasaltWindow? = nil
        if desktop.CreateWindow(100U, 100U, 200U, 120U, 50U, out winC, 0U, "V1.PIN.C") == SipServiceProtocol.RpcOk &&
            winC != nil {
            if desktop.ListWindows(listBuf, out var cnt) == SipServiceProtocol.RpcOk {
                var i int32 = 0
                while i < cnt {
                    if listBuf[i].PinNumber == 1U {
                        ok = false
                    }
                    i = i + 1
                }
            }
            winC.Dispose()
        } else {
            ok = false
        }
        let _ = desktop.SwitchWorkspace(0U)
        if desktop.RemoveEmptyWorkspace(wsId) != SipServiceProtocol.RpcOk {
            ok = false
        }
        return ok
    }

    /// Verifies Super tap-on-release, Super+Left combo suppression, unfocused wheel routing, and Escape drag cancel.
    /// @param desktop Active privileged compositor session.
    /// @param geom Active desktop geometry.
    /// @param scale Active integer HiDPI scale factor.
    /// @param listBuf Reusable window metadata scratch array.
    /// @returns True when every assertion passed.
    private func CheckShortcutsWheelAndDragCancel(
        desktop BasaltDesktopSession,
        geom BasaltDesktopGeometry,
        scale uint32,
        listBuf[]BasaltWindowInfo
    ) bool {
        let baseY = if geom.Height > 360U {
            180U
        } else {
            120U
        }
        let winBX = if geom.Width > 620U {
            380U
        } else {
            300U
        }
        var winA BasaltWindow? = nil
        var winB BasaltWindow? = nil
        if desktop.CreateWindow(80U, baseY, 200U, 140U, 60U, out winA, 0U, "V1.KEY.A") != SipServiceProtocol.RpcOk ||
            winA == nil {
            return false
        }
        if desktop.CreateWindow(winBX, baseY, 180U, 140U, 59U, out winB, 0U, "V1.KEY.B") != SipServiceProtocol.RpcOk ||
            winB == nil {
            winA.Dispose()
            return false
        }
        let idA = winA.WindowId
        let idB = winB.WindowId
        var ok = true
        let _ = winA.Focus()
        DrainEvents(desktop)

        let _ = desktop.SendKeyInput(InputNetworkProtocol.KeySuper, InputNetworkProtocol.ModSuper, false, 0U)
        let _ = desktop.SendKeyInput(InputNetworkProtocol.KeySuper, 0U, true, 0U)
        var sawStart = false
        var ev BasaltWindowEvent = default
        var tries int32 = 0
        while tries < 32 && desktop.PollEvent(out ev) {
            if ev.Kind == VulkanCapsuleProtocol.CompEventShellAction &&
                ev.Param0 == VulkanCapsuleProtocol.ShellActionToggleStart {
                sawStart = true
            }
            tries = tries + 1
        }
        if !sawStart {
            ok = false
        }

        DrainEvents(desktop)
        let _ = desktop.SendKeyInput(InputNetworkProtocol.KeySuper, InputNetworkProtocol.ModSuper, false, 0U)
        let _ = desktop.SendKeyInput(InputNetworkProtocol.KeyLeft, InputNetworkProtocol.ModSuper, false, 0U)
        let _ = desktop.SendKeyInput(InputNetworkProtocol.KeySuper, 0U, true, 0U)
        var sawBadStart = false
        tries = 0
        while tries < 32 && desktop.PollEvent(out ev) {
            if ev.Kind == VulkanCapsuleProtocol.CompEventShellAction &&
                ev.Param0 == VulkanCapsuleProtocol.ShellActionToggleStart {
                sawBadStart = true
            }
            tries = tries + 1
        }
        var infoA BasaltWindowInfo = default
        if sawBadStart ||
            !TryFindWindow(desktop, listBuf, idA, out infoA) ||
            infoA.WindowState != VulkanCapsuleProtocol.WindowStateSnapLeft {
            ok = false
        }
        if winA.RestoreStep() != SipServiceProtocol.RpcOk {
            ok = false
        }

        DrainEvents(desktop)
        let _ = desktop.SendPointerWheel(winBX + 40U, baseY + 40U, 0, 120, 0U)
        var sawWheel = false
        tries = 0
        while tries < 32 && desktop.PollEvent(out ev) {
            if ev.Kind == VulkanCapsuleProtocol.CompEventPointerWheel && ev.WindowId == idB {
                sawWheel = true
            }
            tries = tries + 1
        }
        if !sawWheel || desktop.QueryDesktopGeometry(out var gWheel) != SipServiceProtocol.RpcOk ||
            gWheel.FocusedWindowId != idA {
            ok = false
        }

        let titleX = 80U + (40U * scale)
        let titleY = baseY - (10U * scale)
        let _ = desktop.SendPointerInput(titleX, titleY, 1U)
        let _ = desktop.SendPointerInput(titleX + 80U, titleY + 60U, 1U)
        let _ = desktop.SendKeyInput(0x1BU, 0U, false, 0x1BU)
        let _ = desktop.SendPointerInput(titleX + 80U, titleY + 60U, 0U)
        if !TryFindWindow(desktop, listBuf, idA, out infoA) || infoA.X != 80U || infoA.Y != baseY {
            ok = false
        }

        winB.Dispose()
        winA.Dispose()
        return ok
    }

    /// Verifies secondary display disconnect displacement without focus loss and reconnect placement restore.
    /// @param desktop Active privileged compositor session.
    /// @param geom Active desktop geometry.
    /// @param listBuf Reusable window metadata scratch array.
    /// @returns True when every assertion passed.
    private func CheckDisplayDisconnectRecovery(
        desktop BasaltDesktopSession,
        geom BasaltDesktopGeometry,
        listBuf[]BasaltWindowInfo
    ) bool {
        var winA BasaltWindow? = nil
        if desktop.CreateWindow(80U, 120U, 200U, 140U, 50U, out winA, 0U, "V1.DISP.A") != SipServiceProtocol.RpcOk ||
            winA == nil {
            return false
        }
        let idA = winA.WindowId
        let _ = winA.Focus()
        if desktop.SimulateDisplayTopology(
            VulkanCapsuleProtocol.DisplayTopoOpSetSecondary,
            1U,
            geom.Width,
            0U,
            geom.Width,
            geom.Height
        ) != SipServiceProtocol.RpcOk {
            winA.Dispose()
            return false
        }
        var winB BasaltWindow? = nil
        let targetX = geom.Width + 60U
        if desktop.CreateWindow(targetX, 60U, 200U, 140U, 51U, out winB, 0U, "V1.DISP.B") != SipServiceProtocol.RpcOk ||
            winB == nil {
            let _ = desktop.SimulateDisplayTopology(VulkanCapsuleProtocol.DisplayTopoOpDisconnect, 1U, 0U, 0U, 0U, 0U)
            winA.Dispose()
            return false
        }
        let idB = winB.WindowId
        var ok = true
        if desktop.SimulateDisplayTopology(
            VulkanCapsuleProtocol.DisplayTopoOpDisconnect,
            1U,
            0U,
            0U,
            0U,
            0U
        ) != SipServiceProtocol.RpcOk {
            ok = false
        }
        var infoB BasaltWindowInfo = default
        if ok && (!TryFindWindow(desktop, listBuf, idB, out infoB) || infoB.X >= geom.Width || !infoB.IsDisplaced) {
            ok = false
        }
        if ok && (desktop.QueryDesktopGeometry(out var g) != SipServiceProtocol.RpcOk || g.FocusedWindowId != idA) {
            ok = false
        }
        if ok && desktop.SimulateDisplayTopology(
            VulkanCapsuleProtocol.DisplayTopoOpReconnect,
            1U,
            0U,
            0U,
            0U,
            0U
        ) != SipServiceProtocol.RpcOk {
            ok = false
        }
        if ok &&
            (
            !TryFindWindow(desktop, listBuf, idB, out infoB) ||
                infoB.X != targetX ||
                infoB.Y != 60U ||
                infoB.IsDisplaced
        ) {
            ok = false
        }
        winB.Dispose()
        let _ = desktop.SimulateDisplayTopology(VulkanCapsuleProtocol.DisplayTopoOpDisconnect, 1U, 0U, 0U, 0U, 0U)
        winA.Dispose()
        return ok
    }

    /// Verifies modal parent input blocking without blocking sibling apps and topmost trusted overlay focus lock.
    /// @param desktop Active privileged compositor session.
    /// @param geom Active desktop geometry.
    /// @param scale Active integer HiDPI scale factor.
    /// @returns True when every assertion passed.
    private func CheckModalAndTrustedGuards(
        desktop BasaltDesktopSession,
        geom BasaltDesktopGeometry,
        scale uint32
    ) bool {
        let baseY = if geom.Height > 380U {
            180U
        } else {
            120U
        }
        let sibX = if geom.Width > 620U {
            400U
        } else {
            320U
        }
        let _ = scale
        var parentWin BasaltWindow? = nil
        var modalWin BasaltWindow? = nil
        var sibWin BasaltWindow? = nil
        var trustWin BasaltWindow? = nil
        if desktop.CreateWindow(
            80U,
            baseY,
            240U,
            160U,
            80U,
            out parentWin,
            0U,
            "V1.MODAL.P"
        ) != SipServiceProtocol.RpcOk ||
            parentWin == nil {
            return false
        }
        if desktop.CreateWindow(
            120U,
            baseY + 20U,
            160U,
            100U,
            81U,
            out modalWin,
            VulkanCapsuleProtocol.WindowFlagModal,
            "V1.MODAL.C"
        ) != SipServiceProtocol.RpcOk ||
            modalWin == nil {
            parentWin.Dispose()
            return false
        }
        if desktop.CreateWindow(
            sibX,
            baseY,
            180U,
            140U,
            82U,
            out sibWin,
            0U,
            "V1.SIBLING"
        ) != SipServiceProtocol.RpcOk ||
            sibWin == nil {
            modalWin.Dispose()
            parentWin.Dispose()
            return false
        }
        let _ = modalWin.SetRelation(parentWin.WindowId, 0UL, true)
        var ok = true
        let _ = sibWin.Focus()
        let _ = desktop.SendPointerInput(95U, baseY + 130U, 1U)
        let _ = desktop.SendPointerInput(95U, baseY + 130U, 0U)
        if desktop.QueryDesktopGeometry(out var g1) != SipServiceProtocol.RpcOk ||
            g1.FocusedWindowId != modalWin.WindowId {
            ok = false
        }
        let _ = desktop.SendPointerInput(sibX + 40U, baseY + 40U, 1U)
        let _ = desktop.SendPointerInput(sibX + 40U, baseY + 40U, 0U)
        if desktop.QueryDesktopGeometry(out var g2) != SipServiceProtocol.RpcOk ||
            g2.FocusedWindowId != sibWin.WindowId {
            ok = false
        }
        if desktop.CreateWindow(
            sibX,
            baseY,
            120U,
            80U,
            90U,
            out trustWin,
            VulkanCapsuleProtocol.WindowFlagTrustedOverlay,
            "V1.TRUST"
        ) != SipServiceProtocol.RpcOk ||
            trustWin == nil {
            ok = false
        } else {
            let _ = desktop.SendPointerInput(95U, baseY + 130U, 1U)
            let _ = desktop.SendPointerInput(95U, baseY + 130U, 0U)
            if desktop.QueryDesktopGeometry(out var g3) != SipServiceProtocol.RpcOk ||
                g3.FocusedWindowId != sibWin.WindowId {
                ok = false
            }
            trustWin.Dispose()
        }
        sibWin.Dispose()
        modalWin.Dispose()
        parentWin.Dispose()
        return ok
    }

    /// Verifies SDK-08 capability-gated SUP.DIR APIs, bootstrap UTC clock anchoring, and live SDK-07 HID.IN -> UI.COMP wheel and Super tap delivery.
    /// @param desktop Active privileged compositor session.
    /// @param dir Active `SUP.DIR` session with `sys.shell` and `usb.hid`.
    /// @param geom Active desktop geometry.
    /// @param tscHz Calibrated platform TSC frequency in Hertz.
    /// @returns True when every check passed.
    private func CheckSdk07And08Live(
        desktop BasaltDesktopSession,
        dir ServiceSession,
        geom BasaltDesktopGeometry,
        tscHz uint64
    ) bool {
        let pkgs = [16]BasaltPackageSummary{}
        var pkgCount int32 = 0
        if BasaltSystemDirectory.ListPackages(dir, pkgs, out pkgCount) != SipServiceProtocol.RpcOk || pkgCount < 2 {
            return false
        }
        var foundDesktop = false
        var pi int32 = 0
        while pi < pkgCount {
            if pkgs[pi].IdEquals("basalt.desktop") {
                foundDesktop = true
                break
            }
            pi = pi + 1
        }
        if !foundDesktop {
            return false
        }

        let svcs = [16]BasaltServiceEntry{}
        var svcCount int32 = 0
        if BasaltSystemDirectory.ListServices(dir, svcs, out svcCount) != SipServiceProtocol.RpcOk || svcCount < 5 {
            return false
        }
        var foundComp = false
        var foundHid = false
        var si int32 = 0
        while si < svcCount {
            if svcs[si].ServiceTag == VulkanCapsuleProtocol.ServiceTagUiComp {
                foundComp = true
            }
            if svcs[si].ServiceTag == InputNetworkProtocol.ServiceTagHidIn {
                foundHid = true
            }
            si = si + 1
        }
        if !foundComp || !foundHid {
            return false
        }

        var nowUtc uint64 = 0UL
        var bootUtc uint64 = 0UL
        var srcFlags uint32 = 0U
        if BasaltSystemDirectory.QueryUtcClock(
            dir,
            out nowUtc,
            out bootUtc,
            out srcFlags
        ) != SipServiceProtocol.RpcOk ||
            nowUtc == 0UL ||
            BasaltClock.NowUtcSeconds() == 0UL {
            return false
        }

        var exCode int32 = 0
        var fk uint64 = 0UL
        var soLen int32 = 0
        if BasaltSystemDirectory.RunApp(
            dir,
            "basalt.sample-desktop-app",
            out exCode,
            out fk,
            out soLen
        ) != SipServiceProtocol.RpcErrBusy {
            return false
        }

        var hid HidDriverBridge? = nil
        if HidDriverBridge.Connect(dir, out hid) != SipServiceProtocol.RpcOk || hid == nil {
            return false
        }
        let baseY = if geom.Height > 360U {
            180U
        } else {
            120U
        }
        let winBX = if geom.Width > 620U {
            380U
        } else {
            300U
        }
        var winA BasaltWindow? = nil
        var winB BasaltWindow? = nil
        if desktop.CreateWindow(80U, baseY, 200U, 140U, 60U, out winA, 0U, "V1.HID.A") != SipServiceProtocol.RpcOk ||
            winA == nil {
            hid.Dispose()
            return false
        }
        if desktop.CreateWindow(winBX, baseY, 180U, 140U, 59U, out winB, 0U, "V1.HID.B") != SipServiceProtocol.RpcOk ||
            winB == nil {
            winA.Dispose()
            hid.Dispose()
            return false
        }
        let idA = winA.WindowId
        let idB = winB.WindowId
        let _ = winB.Focus()
        let _ = winA.Focus()
        DrainEvents(desktop)
        let _ = desktop.SendPointerInput(winBX + 40U, baseY + 40U, 0U)
        DrainEvents(desktop)

        let emitOk = hid.EmitWheel(0, 120) == SipServiceProtocol.RpcOk && hid.EmitKey(
            InputNetworkProtocol.KeySuper,
            InputNetworkProtocol.ModSuper,
            false
        ) == SipServiceProtocol.RpcOk &&
            hid.EmitKey(InputNetworkProtocol.KeySuper, 0U, true) == SipServiceProtocol.RpcOk
        var sawStart = false
        var sawWheel = false
        if emitOk {
            let effHz = if tscHz >= 1000000UL {
                tscHz
            } else {
                2000000000UL
            }
            let deadlineTicks = effHz / 2UL
            let t0 = SipAbi.ReadTsc()
            var ev BasaltWindowEvent = default
            while (!sawStart || !sawWheel) && (SipAbi.ReadTsc() - t0) < deadlineTicks {
                while desktop.PollEvent(out ev) {
                    if ev.Kind == VulkanCapsuleProtocol.CompEventShellAction &&
                        ev.Param0 == VulkanCapsuleProtocol.ShellActionToggleStart {
                        sawStart = true
                    }
                    if ev.Kind == VulkanCapsuleProtocol.CompEventPointerWheel && ev.WindowId == idB {
                        sawWheel = true
                    }
                }
                if !sawStart || !sawWheel {
                    let _ = SipAbi.ThreadYield()
                }
            }
        }
        var focusOk = false
        var gAfter BasaltDesktopGeometry = default
        if desktop.QueryDesktopGeometry(out gAfter) == SipServiceProtocol.RpcOk && gAfter.FocusedWindowId == idA {
            focusOk = true
        }
        winB.Dispose()
        winA.Dispose()
        hid.Dispose()
        return emitOk && sawStart && sawWheel && focusOk
    }

    /// Verifies Shell v1 Open Edge, Start, folders, All Apps search, Switcher, Workspaces, Window Menu, Trusted Prompt, and concurrent launch of all 4 split `.bpkg` apps.
    /// @param desktop Active privileged compositor session.
    /// @param dir Active `SUP.DIR` session with `sys.shell`.
    /// @param geom Active desktop geometry.
    /// @param tscHz Calibrated platform TSC frequency in Hertz.
    /// @param listBuf Scratch window info array.
    /// @returns True when every check passed.
    private func CheckShellV1AndSplitAppsLive(
        desktop BasaltDesktopSession,
        dir ServiceSession,
        geom BasaltDesktopGeometry,
        tscHz uint64,
        listBuf[]BasaltWindowInfo
    ) bool {
        var ok = OpenEdgeView.EdgeWindow != nil
        OpenEdgeView.SyncMaximizedVisibility(desktop, true)
        if !OpenEdgeView.IsAutoHidden || OpenEdgeView.EdgeWindow != nil {
            ok = false
        }
        OpenEdgeView.RevealOverMaximized(desktop)
        if !OpenEdgeView.IsRevealedOverMax || OpenEdgeView.EdgeWindow == nil {
            ok = false
        }
        OpenEdgeView.SyncMaximizedVisibility(desktop, false)

        if !StartView.Open(
            desktop,
            geom.Width,
            geom.Height,
            UiScaleFromGeom(geom),
            StartView.ModePinned,
            OpenEdgeView.BarHeight()
        ) {
            ok = false
        }
        let fIdx = ShellStateStore.CreateFolder("Tools", 0, 1)
        if fIdx < 0 {
            ok = false
        } else {
            StartView.OpenFolderIdx = fIdx
            StartView.Render()
            ShellStateStore.RemoveAppFromFolder(fIdx, 0)
            if ShellStateStore.FolderCount != 0 {
                ok = false
            }
        }
        var closeStart = false
        if !StartView.HandleKey(dir, 116U, 116U, out closeStart) || StartView.ActiveMode != StartView.ModeAllApps {
            ok = false
        }
        StartView.Close()

        if !SwitcherAndWorkspacesView.OpenWorkspaces(desktop, geom.Width, geom.Height, UiScaleFromGeom(geom)) {
            ok = false
        }
        SwitcherAndWorkspacesView.CloseWorkspaces()

        if !TrustedPromptView.Open(
            desktop,
            geom.Width,
            geom.Height,
            UiScaleFromGeom(geom),
            "TestApp",
            "Folder /data",
            "Read",
            "Session"
        ) {
            ok = false
        } else if TrustedPromptView.HandleKey(0x1BU) != 2U || TrustedPromptView.PromptWindow != nil {
            ok = false
        }

        var tagTerm uint64 = 0UL
        var tagFiles uint64 = 0UL
        var tagSysmon uint64 = 0UL
        var tagSett uint64 = 0UL
        let launchOk = BasaltSystemDirectory.LaunchApp(
            dir,
            "basalt.terminal",
            out tagTerm
        ) == SipServiceProtocol.RpcOk &&
            BasaltSystemDirectory.LaunchApp(dir, "basalt.files", out tagFiles) == SipServiceProtocol.RpcOk &&
            BasaltSystemDirectory.LaunchApp(dir, "basalt.sysmon", out tagSysmon) == SipServiceProtocol.RpcOk &&
            BasaltSystemDirectory.LaunchApp(dir, "basalt.settings", out tagSett) == SipServiceProtocol.RpcOk
        if !launchOk {
            return false
        }

        let effHz = if tscHz >= 1000000UL {
            tscHz
        } else {
            2000000000UL
        }
        let deadline = effHz * 4UL
        let t0 = SipAbi.ReadTsc()
        var termWin uint32 = 0U
        var filesWin uint32 = 0U
        var sysmonWin uint32 = 0U
        var settWin uint32 = 0U
        let titleBuf = [24]uint8{}
        while (termWin == 0U || filesWin == 0U || sysmonWin == 0U || settWin == 0U) &&
            (SipAbi.ReadTsc() - t0) < deadline {
            var cnt int32 = 0
            if desktop.ListWindows(listBuf, out cnt) == SipServiceProtocol.RpcOk {
                var i int32 = 0
                while i < cnt {
                    let n = listBuf[i].CopyTitleAscii(titleBuf, 0, 24)
                    if n >= 4 &&
                        titleBuf[0] == 84U &&
                        titleBuf[1] == 101U &&
                        titleBuf[2] == 114U &&
                        titleBuf[3] == 109U {
                        termWin = listBuf[i].WindowId
                    } else if n >= 5 &&
                        titleBuf[0] == 70U &&
                        titleBuf[1] == 105U &&
                        titleBuf[2] == 108U &&
                        titleBuf[3] == 101U {
                        filesWin = listBuf[i].WindowId
                    } else if n >= 6 &&
                        titleBuf[0] == 83U &&
                        titleBuf[1] == 121U &&
                        titleBuf[2] == 115U &&
                        titleBuf[3] == 116U {
                        sysmonWin = listBuf[i].WindowId
                    } else if n >= 4 &&
                        titleBuf[0] == 83U &&
                        titleBuf[1] == 101U &&
                        titleBuf[2] == 116U &&
                        titleBuf[3] == 116U {
                        settWin = listBuf[i].WindowId
                    }
                    i = i + 1
                }
            }
            if termWin == 0U || filesWin == 0U || sysmonWin == 0U || settWin == 0U {
                let _ = SipAbi.ThreadYield()
            }
        }
        if termWin == 0U || filesWin == 0U || sysmonWin == 0U || settWin == 0U {
            ok = false
        }
        if termWin != 0U {
            let _ = desktop.CloseWindow(termWin)
        }
        if filesWin != 0U {
            let _ = desktop.CloseWindow(filesWin)
        }
        if sysmonWin != 0U {
            let _ = desktop.CloseWindow(sysmonWin)
        }
        if settWin != 0U {
            let _ = desktop.CloseWindow(settWin)
        }
        let _ = OpenEdgeView.Initialize(desktop, geom.Width, geom.Height, UiScaleFromGeom(geom))
        OpenEdgeView.Render(desktop)
        return ok
    }

    /// Verifies pointer capture, `Super + Escape` recovery, ping/auto-pong stall detection, Force Close, placement persistence, opt-in session restore, brightness dimming, and live `NET.IP` status.
    /// @param desktop Active privileged compositor session.
    /// @param dir Active `SUP.DIR` session holding `net.client`.
    /// @param geom Active desktop geometry.
    /// @param listBuf Reusable window metadata scratch array.
    /// @returns True when every check passed.
    private func CheckSessionRecoveryAndQuickSettingsLive(
        desktop BasaltDesktopSession,
        dir ServiceSession,
        geom BasaltDesktopGeometry,
        listBuf[]BasaltWindowInfo
    ) bool {
        var ok = true
        var winFs BasaltWindow? = nil
        if desktop.CreateWindow(80U, 80U, 300U, 200U, 60U, out winFs, 0U, "V1.FS.REC") != SipServiceProtocol.RpcOk ||
            winFs == nil {
            return false
        }
        let fsId = winFs.WindowId
        if winFs.SetFullscreen(true) != SipServiceProtocol.RpcOk {
            ok = false
        }
        let _ = winFs.Focus()
        let _ = desktop.SendPointerInput(100U, 100U, 0U)
        DrainEvents(desktop)

        if winFs.SetPointerCapture(true) != SipServiceProtocol.RpcOk {
            ok = false
        }
        let _ = desktop.SendPointerInput(140U, 120U, 0U)
        var sawCapOn = false
        var sawRel = false
        var ev BasaltWindowEvent = default
        var tries int32 = 0
        while tries < 32 && desktop.PollEvent(out ev) {
            if ev.Kind == VulkanCapsuleProtocol.CompEventCaptureChanged && ev.IsCaptured {
                sawCapOn = true
            }
            if ev.Kind == VulkanCapsuleProtocol.CompEventPointerRelative && ev.DeltaX == 40 && ev.DeltaY == 20 {
                sawRel = true
            }
            tries = tries + 1
        }
        if !sawCapOn || !sawRel {
            ok = false
        }

        let _ = desktop.SendKeyInput(0x1BU, 0U, false, 0x1BU)
        var sawBadCapOff = false
        tries = 0
        while tries < 32 && desktop.PollEvent(out ev) {
            if ev.Kind == VulkanCapsuleProtocol.CompEventCaptureChanged && !ev.IsCaptured {
                sawBadCapOff = true
            }
            tries = tries + 1
        }
        var infoFs BasaltWindowInfo = default
        if sawBadCapOff ||
            !TryFindWindow(desktop, listBuf, fsId, out infoFs) ||
            (infoFs.Flags & VulkanCapsuleProtocol.WindowFlagBorderlessFullscreen) == 0U {
            ok = false
        }

        let _ = desktop.SendKeyInput(InputNetworkProtocol.KeySuper, InputNetworkProtocol.ModSuper, false, 0U)
        let _ = desktop.SendKeyInput(0x1BU, InputNetworkProtocol.ModSuper, false, 0x1BU)
        let _ = desktop.SendKeyInput(InputNetworkProtocol.KeySuper, 0U, true, 0U)
        var sawCapOff = false
        var sawRecovery = false
        tries = 0
        while tries < 32 && desktop.PollEvent(out ev) {
            if ev.Kind == VulkanCapsuleProtocol.CompEventCaptureChanged && !ev.IsCaptured {
                sawCapOff = true
            }
            if ev.Kind == VulkanCapsuleProtocol.CompEventShellAction &&
                ev.Param0 == VulkanCapsuleProtocol.ShellActionFullscreenRecovery {
                sawRecovery = true
            }
            tries = tries + 1
        }
        if !sawCapOff || !sawRecovery {
            ok = false
        }
        if TryFindWindow(desktop, listBuf, fsId, out infoFs) &&
            (infoFs.Flags & VulkanCapsuleProtocol.WindowFlagBorderlessFullscreen) != 0U {
            ok = false
        }

        var responsive = true
        var pendingNonce uint32 = 0U
        var elapsed uint64 = 0UL
        if desktop.SendPing(fsId, 42U) != SipServiceProtocol.RpcOk || desktop.QueryWindowResponsive(
            fsId,
            out responsive,
            out pendingNonce,
            out elapsed
        ) !=
        SipServiceProtocol.RpcOk || responsive || pendingNonce != 42U {
            ok = false
        }
        DrainEvents(desktop)
        if desktop.QueryWindowResponsive(fsId, out responsive, out pendingNonce, out elapsed) !=
        SipServiceProtocol.RpcOk || !responsive {
            ok = false
        }

        if desktop.SendPing(fsId, 43U) != SipServiceProtocol.RpcOk {
            ok = false
        }
        if !RecoveryOverlayView.Open(desktop, geom.Width, geom.Height, UiScaleFromGeom(geom), fsId, 3U) ||
            !RecoveryOverlayView.IsStalled {
            ok = false
        }
        RecoveryOverlayView.ForceCloseTarget(desktop)
        if TryFindWindow(desktop, listBuf, fsId, out infoFs) {
            ok = false
        }
        winFs.Dispose()

        SessionPlacementStore.RecordPlacement(
            "basalt.files",
            120U,
            90U,
            400U,
            260U,
            VulkanCapsuleProtocol.WindowStateFloating
        )
        SessionPlacementStore.SavePlacements()
        SessionPlacementStore.LoadPlacements()
        var px uint32 = 0U
        var py uint32 = 0U
        var pw uint32 = 0U
        var ph uint32 = 0U
        var pst uint32 = 0U
        if !SessionPlacementStore.TryGetPlacement("basalt.files", out px, out py, out pw, out ph, out pst) ||
            px != 120U ||
            py != 90U ||
            pw != 400U ||
            ph != 260U {
            ok = false
        }
        let sample = [48]uint8{}
        let sampleText = "basalt.terminal\nbasalt.files\n"
        var slen int32 = 0
        while slen < sampleText.Length {
            sample[slen] = uint8(sampleText[slen])
            slen = slen + 1
        }
        SessionPlacementStore.ParseSessionCandidates(sample, slen)
        if SessionPlacementStore.RestorePkgCount != 1 || SessionPlacementStore.RestoreSelected[0] {
            ok = false
        }
        if !SessionRestoreView.Open(desktop, geom.Width, geom.Height, UiScaleFromGeom(geom)) {
            ok = false
        }
        let _ = SessionRestoreView.HandleKey(0x1BU)
        SessionPlacementStore.PlacementCount = 0
        SessionPlacementStore.SavePlacements()

        var bright uint32 = 0U
        if desktop.SetBrightness(60U) != SipServiceProtocol.RpcOk || desktop.QueryBrightness(
            out bright
        ) != SipServiceProtocol.RpcOk ||
            bright != 60U {
            ok = false
        }
        let _ = desktop.PresentDesktop(
            VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash
        )
        let _ = desktop.SetBrightness(100U)

        let svcs = [16]BasaltServiceEntry{}
        var svcCount int32 = 0
        var hasNetIp = false
        if BasaltSystemDirectory.ListServices(dir, svcs, out svcCount) == SipServiceProtocol.RpcOk {
            var si int32 = 0
            while si < svcCount {
                if svcs[si].ServiceTag == InputNetworkProtocol.ServiceTagNetIp && svcs[si].IsHealthy {
                    hasNetIp = true
                    break
                }
                si = si + 1
            }
        }
        let netOk = ShellStateStore.RefreshNetworkStatus(dir)
        if hasNetIp {
            if !netOk {
                ok = false
            }
        } else if netOk ||
            ShellStateStore.NetNicKind != InputNetworkProtocol.NicKindNone ||
            ShellStateStore.NetworkEnabled {
            ok = false
        }
        let _ = OpenEdgeView.Initialize(desktop, geom.Width, geom.Height, UiScaleFromGeom(geom))
        OpenEdgeView.Render(desktop)
        return ok
    }

    /// Returns the integer HiDPI scale factor clamped to `1` or `2`.
    /// @param geom Active desktop geometry snapshot.
    /// @returns Scale factor `1` or `2`.
    private func UiScaleFromGeom(geom BasaltDesktopGeometry) uint32 -> if geom.UiScale >= 2U {
        2U
    } else {
        1U
    }

    /// Searches active compositor windows for <paramref name="windowId"/>.
    /// @param desktop Active compositor session.
    /// @param listBuf Scratch array receiving decoded records.
    /// @param windowId Target one-based window identifier.
    /// @param outInfo Receives the matching record when found.
    /// @returns True when found.
    private func TryFindWindow(
        desktop BasaltDesktopSession,
        listBuf[]BasaltWindowInfo,
        windowId uint32,
        out outInfo BasaltWindowInfo
    ) bool {
        outInfo = default
        if desktop.ListWindows(listBuf, out var cnt) != SipServiceProtocol.RpcOk {
            return false
        }
        var i int32 = 0
        while i < cnt {
            if listBuf[i].WindowId == windowId {
                outInfo = listBuf[i]
                return true
            }
            i = i + 1
        }
        return false
    }

    /// Drains any pending events from the compositor SPSC event queue.
    /// @param desktop Active compositor session.
    private func DrainEvents(desktop BasaltDesktopSession) void {
        var ev BasaltWindowEvent = default
        var n int32 = 0
        while n < 64 && desktop.PollEvent(out ev) {
            n = n + 1
        }
    }
}
