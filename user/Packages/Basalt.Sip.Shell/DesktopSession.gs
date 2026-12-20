package Basalt.Sip.Shell

import Basalt.Sip.Common

/// Orchestrates the live full-resolution HiDPI Basalt desktop (TopBar, focused Console window, and tabbed System/Files Inspector) over UI.COMP and HID.IN.
public shared class DesktopSession {
    /// Virtual mapping base for the read-only 8 KB BasaltBootInfo handoff VMO.
    private const BootInfoMapBase uint64 = 0x0000008010000000UL

    /// Virtual mapping base for the 4 KB UI.COMP client session ring.
    private const CompRingBase uint64 = 0x0000008010010000UL

    /// Virtual mapping base for the 4 KB HID.IN client session ring.
    private const HidRingBase uint64 = 0x0000008010020000UL

    /// Virtual mapping base for the chromeless TopBar swapchain VMO.
    private const TopBarBufBase uint64 = 0x0000008011000000UL

    /// Virtual mapping base for the primary Console window swapchain VMO.
    private const ConsoleBufBase uint64 = 0x0000008012000000UL

    /// Virtual mapping base for the secondary Inspector window swapchain VMO.
    private const InspectorBufBase uint64 = 0x0000008014000000UL

    /// Maximum ASCII characters editable on one console input line.
    private const MaxInputLen int32 = 160

    /// Maximum stored previous command lines in history.
    private const MaxHistory int32 = 32

    /// Connected UI.COMP channel endpoint handle.
    private var _compEp uint64 = 0UL

    /// Connected UI.COMP session ring VMO handle.
    private var _compRingVmo uint64 = 0UL

    /// Connected HID.IN channel endpoint handle, or 0 if USB HID is unavailable.
    private var _hidEp uint64 = 0UL

    /// Connected HID.IN session ring VMO handle.
    private var _hidRingVmo uint64 = 0UL

    /// Active desktop width in pixels.
    private var _deskW uint32 = 1024U

    /// Active desktop height in pixels.
    private var _deskH uint32 = 768U

    /// Active integer HiDPI scale factor (1 or 2).
    private var _scale uint32 = 1U

    /// TopBar window identifier in UI.COMP.
    private var _topBarWinId uint32 = 0U

    /// TopBar pixel height.
    private var _topBarH uint32 = 34U

    /// TopBar swapchain VMO handle.
    private var _topBarVmo uint64 = 0UL

    /// Console window identifier in UI.COMP (0 if closed).
    private var _consoleWinId uint32 = 0U

    /// Console window geometry (x, y, w, h).
    private var _conX uint32 = 14U

    /// Console window top coordinate.
    private var _conY uint32 = 68U

    /// Console window client width.
    private var _conW uint32 = 600U

    /// Console window client height.
    private var _conH uint32 = 680U

    /// Console swapchain VMO handle.
    private var _consoleVmo uint64 = 0UL

    /// Inspector window identifier in UI.COMP (0 if closed).
    private var _inspWinId uint32 = 0U

    /// Inspector window left coordinate.
    private var _inspX uint32 = 628U

    /// Inspector window top coordinate.
    private var _inspY uint32 = 68U

    /// Inspector window client width.
    private var _inspW uint32 = 380U

    /// Inspector window client height.
    private var _inspH uint32 = 680U

    /// Inspector swapchain VMO handle.
    private var _inspVmo uint64 = 0UL

    /// Current console input line ASCII bytes.
    private var _inputBuf[]uint8 = [160]uint8{}

    /// Current byte length of <see cref="_inputBuf"/>.
    private var _inputLen int32 = 0

    /// Current insertion caret index inside <see cref="_inputBuf"/>.
    private var _caret int32 = 0

    /// Stored command history ring (MaxHistory * MaxInputLen bytes).
    private var _histBuf[]uint8 = [5120]uint8{}

    /// Valid lengths per command history slot.
    private var _histLens[]int32 = [32]int32{}

    /// Total commands pushed into history.
    private var _histCount int32 = 0

    /// Active history navigation cursor (-1 = live edit line).
    private var _histCursor int32 = -1

    /// Scrollback offset in lines upward from the bottom of the console log.
    private var _scrollUp int32 = 0

    /// Last measured desktop frame presentation duration in microseconds.
    private var _lastFrameUs uint64 = 0UL

    /// Last pointer button bitmask used for rising-edge click detection.
    private var _prevButtons uint32 = 0U

    /// Last cursor X coordinate.
    private var _prevCursorX uint32 = 0U

    /// Last cursor Y coordinate.
    private var _prevCursorY uint32 = 0U

    /// One-based identifier of the currently focused compositor window tracked by Shell.
    private var _focusedWinId uint32 = 0U

    /// Active interactive desktop chrome theme preset identifier (0..2).
    private var _activeTheme uint32 = VulkanCapsuleProtocol.CompThemeSlateDark

    /// Reusable scratch buffer for echoed console prompt lines.
    private var _promptTmp[]uint8 = [192]uint8{}

    /// Reusable scratch buffer for command duration footer badges.
    private var _footTmp[]uint8 = [64]uint8{}

    /// Reusable scratch buffer for inline Tab completion suffixes.
    private var _sugTmp[]uint8 = [32]uint8{}

    /// Reusable scratch buffer for TopBar telemetry formatting.
    private var _topInfoTmp[]uint8 = [160]uint8{}

    /// Launches the live HiDPI desktop, signals ready in <paramref name="resultBase"/>, and runs the permanent tickless interactive event loop.
    /// @param ctx Active shell IPC context connected to SUP.DIR and FS.ROOT.
    /// @param bootEp Bootstrap channel endpoint used to wake Supervisor once the initial desktop frame is presented.
    /// @param resultBase Mapped virtual base address of the Shell result VMO shared with Supervisor.
    /// @param bootInfoRoVmo Read-only BasaltBootInfo VMO handle, or 0.
    /// @param bootInfoBytes Byte length of BasaltBootInfo (8192).
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param gopWidth Fallback UEFI GOP width in pixels.
    /// @param gopHeight Fallback UEFI GOP height in pixels.
    /// @param picoHostVmo Read-only PICOHOST.EXE image VMO handle.
    /// @param picoHostBytes Exact byte length of PICOHOST.EXE.
    /// @param stageVmos Array of 15 staged boot binary VMO handles for first-boot seeding.
    /// @param stageBytes Array of 15 exact staged boot binary byte lengths.
    public func Run(
        ctx ShellContext,
        bootEp uint64,
        resultBase uint64,
        bootInfoRoVmo uint64,
        bootInfoBytes uint64,
        tscHz uint64,
        gopWidth uint32,
        gopHeight uint32,
        picoHostVmo uint64,
        picoHostBytes uint64,
        stageVmos[]uint64,
        stageBytes[]uint64
    ) void {
        var bootInfoBase uint64 = 0UL
        var mapped uint64 = 0UL
        if bootInfoRoVmo != 0UL && bootInfoBytes > 0UL {
            if SipAbi.VmoMap(
                0UL,
                bootInfoRoVmo,
                BootInfoMapBase,
                0UL,
                bootInfoBytes,
                SipAbi.ProtRead,
                out mapped
            ) == 0L {
                bootInfoBase = BootInfoMapBase
            }
        }

        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            VulkanCapsuleProtocol.ServiceTagUiComp,
            CompRingBase,
            ctx.AllocReqId(),
            out _compEp,
            out _compRingVmo
        ) {
            SipAbi.WriteU64(resultBase + 0x00UL, 0xDEAD9001UL)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(bootEp)
            return
        }

        let _ = ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            InputNetworkProtocol.ServiceTagHidIn,
            HidRingBase,
            ctx.AllocReqId(),
            out _hidEp,
            out _hidRingVmo
        )

        var g0 uint64 = 0UL
        var g1 uint64 = 0UL
        var g2 uint64 = 0UL
        var g3 uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            _compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpQueryDesktopGeometry,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out g0,
            out g1,
            out g2,
            out g3
        ) == SipServiceProtocol.RpcOk &&
            g0 != 0UL {
            _deskW = uint32(g0 & 0xFFFFFFFFUL)
            _deskH = uint32(g0 >> 32)
            _scale = if g1 >= 1UL {
                uint32(g1)
            } else {
                1U
            }
        } else {
            _deskW = if gopWidth >= 640U {
                gopWidth
            } else {
                1024U
            }
            _deskH = if gopHeight >= 480U {
                gopHeight
            } else {
                768U
            }
            _scale = if _deskW >= 1920U {
                2U
            } else {
                1U
            }
        }

        if _hidEp != 0UL {
            var h0 uint64 = 0UL
            var h1 uint64 = 0UL
            var h2 uint64 = 0UL
            var h3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                _hidEp,
                HidRingBase,
                InputNetworkProtocol.HidOpSetBounds,
                0U,
                ctx.AllocReqId(),
                uint64(_deskW),
                uint64(_deskH),
                0UL,
                0UL,
                0UL,
                0UL,
                out h0,
                out h1,
                out h2,
                out h3
            )
            _prevCursorX = uint32(h0 & 0xFFFFFFFFUL)
            _prevCursorY = uint32(h0 >> 32)
        }

        let exec = CommandExecutor(ctx, bootInfoBase, _compEp, CompRingBase, tscHz, picoHostVmo, picoHostBytes)
        var sIdx int32 = 0
        while sIdx < 15 {
            exec.RegisterStagedBinary(sIdx, stageVmos[sIdx], stageBytes[sIdx])
            sIdx = sIdx + 1
        }
        exec.SeedDefaultVolumeIfEmpty()

        let log = ConsoleLineLog()
        let inspector = InspectorView()
        let parsed = ParsedCommandLine()
        let cmdResult = ConsoleTable()

        log.PushLiteral("Basalt OS  |  Capability Microkernel Desktop", 0xFF38BDF8U)
        log.PushLiteral("Grammar: <noun> <verb> [target] [key:value ...] | where | sort | select | take", 0xFF94A3B8U)
        log.PushLiteral(
            "Nouns: system  service  task  device  volume  file  window  cap  pkg  (Tab completes)",
            0xFF94A3B8U
        )
        log.PushLiteral("", 0xFFE2E8F0U)

        ComputeWindowGeometry()
        if !CreateTopBarWindow(ctx) || !CreateConsoleWindow(ctx) || !CreateInspectorWindow(ctx) {
            SipAbi.WriteU64(resultBase + 0x00UL, 0xDEAD9002UL)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(bootEp)
            return
        }

        FocusWindow(ctx, _consoleWinId)
        inspector.Refresh(exec)
        RenderTopBar(exec, bootInfoBase)
        RenderConsole(exec, log)
        inspector.Render(InspectorBufBase, _inspW, _inspH, _scale)
        PresentWindow(ctx, _topBarWinId, tscHz)
        PresentWindow(ctx, _consoleWinId, tscHz)
        PresentWindow(ctx, _inspWinId, tscHz)

        SipAbi.WriteU64(resultBase + 0x00UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(bootEp)

        while true {
            if _hidEp == 0UL {
                var wIdx uint64 = 0UL
                let wSt = SipAbi.WaitSetWait(0UL, _compEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                if wSt == -10L {
                    break
                }
                continue
            }

            var e0 uint64 = 0UL
            var e1 uint64 = 0UL
            var e2 uint64 = 0UL
            var e3 uint64 = 0UL
            let hSt = SipServiceProtocol.CallSessionBlocking(
                _hidEp,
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
                out e0,
                out e1,
                out e2,
                out e3
            )
            if hSt != SipServiceProtocol.RpcOk {
                if hSt == SipServiceProtocol.RpcErrPeerClosed {
                    CloseHidSession()
                    let _ = ShellServiceConnector.ConnectService(
                        ctx.DirEp,
                        ctx.DirRingVaddr,
                        InputNetworkProtocol.ServiceTagHidIn,
                        HidRingBase,
                        ctx.AllocReqId(),
                        out _hidEp,
                        out _hidRingVmo
                    )
                }
                let _ = SipAbi.ThreadYield()
                continue
            }

            var dirtyTop = false
            var dirtyCon = false
            var dirtyInsp = false
            var needPresent = false

            let cx = uint32(e1 & 0xFFFFFFFFUL)
            let cy = uint32(e1 >> 32)
            let buttons = uint32(e2 & 0xFFFFFFFFUL)
            let ptrMoved = cx != _prevCursorX || cy != _prevCursorY
            let btnChanged = buttons != _prevButtons
            let leftClickDown = (buttons & 1U) != 0U && (_prevButtons & 1U) == 0U
            _prevCursorX = cx
            _prevCursorY = cy
            _prevButtons = buttons

            if ptrMoved || btnChanged {
                var p0 uint64 = 0UL
                var p1 uint64 = 0UL
                var p2 uint64 = 0UL
                var p3 uint64 = 0UL
                let _ = SipServiceProtocol.CallSessionBlocking(
                    _compEp,
                    CompRingBase,
                    VulkanCapsuleProtocol.CompOpPointerInput,
                    0U,
                    ctx.AllocReqId(),
                    (uint64(cy) << 32) | uint64(cx),
                    uint64(buttons),
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    out p0,
                    out p1,
                    out p2,
                    out p3
                )
                _focusedWinId = uint32(p0 & 0xFFFFFFFFUL)
                SyncWindowPositionsFromEvents(ctx)
                let hitWinId = uint32(p3 & 0xFFFFFFFFUL)
                let closedWinId = uint32(p3 >> 32)
                if closedWinId != 0U {
                    if closedWinId == _consoleWinId {
                        DestroyLocalWindow(ctx, ref _consoleWinId, ref _consoleVmo, ConsoleBufBase, _conW, _conH)
                    } else if closedWinId == _inspWinId {
                        DestroyLocalWindow(ctx, ref _inspWinId, ref _inspVmo, InspectorBufBase, _inspW, _inspH)
                    }
                    dirtyTop = true
                }
                if leftClickDown {
                    if cy < _topBarH {
                        HandleTopBarClick(ctx, cx, exec, inspector, ref dirtyTop, ref dirtyCon, ref dirtyInsp)
                    } else if _inspWinId != 0U && hitWinId == _inspWinId && cx >= _inspX && cy >= _inspY {
                        if inspector.HandleClick(cx - _inspX, cy - _inspY, _inspW, _scale, exec, log) {
                            dirtyInsp = true
                            dirtyCon = true
                            dirtyTop = true
                        }
                    }
                }
                needPresent = true
            }

            let ev0 = uint32(e0 & 0xFFFFFFFFUL)
            let ev1 = uint32(e0 >> 32)
            if ev0 != 0U {
                DispatchKeyEvent(
                    ctx,
                    ev0,
                    tscHz,
                    exec,
                    log,
                    inspector,
                    parsed,
                    cmdResult,
                    ref dirtyTop,
                    ref dirtyCon,
                    ref dirtyInsp
                )
                needPresent = true
            }
            if ev1 != 0U {
                DispatchKeyEvent(
                    ctx,
                    ev1,
                    tscHz,
                    exec,
                    log,
                    inspector,
                    parsed,
                    cmdResult,
                    ref dirtyTop,
                    ref dirtyCon,
                    ref dirtyInsp
                )
                needPresent = true
            }

            var presentedSurface = false
            if dirtyTop && _topBarWinId != 0U {
                RenderTopBar(exec, bootInfoBase)
                PresentWindow(ctx, _topBarWinId, tscHz)
                presentedSurface = true
            }
            if dirtyCon && _consoleWinId != 0U {
                RenderConsole(exec, log)
                PresentWindow(ctx, _consoleWinId, tscHz)
                presentedSurface = true
            }
            if dirtyInsp && _inspWinId != 0U {
                inspector.Render(InspectorBufBase, _inspW, _inspH, _scale)
                PresentWindow(ctx, _inspWinId, tscHz)
                presentedSurface = true
            }
            if needPresent && !presentedSurface {
                PresentDesktop(ctx, tscHz)
            }
        }
    }

    /// Computes scaled desktop window rectangles for the active monitor resolution and HiDPI factor.
    private func ComputeWindowGeometry() void {
        let gap = 14U * _scale
        let titleH = 26U * _scale
        _topBarH = 34U * _scale
        _conX = gap
        _conY = _topBarH + titleH + (8U * _scale)
        let usableW = if _deskW > (gap * 3U) {
            _deskW - (gap * 3U)
        } else {
            600U
        }
        _conW = (usableW * 62U) / 100U
        _conH = if _deskH > (_conY + gap) {
            _deskH - _conY - gap
        } else {
            300U
        }
        _inspX = _conX + _conW + gap
        _inspY = _conY
        _inspW = usableW - _conW
        _inspH = _conH
    }

    /// Handles clicks on the TopBar quick-action buttons `[Console]`, `[Files]`, and `[System]`.
    /// @param ctx Shell IPC context.
    /// @param cx Screen cursor X coordinate.
    /// @param exec Command executor.
    /// @param inspector Inspector view.
    /// @param dirtyTop Set true if TopBar needs repaint.
    /// @param dirtyCon Set true if Console needs repaint.
    /// @param dirtyInsp Set true if Inspector needs repaint.
    private func HandleTopBarClick(
        ctx ShellContext,
        cx uint32,
        exec CommandExecutor,
        inspector InspectorView,
        ref dirtyTop bool,
        ref dirtyCon bool,
        ref dirtyInsp bool
    ) void {
        let btnW = 90U * _scale
        let gap = 8U * _scale
        let sysX = if _deskW > (btnW + gap) {
            _deskW - btnW - gap
        } else {
            0U
        }
        let filesX = if sysX > (btnW + gap) {
            sysX - btnW - gap
        } else {
            0U
        }
        let conX = if filesX > (btnW + gap) {
            filesX - btnW - gap
        } else {
            0U
        }
        let themeX = if conX > (btnW + gap) {
            conX - btnW - gap
        } else {
            0U
        }

        if _deskW > (btnW * 4U + gap * 5U) && cx >= themeX && cx < themeX + btnW {
            _activeTheme = (_activeTheme + 1U) % 3U
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                _compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpSetTheme,
                0U,
                ctx.AllocReqId(),
                uint64(_activeTheme),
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
            dirtyTop = true
        } else if cx >= conX && cx < conX + btnW {
            if _consoleWinId == 0U {
                let _ = CreateConsoleWindow(ctx)
                dirtyCon = true
            }
            FocusWindow(ctx, _consoleWinId)
            dirtyTop = true
        } else if cx >= filesX && cx < filesX + btnW {
            if _inspWinId == 0U {
                let _ = CreateInspectorWindow(ctx)
            }
            inspector.ActiveTab = 0U
            inspector.Refresh(exec)
            FocusWindow(ctx, _inspWinId)
            dirtyInsp = true
            dirtyTop = true
        } else if cx >= sysX && cx < sysX + btnW {
            if _inspWinId == 0U {
                let _ = CreateInspectorWindow(ctx)
            }
            inspector.ActiveTab = 1U
            inspector.Refresh(exec)
            FocusWindow(ctx, _inspWinId)
            dirtyInsp = true
            dirtyTop = true
        }
    }

    /// Processes one packed USB HID key event (low 16 bits key code, high 16 bits modifier bitmask).
    /// @param ctx Shell IPC context.
    /// @param packedEvent Packed key event from HidOpAwaitEvents.
    /// @param tscHz Platform calibrated TSC frequency in Hz.
    /// @param exec Command executor.
    /// @param log Console output line log.
    /// @param inspector Tabbed visual inspector.
    /// @param parsed Reusable parsed command line buffer.
    /// @param cmdResult Reusable command result table.
    /// @param dirtyTop Set true when TopBar needs repaint.
    /// @param dirtyCon Set true when Console needs repaint.
    /// @param dirtyInsp Set true when Inspector needs repaint.
    private func HandleKeyEvent(
        ctx ShellContext,
        packedEvent uint32,
        tscHz uint64,
        exec CommandExecutor,
        log ConsoleLineLog,
        inspector InspectorView,
        parsed ParsedCommandLine,
        cmdResult ConsoleTable,
        ref dirtyTop bool,
        ref dirtyCon bool,
        ref dirtyInsp bool
    ) void {
        let code = packedEvent & 0xFFFFU
        let mods = packedEvent >> 16
        let ctrlHeld = (mods & InputNetworkProtocol.ModCtrl) != 0U

        if ctrlHeld && (code == 108U || code == 76U) {
            log.Clear()
            _scrollUp = 0
            dirtyCon = true
            return
        }
        if ctrlHeld && (code == 99U || code == 67U) {
            _inputLen = 0
            _caret = 0
            _histCursor = -1
            dirtyCon = true
            return
        }

        if code == 10U || code == 13U {
            var pLen int32 = 0
            TextBuf.AppendSlice(_promptTmp, ref pLen, 192, exec.CwdPath, 0, exec.CwdPathLen)
            TextBuf.AppendLiteral(_promptTmp, ref pLen, 192, " > ")
            TextBuf.AppendSlice(_promptTmp, ref pLen, 192, _inputBuf, 0, _inputLen)
            log.PushSlice(_promptTmp, 0, pLen, 0xFF7DD3FCU)

            if _inputLen > 0 {
                PushHistory(_inputBuf, _inputLen)
                let t0 = SipAbi.ReadTsc()
                exec.ExecuteLine(_inputBuf, _inputLen, parsed, cmdResult)
                let elapsedCycles = SipAbi.ReadTsc() - t0
                let elapsedUs = if tscHz >= 1000000UL {
                    elapsedCycles / (tscHz / 1000000UL)
                } else {
                    0UL
                }
                if exec.ClearRequested {
                    log.Clear()
                } else if cmdResult.Kind != ConsoleTable.KindEmpty {
                    log.AppendResult(cmdResult)
                    var fLen int32 = 0
                    TextBuf.AppendLiteral(
                        _footTmp,
                        ref fLen,
                        64,
                        if cmdResult.Kind == ConsoleTable.KindError {
                            "[err "
                        } else {
                            "[ok "
                        }
                    )
                    TextBuf.AppendU64(_footTmp, ref fLen, 64, elapsedUs)
                    TextBuf.AppendLiteral(_footTmp, ref fLen, 64, " us]")
                    log.PushSlice(
                        _footTmp,
                        0,
                        fLen,
                        if cmdResult.Kind == ConsoleTable.KindError {
                            0xFFF87171U
                        } else {
                            0xFF64748BU
                        }
                    )
                }
                if exec.OpenWindowRequest == 1U && _consoleWinId == 0U {
                    let _ = CreateConsoleWindow(ctx)
                } else if exec.OpenWindowRequest == 2U && _inspWinId == 0U {
                    let _ = CreateInspectorWindow(ctx)
                }
                inspector.Refresh(exec)
                dirtyInsp = true
                dirtyTop = true
            }
            _inputLen = 0
            _caret = 0
            _histCursor = -1
            _scrollUp = 0
            dirtyCon = true
            return
        }

        if code == 9U {
            let sLen = CommandCompleter.SuggestSuffix(_inputBuf, _inputLen, _sugTmp, 32)
            if sLen > 0 {
                var i int32 = 0
                while i < sLen && _inputLen < MaxInputLen {
                    _inputBuf[_inputLen] = _sugTmp[i]
                    _inputLen = _inputLen + 1
                    i = i + 1
                }
                _caret = _inputLen
                dirtyCon = true
            }
            return
        }

        if code == 8U || code == 127U {
            if _caret > 0 {
                var i = _caret - 1
                while i + 1 < _inputLen {
                    _inputBuf[i] = _inputBuf[i + 1]
                    i = i + 1
                }
                _inputLen = _inputLen - 1
                _caret = _caret - 1
                dirtyCon = true
            }
            return
        }

        if code == InputNetworkProtocol.KeyDelete {
            if _caret < _inputLen {
                var i = _caret
                while i + 1 < _inputLen {
                    _inputBuf[i] = _inputBuf[i + 1]
                    i = i + 1
                }
                _inputLen = _inputLen - 1
                dirtyCon = true
            }
            return
        }

        if code == InputNetworkProtocol.KeyLeft {
            if _caret > 0 {
                _caret = _caret - 1
                dirtyCon = true
            }
            return
        }
        if code == InputNetworkProtocol.KeyRight {
            if _caret < _inputLen {
                _caret = _caret + 1
                dirtyCon = true
            }
            return
        }
        if code == InputNetworkProtocol.KeyHome {
            _caret = 0
            dirtyCon = true
            return
        }
        if code == InputNetworkProtocol.KeyEnd {
            _caret = _inputLen
            dirtyCon = true
            return
        }
        if code == InputNetworkProtocol.KeyPageUp {
            let maxScroll = log.Count()
            _scrollUp = _scrollUp + 8
            if _scrollUp > maxScroll {
                _scrollUp = maxScroll
            }
            dirtyCon = true
            return
        }
        if code == InputNetworkProtocol.KeyPageDown {
            _scrollUp = if _scrollUp > 8 {
                _scrollUp - 8
            } else {
                0
            }
            dirtyCon = true
            return
        }
        if code == InputNetworkProtocol.KeyUp {
            if _histCount > 0 {
                let avail = if _histCount < MaxHistory {
                    _histCount
                } else {
                    MaxHistory
                }
                if _histCursor + 1 < avail {
                    _histCursor = _histCursor + 1
                    LoadHistoryOffset(_histCursor)
                    dirtyCon = true
                }
            }
            return
        }
        if code == InputNetworkProtocol.KeyDown {
            if _histCursor > 0 {
                _histCursor = _histCursor - 1
                LoadHistoryOffset(_histCursor)
                dirtyCon = true
            } else if _histCursor == 0 {
                _histCursor = -1
                _inputLen = 0
                _caret = 0
                dirtyCon = true
            }
            return
        }

        if code >= 32U && code <= 126U && _inputLen < MaxInputLen {
            var i = _inputLen
            while i > _caret {
                _inputBuf[i] = _inputBuf[i - 1]
                i = i - 1
            }
            _inputBuf[_caret] = uint8(code)
            _inputLen = _inputLen + 1
            _caret = _caret + 1
            dirtyCon = true
        }
    }

    /// Saves a non-empty command line into the circular command history buffer.
    /// @param buf Source ASCII command line.
    /// @param len Byte length.
    private func PushHistory(buf[]uint8, len int32) void {
        let slot = _histCount % MaxHistory
        let baseOff = slot * MaxInputLen
        var i int32 = 0
        while i < len && i < MaxInputLen {
            _histBuf[baseOff + i] = buf[i]
            i = i + 1
        }
        _histLens[slot] = i
        _histCount = _histCount + 1
    }

    /// Loads command history entry <paramref name="stepsBack"/> (0 = most recent) into <see cref="_inputBuf"/>.
    /// @param stepsBack Zero-based offset backward from the most recent command.
    private func LoadHistoryOffset(stepsBack int32) void {
        let idx = (_histCount - 1 - stepsBack) % MaxHistory
        let baseOff = idx * MaxInputLen
        let len = _histLens[idx]
        var i int32 = 0
        while i < len {
            _inputBuf[i] = _histBuf[baseOff + i]
            i = i + 1
        }
        _inputLen = len
        _caret = len
    }

    /// Renders the chromeless full-width TopBar showing live CPU, IOMMU, free RAM, volume, frame time, and quick buttons.
    /// @param exec Command executor carrying cached telemetry.
    /// @param bootInfoBase Mapped BasaltBootInfo virtual base address.
    private func RenderTopBar(exec CommandExecutor, bootInfoBase uint64) void {
        DesktopFont.FillRect(TopBarBufBase, _deskW, _topBarH, 0U, 0U, _deskW, _topBarH, 0xFF0B1120U)
        DesktopFont.FillRect(TopBarBufBase, _deskW, _topBarH, 0U, _topBarH - _scale, _deskW, _scale, 0xFF38BDF8U)

        let info = _topInfoTmp
        var iLen int32 = 0
        TextBuf.AppendLiteral(info, ref iLen, 160, "BASALT OS   CPU:")
        let cpus = if bootInfoBase != 0UL {
            uint64(SipAbi.ReadU32(bootInfoBase + 0x18UL))
        } else {
            1UL
        }
        TextBuf.AppendU64(info, ref iLen, 160, cpus)
        TextBuf.AppendLiteral(info, ref iLen, 160, "  IOMMU:")
        let iKind = if bootInfoBase != 0UL {
            SipAbi.ReadU8(bootInfoBase + 0x1DUL)
        } else {
            0U
        }
        TextBuf.AppendLiteral(
            info,
            ref iLen,
            160,
            if iKind == 1U {
                "VT-d"
            } else if iKind == 2U {
                "AMD-Vi"
            } else {
                "ON"
            }
        )
        TextBuf.AppendLiteral(info, ref iLen, 160, "  FREE:")
        TextBuf.AppendHumanBytes(info, ref iLen, 160, exec.CachedFreeFrames * 4096UL)
        TextBuf.AppendLiteral(info, ref iLen, 160, "  VOL:")
        TextBuf.AppendLiteral(
            info,
            ref iLen,
            160,
            if exec.CachedVolumeKind == 4U {
                "SATA"
            } else if exec.CachedVolumeKind == 2U {
                "USB"
            } else if exec.CachedVolumeKind == 1U {
                "NVMe"
            } else {
                "RAM"
            }
        )
        TextBuf.AppendLiteral(info, ref iLen, 160, "  FRAME:")
        TextBuf.AppendU64(info, ref iLen, 160, _lastFrameUs)
        TextBuf.AppendLiteral(info, ref iLen, 160, "us")

        let ty = 9U * _scale
        let _ = DesktopFont.DrawBuf(
            TopBarBufBase,
            _deskW,
            _topBarH,
            12U * _scale,
            ty,
            info,
            0,
            iLen,
            _scale,
            0xFFE2E8F0U,
            96
        )

        let btnW = 90U * _scale
        let btnH = 22U * _scale
        let btnY = 6U * _scale
        let gap = 8U * _scale
        if _deskW > (btnW * 3U + gap * 4U) {
            let sysX = _deskW - btnW - gap
            let filesX = sysX - btnW - gap
            let conX = filesX - btnW - gap
            if _deskW > (btnW * 4U + gap * 5U) {
                let themeX = conX - btnW - gap
                let themeLabel = if _activeTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
                    "Indigo"
                } else if _activeTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
                    "Light"
                } else {
                    "Slate"
                }
                DrawTopButton(
                    themeX,
                    btnY,
                    btnW,
                    btnH,
                    themeLabel,
                    _activeTheme != VulkanCapsuleProtocol.CompThemeSlateDark
                )
            }
            DrawTopButton(conX, btnY, btnW, btnH, "Console", _consoleWinId != 0U)
            DrawTopButton(filesX, btnY, btnW, btnH, "Files", _inspWinId != 0U)
            DrawTopButton(sysX, btnY, btnW, btnH, "System", _inspWinId != 0U)
        }
    }

    /// Draws one clickable TopBar pill button.
    /// @param x Left pixel coordinate.
    /// @param y Top pixel coordinate.
    /// @param w Button width.
    /// @param h Button height.
    /// @param label Button text literal.
    /// @param active True when corresponding window is open.
    private func DrawTopButton(x uint32, y uint32, w uint32, h uint32, label string, active bool) void {
        let bg = if active {
            0xFF1E293BU
        } else {
            0xFF131D31U
        }
        let border = if active {
            0xFF38BDF8U
        } else {
            0xFF475569U
        }
        DesktopFont.FillRect(TopBarBufBase, _deskW, _topBarH, x, y, w, h, bg)
        DesktopFont.DrawBorder(TopBarBufBase, _deskW, _topBarH, x, y, w, h, _scale, border)
        let _ = DesktopFont.DrawLiteral(
            TopBarBufBase,
            _deskW,
            _topBarH,
            x + (10U * _scale),
            y + (3U * _scale),
            label,
            _scale,
            0xFFF8FAFCU
        )
    }

    /// Renders the scrollable Console output history, live prompt, inline ghost-text suggestion, and caret.
    /// @param exec Command executor carrying current working directory path.
    /// @param log Scrollback line log.
    private func RenderConsole(exec CommandExecutor, log ConsoleLineLog) void {
        DesktopFont.FillRect(ConsoleBufBase, _conW, _conH, 0U, 0U, _conW, _conH, 0xFF0A0F1CU)

        let padX = 12U * _scale
        let lineH = 20U * _scale
        let promptH = 34U * _scale
        let promptY = if _conH > promptH {
            _conH - promptH
        } else {
            0U
        }
        let usableH = if promptY > (12U * _scale) {
            promptY - (12U * _scale)
        } else {
            lineH
        }
        let visLines = int32(usableH / lineH)
        let innerW = if _conW > (padX * 2U) {
            _conW - (padX * 2U)
        } else {
            DesktopFont.GlyphWidth * _scale
        }
        let maxCols = int32(innerW / (DesktopFont.GlyphWidth * _scale))

        let total = log.Count()
        var endLine = total - _scrollUp
        if endLine < 0 {
            endLine = 0
        }
        var startLine = endLine - visLines
        if startLine < 0 {
            startLine = 0
        }

        let oldestAbs = if log.TotalLines > ConsoleLineLog.MaxLines {
            log.TotalLines - ConsoleLineLog.MaxLines
        } else {
            0
        }
        var row int32 = 0
        var idx = startLine
        while idx < endLine && row < visLines {
            let slot = (oldestAbs + idx) % ConsoleLineLog.MaxLines
            let py = (8U * _scale) + (uint32(row) * lineH)
            let _ = DesktopFont.DrawBuf(
                ConsoleBufBase,
                _conW,
                _conH,
                padX,
                py,
                log.Chars,
                slot * ConsoleLineLog.LineCols,
                log.Lens[slot],
                _scale,
                log.Colors[slot],
                maxCols
            )
            idx = idx + 1
            row = row + 1
        }

        DesktopFont.FillRect(ConsoleBufBase, _conW, _conH, 0U, promptY, _conW, promptH, 0xFF111827U)
        DesktopFont.FillRect(ConsoleBufBase, _conW, _conH, 0U, promptY, _conW, _scale, 0xFF334155U)

        let py = promptY + (9U * _scale)
        let glyphW = DesktopFont.GlyphWidth * _scale
        let pDrawn = DesktopFont.DrawBuf(
            ConsoleBufBase,
            _conW,
            _conH,
            padX,
            py,
            exec.CwdPath,
            0,
            exec.CwdPathLen,
            _scale,
            0xFF38BDF8U,
            24
        )
        var x = padX + (uint32(pDrawn) * glyphW)
        x = DesktopFont.DrawLiteral(ConsoleBufBase, _conW, _conH, x, py, " > ", _scale, 0xFF64748BU)

        let inDrawn = DesktopFont.DrawBuf(
            ConsoleBufBase,
            _conW,
            _conH,
            x,
            py,
            _inputBuf,
            0,
            _inputLen,
            _scale,
            0xFFF8FAFCU,
            maxCols
        )
        let caretX = x + (uint32(_caret) * glyphW)
        DesktopFont.FillRect(ConsoleBufBase, _conW, _conH, caretX, py, 2U * _scale, 16U * _scale, 0xFF38BDF8U)

        let sLen = CommandCompleter.SuggestSuffix(_inputBuf, _inputLen, _sugTmp, 32)
        if sLen > 0 {
            let sugX = x + (uint32(inDrawn) * glyphW)
            let _ = DesktopFont.DrawBuf(
                ConsoleBufBase,
                _conW,
                _conH,
                sugX,
                py,
                _sugTmp,
                0,
                sLen,
                _scale,
                0xFF475569U,
                32
            )
        }
    }

    /// Creates and attaches the chromeless full-width TopBar window in UI.COMP.
    /// @param ctx Shell IPC context.
    /// @returns True when TopBar created and swapchain attached cleanly.
    private func CreateTopBarWindow(ctx ShellContext) bool {
        let title = [16]uint8{}
        var tLen int32 = 0
        TextBuf.AppendLiteral(title, ref tLen, 16, "BASALT.TOPBAR")
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        let _ = TextBuf.EncodeName16(title, 0, tLen, out n0, out n1)
        return CreateAndAttachWindow(
            ctx,
            0U,
            0U,
            _deskW,
            _topBarH,
            100U,
            VulkanCapsuleProtocol.WindowFlagChromeless,
            n0,
            n1,
            TopBarBufBase,
            out _topBarWinId,
            out _topBarVmo
        )
    }

    /// Creates and attaches the primary interactive Console window in UI.COMP.
    /// @param ctx Shell IPC context.
    /// @returns True on success.
    private func CreateConsoleWindow(ctx ShellContext) bool {
        let title = [16]uint8{}
        var tLen int32 = 0
        TextBuf.AppendLiteral(title, ref tLen, 16, "CONSOLE")
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        let _ = TextBuf.EncodeName16(title, 0, tLen, out n0, out n1)
        return CreateAndAttachWindow(
            ctx,
            _conX,
            _conY,
            _conW,
            _conH,
            2U,
            0U,
            n0,
            n1,
            ConsoleBufBase,
            out _consoleWinId,
            out _consoleVmo
        )
    }

    /// Creates and attaches the secondary System / Files Inspector window in UI.COMP.
    /// @param ctx Shell IPC context.
    /// @returns True on success.
    private func CreateInspectorWindow(ctx ShellContext) bool {
        let title = [16]uint8{}
        var tLen int32 = 0
        TextBuf.AppendLiteral(title, ref tLen, 16, "SYSTEM.FILES")
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        let _ = TextBuf.EncodeName16(title, 0, tLen, out n0, out n1)
        return CreateAndAttachWindow(
            ctx,
            _inspX,
            _inspY,
            _inspW,
            _inspH,
            1U,
            0U,
            n0,
            n1,
            InspectorBufBase,
            out _inspWinId,
            out _inspVmo
        )
    }

    /// Allocates a swapchain VMO, maps it at <paramref name="mapBase"/>, creates the window in UI.COMP, and attaches a read-only grant.
    /// @param ctx Shell IPC context.
    /// @param x Left coordinate.
    /// @param y Top coordinate.
    /// @param w Client width.
    /// @param h Client height.
    /// @param z Z-order.
    /// @param flags Window flags.
    /// @param title0 Title chunk 0.
    /// @param title1 Title chunk 1.
    /// @param mapBase Local virtual address where the swapchain is mapped RW.
    /// @param outWinId Receives assigned UI.COMP window ID.
    /// @param outVmo Receives created swapchain VMO handle.
    /// @returns True on success.
    private func CreateAndAttachWindow(
        ctx ShellContext,
        x uint32,
        y uint32,
        w uint32,
        h uint32,
        z uint32,
        flags uint32,
        title0 uint64,
        title1 uint64,
        mapBase uint64,
        out outWinId uint32,
        out outVmo uint64
    ) bool {
        outWinId = 0U
        outVmo = 0UL
        let rawBytes = uint64(w) * uint64(h) * 4UL
        let pageBytes = (rawBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        var roGrant uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsGrant | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(pageBytes, out vmo) != 0L {
            return false
        }
        if SipAbi.VmoMap(0UL, vmo, mapBase, 0UL, pageBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        if SipAbi.VmoGrant(vmo, roRights, out roGrant) != 0L {
            let _ = SipAbi.VmoUnmap(0UL, vmo, mapBase, 0UL, pageBytes)
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let stCreate = SipServiceProtocol.CallSessionBlocking(
            _compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpCreateWindow,
            flags,
            ctx.AllocReqId(),
            (uint64(y) << 32) | uint64(x),
            (uint64(h) << 32) | uint64(w),
            uint64(z),
            0UL,
            title0,
            title1,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if stCreate != SipServiceProtocol.RpcOk || r0 == 0UL {
            let _ = SipAbi.CapRevoke(roGrant, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, vmo, mapBase, 0UL, pageBytes)
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }

        if !SipServiceProtocol.SendHandleBlocking(_compEp, roGrant) {
            let _ = SipAbi.CapRevoke(roGrant, 1UL)
            let _ = SipServiceProtocol.CallSessionBlocking(
                _compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpDestroyWindow,
                0U,
                ctx.AllocReqId(),
                r0,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r1,
                out r2,
                out r3,
                out mapped
            )
            let _ = SipAbi.VmoUnmap(0UL, vmo, mapBase, 0UL, pageBytes)
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }

        let stAttach = SipServiceProtocol.CallSessionBlocking(
            _compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpAttachSwapchainVmo,
            0U,
            ctx.AllocReqId(),
            r0,
            uint64(w) * 4UL,
            pageBytes,
            0UL,
            0UL,
            0UL,
            out r1,
            out r2,
            out r3,
            out mapped
        )
        if stAttach != SipServiceProtocol.RpcOk {
            let _ = SipServiceProtocol.CallSessionBlocking(
                _compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpDestroyWindow,
                0U,
                ctx.AllocReqId(),
                r0,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r1,
                out r2,
                out r3,
                out mapped
            )
            let _ = SipAbi.VmoUnmap(0UL, vmo, mapBase, 0UL, pageBytes)
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        outWinId = uint32(r0 & 0xFFFFFFFFUL)
        outVmo = vmo
        return true
    }

    /// Requests UI.COMP to focus and raise <paramref name="winId"/>.
    /// @param ctx Shell IPC context.
    /// @param winId One-based window identifier.
    private func FocusWindow(ctx ShellContext, winId uint32) void {
        if winId == 0U {
            return
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpFocusWindow,
            0U,
            ctx.AllocReqId(),
            uint64(winId),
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
        if st == SipServiceProtocol.RpcOk {
            _focusedWinId = winId
        }
    }

    /// Routes one packed HID key event either to Shell's focused Console window or to UI.COMP for third-party app windows.
    /// @param ctx Shell IPC context.
    /// @param packedEvent Packed HID key event (low 16 bits key code, high 16 bits modifiers).
    /// @param tscHz Platform calibrated TSC frequency in Hz.
    /// @param exec Command executor.
    /// @param log Console output line log.
    /// @param inspector Tabbed visual inspector.
    /// @param parsed Reusable parsed command line buffer.
    /// @param cmdResult Reusable command result table.
    /// @param dirtyTop Set true when TopBar needs repaint.
    /// @param dirtyCon Set true when Console needs repaint.
    /// @param dirtyInsp Set true when Inspector needs repaint.
    private func DispatchKeyEvent(
        ctx ShellContext,
        packedEvent uint32,
        tscHz uint64,
        exec CommandExecutor,
        log ConsoleLineLog,
        inspector InspectorView,
        parsed ParsedCommandLine,
        cmdResult ConsoleTable,
        ref dirtyTop bool,
        ref dirtyCon bool,
        ref dirtyInsp bool
    ) void {
        if _consoleWinId != 0U && (_focusedWinId == _consoleWinId || _focusedWinId == 0U) {
            HandleKeyEvent(
                ctx,
                packedEvent,
                tscHz,
                exec,
                log,
                inspector,
                parsed,
                cmdResult,
                ref dirtyTop,
                ref dirtyCon,
                ref dirtyInsp
            )
            return
        }
        let code = packedEvent & 0xFFFFU
        let unicodeChar = if code >= 32U && code <= 126U {
            code
        } else {
            0U
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            _compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpKeyInput,
            0U,
            ctx.AllocReqId(),
            uint64(packedEvent),
            uint64(unicodeChar),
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

    /// Drains queued UI.COMP lifecycle events so dragged Console or Inspector coordinates stay synchronized for click hit-testing.
    /// @param ctx Shell IPC context.
    private func SyncWindowPositionsFromEvents(ctx ShellContext) void {
        var count int32 = 0
        while count < 32 {
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let st = SipServiceProtocol.CallSessionBlocking(
                _compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpPollEvent,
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
            )
            if st != SipServiceProtocol.RpcOk {
                break
            }
            let evKind = uint32(r0 & 0xFFFFFFFFUL)
            if evKind == VulkanCapsuleProtocol.CompEventNone {
                break
            }
            let evWin = uint32(r0 >> 32)
            if evKind == VulkanCapsuleProtocol.CompEventMoved {
                let nx = uint32(r1 & 0xFFFFFFFFUL)
                let ny = uint32(r1 >> 32)
                if evWin == _consoleWinId {
                    _conX = nx
                    _conY = ny
                } else if evWin == _inspWinId {
                    _inspX = nx
                    _inspY = ny
                }
            }
            count = count + 1
        }
    }

    /// Destroys a Shell-owned window in UI.COMP and unmaps plus revokes its swapchain VMO cleanly.
    /// @param ctx Shell IPC context.
    /// @param winId Window identifier reference cleared on teardown.
    /// @param vmo Swapchain VMO handle reference cleared on teardown.
    /// @param mapBase Mapped local virtual base address of the swapchain VMO.
    /// @param w Window width in pixels.
    /// @param h Window height in pixels.
    private func DestroyLocalWindow(
        ctx ShellContext,
        ref winId uint32,
        ref vmo uint64,
        mapBase uint64,
        w uint32,
        h uint32
    ) void {
        if winId != 0U {
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                _compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpDestroyWindow,
                0U,
                ctx.AllocReqId(),
                uint64(winId),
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
            if _focusedWinId == winId {
                _focusedWinId = 0U
            }
            winId = 0U
        }
        if vmo != 0UL {
            let pageBytes = ((uint64(w) * uint64(h) * 4UL) + 4095UL) & 0xFFFFFFFFFFFFF000UL
            let _ = SipAbi.VmoUnmap(0UL, vmo, mapBase, 0UL, pageBytes)
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            vmo = 0UL
        }
    }

    /// Closes the current HID.IN session endpoint and unmaps its 4 KB session ring VMO.
    private func CloseHidSession() void {
        if _hidEp != 0UL {
            let _ = SipAbi.CapRevoke(_hidEp, 0UL)
            _hidEp = 0UL
        }
        if _hidRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _hidRingVmo, HidRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_hidRingVmo, 1UL)
            _hidRingVmo = 0UL
        }
    }

    /// Presents a specific dirty window surface via CompOpPresentWindow so updated swapchain pixels are always composited.
    /// @param ctx Shell IPC context.
    /// @param winId One-based window identifier whose surface was updated.
    /// @param tscHz Platform calibrated TSC frequency in Hz.
    private func PresentWindow(ctx ShellContext, winId uint32, tscHz uint64) void {
        if winId == 0U {
            return
        }
        SipAbi.MemoryFence()
        let t0 = SipAbi.ReadTsc()
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            _compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpPresentWindow,
            VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash,
            ctx.AllocReqId(),
            uint64(winId),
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
        let dt = SipAbi.ReadTsc() - t0
        if tscHz >= 1000000UL {
            _lastFrameUs = dt / (tscHz / 1000000UL)
        }
    }

    /// Presents all dirty compositor regions to the active display scanout and records frame latency in microseconds.
    /// @param ctx Shell IPC context.
    /// @param tscHz Platform calibrated TSC frequency in Hz.
    private func PresentDesktop(ctx ShellContext, tscHz uint64) void {
        SipAbi.MemoryFence()
        let t0 = SipAbi.ReadTsc()
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            _compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpPresentDesktop,
            VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash,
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
        )
        let dt = SipAbi.ReadTsc() - t0
        if tscHz >= 1000000UL {
            _lastFrameUs = dt / (tscHz / 1000000UL)
        }
    }
}
