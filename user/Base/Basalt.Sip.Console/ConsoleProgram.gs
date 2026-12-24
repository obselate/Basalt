package Basalt.Sip.Console

import Basalt.ConsoleCore
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# Shippable Base text console rendering directly to UEFI GOP (when present) or running headlessly without a window compositor.
public shared class ConsoleProgram {
    /// Virtual base address for the 4 KB Supervisor directory ring.
    private const DirRingBase uint64 = 0x0000008004000000UL

    /// Virtual base address for the 4 KB console handoff result VMO.
    private const ResultBase uint64 = 0x0000008004010000UL

    /// Byte offset inside <see cref="ResultBase"/> carrying Supervisor's live graphical display GOP-ownership flag (`1`=yielded, `0`=console owns GOP).
    private const ResultOffGopYielded uint64 = 0x1B0UL

    /// Virtual base address for the client-owned 4 KB FS.ROOT session ring.
    private const FsRingBase uint64 = 0x0000008004020000UL

    /// Virtual base address for the optional client-owned 4 KB HID.IN session ring.
    private const HidRingBase uint64 = 0x0000008004030000UL

    /// Virtual base address for temporary VMO scratch mappings.
    private const ScratchBase uint64 = 0x0000008004100000UL

    /// Virtual base address for the read-only 8 KB BasaltBootInfo handoff VMO.
    private const BootInfoMapBase uint64 = 0x0000008010000000UL

    /// Virtual base address for the mapped UEFI GOP framebuffer VMO when present.
    private const GopFbBase uint64 = 0x0000008020000000UL

    /// Virtual base address for the cacheable RAM shadow framebuffer VMO when GOP is active.
    private const ShadowFbBase uint64 = 0x0000008030000000UL

    /// Maximum ASCII characters editable on one multi-line wrapping console prompt.
    private const MaxInputLen int32 = 512

    /// Maximum stored previous command lines in history.
    private const MaxHistory int32 = 32

    /// True when a valid UEFI GOP framebuffer is mapped for direct text output.
    private var _hasGop bool = false

    /// Active GOP width in pixels.
    private var _fbW uint32 = 0U

    /// Active GOP height in pixels.
    private var _fbH uint32 = 0U

    /// Active GOP pixels per scanline.
    private var _fbStride uint32 = 0U

    /// Active GOP pixel format (0 = RGBX, 1 = BGRX).
    private var _fbFormat uint32 = 1U

    /// Active integer HiDPI scale factor (1 or 2).
    private var _scale uint32 = 1U

    /// Current console input line ASCII bytes (up to 512 chars across wrapped prompt lines).
    private var _inputBuf[]uint8 = [512]uint8{}

    /// Current valid byte length of <see cref="_inputBuf"/>.
    private var _inputLen int32 = 0

    /// Current insertion caret index inside <see cref="_inputBuf"/>.
    private var _caret int32 = 0

    /// Stored command history ring (MaxHistory * MaxInputLen bytes).
    private var _histBuf[]uint8 = [16384]uint8{}

    /// Valid lengths per command history slot.
    private var _histLens[]int32 = [32]int32{}

    /// Total commands pushed into history.
    private var _histCount int32 = 0

    /// Active history navigation cursor (-1 = live edit line).
    private var _histCursor int32 = -1

    /// Scrollback offset in lines upward from the bottom of the console log.
    private var _scrollUp int32 = 0

    /// Reusable scratch buffer for echoed console prompt lines.
    private var _promptTmp[]uint8 = [640]uint8{}

    /// Reusable scratch buffer for command duration footer badges.
    private var _footTmp[]uint8 = [64]uint8{}

    /// Reusable scratch buffer for inline Tab completion suffixes.
    private var _sugTmp[]uint8 = [32]uint8{}

    /// Reusable scratch buffer for header status formatting.
    private var _hdrTmp[]uint8 = [160]uint8{}

    /// Reusable VT100/ANSI escape decoder for headless and fallback UART serial console input.
    private var _uartDecoder UartAnsiDecoder = UartAnsiDecoder()

    /// Interactive built-in file pager (`file view`) and text editor (`file edit`) controller.
    private var _editor ConsolePagerEditor = ConsolePagerEditor()

    /// True once serial UART input has been observed so console output and prompt lines echo back over UART.
    private var _uartEchoActive bool = false

    /// Count of console log lines already echoed to the serial UART stream.
    private var _uartEmittedLines int32 = 0

    /// Reusable 640-byte serial echo scratch buffer.
    private var _uartTxBuf[]uint8 = [640]uint8{}

    /// Primary SIP entry point invoked by SipStart with the Supervisor bootstrap channel handle in slot 0.
    /// @param childBootEp Packed bootstrap channel endpoint handle connected to Supervisor.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(childBootEp uint64, reserved uint64) void {
        let _ = reserved
        var dirEp uint64 = 0UL
        var dirRingVmo uint64 = 0UL
        var resVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(childBootEp, out dirEp) || !SipServiceProtocol.RecvHandleBlocking(
            childBootEp,
            out dirRingVmo
        ) ||
            !SipServiceProtocol.RecvHandleBlocking(childBootEp, out resVmo) {
            return
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(0UL, resVmo, ResultBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            CleanupEarly(dirEp, dirRingVmo, resVmo)
            return
        }

        let gopByteLen = SipAbi.ReadU64(ResultBase + 0x60UL)
        let gopDims = SipAbi.ReadU64(ResultBase + 0x68UL)
        let gopFmtStride = SipAbi.ReadU64(ResultBase + 0x70UL)
        let tscHz = SipAbi.ReadU64(ResultBase + 0x78UL)
        let bootInfoBytes = SipAbi.ReadU64(ResultBase + 0x1A8UL)
        let gopWidth = uint32(gopDims & 0xFFFFFFFFUL)
        let gopHeight = uint32(gopDims >> 32)
        let gopStride = uint32(gopFmtStride & 0xFFFFFFFFUL)
        let gopFormat = uint32(gopFmtStride >> 32)

        var gopRwVmo uint64 = 0UL
        if gopByteLen > 0UL {
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out gopRwVmo)
        }
        var bootInfoRoVmo uint64 = 0UL
        if bootInfoBytes > 0UL {
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out bootInfoRoVmo)
        }

        var bootInfoBase uint64 = 0UL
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

        var fsEp uint64 = 0UL
        var fsRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            dirEp,
            DirRingBase,
            SipServiceProtocol.ServiceTagFsRoot,
            FsRingBase,
            1UL,
            out fsEp,
            out fsRingVmo
        ) {
            SipAbi.WriteU64(ResultBase + 0x00UL, 0xDEAD4101UL)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(childBootEp)
            CleanupEarly(dirEp, dirRingVmo, resVmo)
            return
        }

        let ctx = ShellContext(dirEp, DirRingBase, fsEp, FsRingBase, ScratchBase)
        ctx.NextReqId = 2UL

        var hidEp uint64 = 0UL
        var hidRingVmo uint64 = 0UL
        let _ = ShellServiceConnector.ConnectService(
            dirEp,
            DirRingBase,
            InputNetworkProtocol.ServiceTagHidIn,
            HidRingBase,
            ctx.AllocReqId(),
            out hidEp,
            out hidRingVmo
        )

        var shadowVmo uint64 = 0UL
        if gopRwVmo != 0UL &&
            gopWidth >= 320U &&
            gopHeight >= 200U &&
            gopStride >= gopWidth &&
            gopByteLen >= uint64(gopHeight) * uint64(gopStride) * 4UL {
            let gopMapBytes = (gopByteLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
            let shadowBytes = ((uint64(gopWidth) * uint64(gopHeight) * 4UL) + 4095UL) & 0xFFFFFFFFFFFFF000UL
            if SipAbi.VmoMap(0UL, gopRwVmo, GopFbBase, 0UL, gopMapBytes, SipAbi.ProtReadWrite, out mapped) == 0L &&
                SipAbi.VmoCreate(shadowBytes, out shadowVmo) == 0L && SipAbi.VmoMap(
                0UL,
                shadowVmo,
                ShadowFbBase,
                0UL,
                shadowBytes,
                SipAbi.ProtReadWrite,
                out mapped
            ) == 0L {
                _hasGop = true
                _fbW = gopWidth
                _fbH = gopHeight
                _fbStride = gopStride
                _fbFormat = gopFormat
                _scale = if gopWidth >= 1920U {
                    2U
                } else {
                    1U
                }
            }
        }

        let exec = CommandExecutor(ctx, bootInfoBase, tscHz)
        exec.SeedDefaultVolumeIfEmpty()
        exec.SetHidSession(hidEp, HidRingBase)

        let log = ConsoleLineLog()
        let parsed = ParsedCommandLine()
        let cmdResult = ConsoleTable()

        log.PushLiteral("Basalt OS Base Console (type 'system status' or 'pkg list')", 0xFF94A3B8U)
        let iommuDisabled = bootInfoBase == 0UL || SipAbi.ReadU8(bootInfoBase + 0x1CUL) == 0U
        if iommuDisabled {
            log.PushLiteral(
                "Notice: IOMMU disabled (RAMDisk mode, enable VT-d, AMD-Vi, or SMMUv3 for PCIe I/O)",
                0xFFFBBF24U
            )
        }

        if bootInfoBase != 0UL {
            let bFlags = SipAbi.ReadU8(bootInfoBase + 0x1FUL)
            if (bFlags & 0x40U) != 0U && (bFlags & 0x20U) == 0U && !exec.IsHeldUnrecognizedVolume {
                var confirmMsg = ""
                if InstallCommandHandler.TryConfirmPendingTrialBoot(exec, out confirmMsg) {
                    log.PushLiteral(confirmMsg, 0xFF34D399U)
                } else {
                    log.PushLiteral(confirmMsg, 0xFFF87171U)
                }
            }
        }

        let preHintLines = log.TotalLines
        var hasNoticeLine = false
        if exec.IsHeldUnrecognizedVolume {
            let heldNotice1 = if exec.HeldDiskKind == 4U {
                "Notice: the BasaltFS partition on the SATA disk was not recognized and was left unchanged."
            } else if exec.HeldDiskKind == 2U {
                "Notice: the BasaltFS partition on the USB disk was not recognized and was left unchanged."
            } else {
                "Notice: the BasaltFS partition on the NVMe disk was not recognized and was left unchanged."
            }
            log.PushLiteral(heldNotice1, 0xFFFBBF24U)
            log.PushLiteral(
                "Files are in temporary storage and disappear at shutdown. To erase that partition and start fresh, run 'volume format confirm:yes'",
                0xFFFBBF24U
            )
            hasNoticeLine = true
        } else if !iommuDisabled {
            var blankHint = ""
            if InstallCommandHandler.TryDetectBlankInstallTarget(exec, out blankHint) {
                log.PushLiteral(blankHint, 0xFF38BDF8U)
                hasNoticeLine = true
            }
        }

        _uartEmittedLines = if iommuDisabled {
            1
        } else if hasNoticeLine {
            preHintLines
        } else {
            log.TotalLines
        }

        var prevGopYielded = IsGopYielded()
        if _hasGop && !prevGopYielded {
            RenderAndBlit(exec, log)
        }

        SipAbi.WriteU64(ResultBase + 0x00UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(childBootEp)

        let pollTicks = if tscHz >= 1000UL {
            tscHz / 100UL
        } else {
            20000000UL
        }
        var probeCounter uint32 = 0U

        while true {
            var dirty = false
            let gopYielded = IsGopYielded()
            if prevGopYielded && !gopYielded {
                dirty = true
            }
            prevGopYielded = gopYielded
            let uartGot = PollUartSerialInput(ctx, tscHz, exec, log, parsed, cmdResult, ref dirty)

            if hidEp == 0UL {
                probeCounter = probeCounter + 1U
                if probeCounter >= 50U {
                    probeCounter = 0U
                    if ShellServiceConnector.ConnectService(
                        dirEp,
                        DirRingBase,
                        InputNetworkProtocol.ServiceTagHidIn,
                        HidRingBase,
                        ctx.AllocReqId(),
                        out hidEp,
                        out hidRingVmo
                    ) {
                        exec.SetHidSession(hidEp, HidRingBase)
                    }
                }
                if dirty {
                    if _hasGop && !gopYielded {
                        RenderAndBlit(exec, log)
                    }
                    if _uartEchoActive {
                        FlushUartLogAndPrompt(ctx, exec, log)
                    }
                }
                if !uartGot {
                    var wIdx uint64 = 0UL
                    let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, pollTicks, out wIdx)
                }
                continue
            }

            var e0 uint64 = 0UL
            var e1 uint64 = 0UL
            var e2 uint64 = 0UL
            var e3 uint64 = 0UL
            let hSt = SipServiceProtocol.CallSessionBlocking(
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
                out e0,
                out e1,
                out e2,
                out e3
            )
            var hidGot = false
            if hSt == SipServiceProtocol.RpcOk {
                let ev0 = uint32(e0 & 0xFFFFFFFFUL)
                let ev1 = uint32(e0 >> 32)
                if ev0 != 0U {
                    hidGot = true
                    HandleKeyEvent(ev0, tscHz, exec, log, parsed, cmdResult, ref dirty)
                }
                if ev1 != 0U {
                    hidGot = true
                    HandleKeyEvent(ev1, tscHz, exec, log, parsed, cmdResult, ref dirty)
                }
            }
            if dirty {
                if _hasGop && !gopYielded {
                    RenderAndBlit(exec, log)
                }
                if _uartEchoActive {
                    FlushUartLogAndPrompt(ctx, exec, log)
                }
            }
            if !uartGot && !hidGot {
                var wIdx uint64 = 0UL
                let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, pollTicks, out wIdx)
            }
        }
    }

    /// Returns true when Supervisor reports that an active graphical display stack owns the UEFI GOP framebuffer.
    /// @returns True while Base Console must yield UEFI GOP rendering to the active display stack.
    private func IsGopYielded() bool {
        SipAbi.MemoryFence()
        return SipAbi.ReadU64(ResultBase + ResultOffGopYielded) != 0UL
    }

    /// Drains non-blocking serial UART RX bytes through Supervisor's privileged `DirOpConsoleSerialIo` RPC and dispatches decoded VT100/ANSI key events.
    /// @param ctx Active shell IPC context.
    /// @param tscHz Platform calibrated TSC frequency in Hz.
    /// @param exec Active command executor.
    /// @param log Console output line log.
    /// @param parsed Reusable parsed command line buffer.
    /// @param cmdResult Reusable command output table.
    /// @param dirty Set true when console display or UART echo requires refresh.
    /// @returns True when at least one UART byte was received.
    private func PollUartSerialInput(
        ctx ShellContext,
        tscHz uint64,
        exec CommandExecutor,
        log ConsoleLineLog,
        parsed ParsedCommandLine,
        cmdResult ConsoleTable,
        ref dirty bool
    ) bool {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            SipServiceProtocol.DirOpConsoleSerialIo,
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
        if st != SipServiceProtocol.RpcOk || r0 == 0UL {
            return false
        }
        _uartEchoActive = true
        let count = if r0 > 24UL {
            24UL
        } else {
            r0
        }
        var i uint64 = 0UL
        while i < count {
            let word = if i < 8UL {
                r1
            } else if i < 16UL {
                r2
            } else {
                r3
            }
            let shift = int32((i & 7UL) * 8UL)
            let b = uint8((word >> shift) & 0xFFUL)
            let ev = _uartDecoder.FeedByte(b)
            if ev != 0U {
                HandleKeyEvent(ev, tscHz, exec, log, parsed, cmdResult, ref dirty)
            }
            i = i + 1UL
        }
        return true
    }

    /// Emits newly appended console log lines and the current prompt line over UART when serial console echo is active.
    /// @param ctx Active shell IPC context.
    /// @param exec Active command executor.
    /// @param log Console output line log.
    private func FlushUartLogAndPrompt(ctx ShellContext, exec CommandExecutor, log ConsoleLineLog) void {
        if log.TotalLines < _uartEmittedLines {
            _uartEmittedLines = 0
        }
        if log.TotalLines - _uartEmittedLines > ConsoleLineLog.MaxLines {
            _uartEmittedLines = log.TotalLines - ConsoleLineLog.MaxLines
        }
        while _uartEmittedLines < log.TotalLines {
            let slot = _uartEmittedLines % ConsoleLineLog.MaxLines
            let lineLen = log.Lens[slot]
            var txLen int32 = 0
            TextBuf.AppendSlice(_uartTxBuf, ref txLen, 250, log.Chars, slot * ConsoleLineLog.LineCols, lineLen)
            TextBuf.AppendByte(_uartTxBuf, ref txLen, 256, 13U)
            TextBuf.AppendByte(_uartTxBuf, ref txLen, 256, 10U)
            SendUartTxSlice(ctx, _uartTxBuf, txLen)
            _uartEmittedLines = _uartEmittedLines + 1
        }
        if _editor.IsOpen {
            let stLen = _editor.FormatUartStatusLine(_uartTxBuf, 640)
            SendUartTxSlice(ctx, _uartTxBuf, stLen)
            return
        }
        var pLen int32 = 0
        TextBuf.AppendByte(_uartTxBuf, ref pLen, 640, 13U)
        AppendPromptPrefix(exec, _uartTxBuf, ref pLen, 640)
        TextBuf.AppendSlice(_uartTxBuf, ref pLen, 640, _inputBuf, 0, _inputLen)
        TextBuf.AppendByte(_uartTxBuf, ref pLen, 640, 27U)
        TextBuf.AppendLiteral(_uartTxBuf, ref pLen, 640, "[K")
        SendUartTxSlice(ctx, _uartTxBuf, pLen)
    }

    /// Transmits ASCII bytes in up-to-256-byte chunks over Supervisor's privileged `DirOpConsoleSerialIo` channel.
    /// @param ctx Active shell IPC context.
    /// @param buf Source ASCII buffer.
    /// @param len Valid byte count to transmit.
    private func SendUartTxSlice(ctx ShellContext, buf[]uint8, len int32) void {
        if len <= 0 {
            return
        }
        var off int32 = 0
        while off < len {
            let rem = len - off
            let sendLen = if rem > 256 {
                256
            } else {
                rem
            }
            var i int32 = 0
            while i < sendLen {
                SipAbi.WriteU8(ctx.DirRingVaddr + SipServiceProtocol.RingPathOffset + uint64(i), buf[off + i])
                i = i + 1
            }
            SipAbi.MemoryFence()
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                ctx.DirEp,
                ctx.DirRingVaddr,
                SipServiceProtocol.DirOpConsoleSerialIo,
                0U,
                ctx.AllocReqId(),
                uint64(sendLen),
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
            off = off + sendLen
        }
    }

    /// Appends the formatted `<user>:<cwd> > ` or `<cwd> > ` console prompt prefix into <paramref name="dst"/>.
    /// @param exec Active command executor.
    /// @param dst Destination ASCII buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    private func AppendPromptPrefix(exec CommandExecutor, dst[]uint8, ref len int32, cap int32) void {
        if !TextBuf.EqualsIgnoreCase(exec.CurrentUser, 0, exec.CurrentUserLen, "default") && exec.CurrentUserLen > 0 {
            TextBuf.AppendSlice(dst, ref len, cap, exec.CurrentUser, 0, exec.CurrentUserLen)
            TextBuf.AppendByte(dst, ref len, cap, 58U)
        }
        TextBuf.AppendSlice(dst, ref len, cap, exec.CwdPath, 0, exec.CwdPathLen)
        TextBuf.AppendLiteral(dst, ref len, cap, " > ")
    }

    /// Processes one packed USB HID key event (low 16 bits key code, high 16 bits modifier bitmask).
    /// @param packedEvent Packed key event from HidOpAwaitEvents.
    /// @param tscHz Platform calibrated TSC frequency in Hz.
    /// @param exec Active command executor.
    /// @param log Console output line log.
    /// @param parsed Reusable parsed command line buffer.
    /// @param cmdResult Reusable command output table.
    /// @param dirty Set true when the console screen needs repaint.
    private func HandleKeyEvent(
        packedEvent uint32,
        tscHz uint64,
        exec CommandExecutor,
        log ConsoleLineLog,
        parsed ParsedCommandLine,
        cmdResult ConsoleTable,
        ref dirty bool
    ) void {
        if InputNetworkProtocol.IsHidKeyRelease(packedEvent) {
            return
        }
        let preCode = packedEvent & 0xFFFFU
        if preCode == InputNetworkProtocol.KeySuper || preCode == InputNetworkProtocol.KeyAlt {
            return
        }
        if _editor.IsOpen {
            if !_editor.HandleKeyEvent(packedEvent, exec, ref dirty) {
                if _editor.StatusLen > 0 {
                    log.PushSlice(_editor.StatusMsg, 0, _editor.StatusLen, 0xFF94A3B8U)
                }
                _scrollUp = 0
                dirty = true
            }
            return
        }

        let code = packedEvent & 0xFFFFU
        let mods = packedEvent >> 16
        let ctrlHeld = (mods & InputNetworkProtocol.ModCtrl) != 0U

        if ctrlHeld && (code == 108U || code == 76U) {
            log.Clear()
            _scrollUp = 0
            dirty = true
            return
        }
        if ctrlHeld && (code == 99U || code == 67U) {
            _inputLen = 0
            _caret = 0
            _histCursor = -1
            _scrollUp = 0
            dirty = true
            return
        }

        if code == 10U || code == 13U {
            var pLen int32 = 0
            AppendPromptPrefix(exec, _promptTmp, ref pLen, 640)
            TextBuf.AppendSlice(_promptTmp, ref pLen, 640, _inputBuf, 0, _inputLen)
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
                } else if exec.InteractiveMode != ConsolePagerEditor.ModeNone {
                    if !_editor.Open(exec, exec.InteractiveMode, exec.InteractivePath, exec.InteractivePathLen) {
                        log.PushLiteral("Failed to open interactive pager/editor for target file", 0xFFF87171U)
                    }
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
            }
            _inputLen = 0
            _caret = 0
            _histCursor = -1
            _scrollUp = 0
            dirty = true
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
                _scrollUp = 0
                dirty = true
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
                _scrollUp = 0
                dirty = true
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
                _scrollUp = 0
                dirty = true
            }
            return
        }

        if code == InputNetworkProtocol.KeyLeft {
            if _caret > 0 {
                _caret = _caret - 1
                _scrollUp = 0
                dirty = true
            }
            return
        }
        if code == InputNetworkProtocol.KeyRight {
            if _caret < _inputLen {
                _caret = _caret + 1
                _scrollUp = 0
                dirty = true
            }
            return
        }
        if code == InputNetworkProtocol.KeyHome {
            _caret = 0
            _scrollUp = 0
            dirty = true
            return
        }
        if code == InputNetworkProtocol.KeyEnd {
            _caret = _inputLen
            _scrollUp = 0
            dirty = true
            return
        }
        if code == InputNetworkProtocol.KeyPageUp {
            let maxScroll = log.Count()
            _scrollUp = _scrollUp + 8
            if _scrollUp > maxScroll {
                _scrollUp = maxScroll
            }
            dirty = true
            return
        }
        if code == InputNetworkProtocol.KeyPageDown {
            _scrollUp = if _scrollUp > 8 {
                _scrollUp - 8
            } else {
                0
            }
            dirty = true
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
                    _scrollUp = 0
                    dirty = true
                }
            }
            return
        }
        if code == InputNetworkProtocol.KeyDown {
            if _histCursor > 0 {
                _histCursor = _histCursor - 1
                LoadHistoryOffset(_histCursor)
                _scrollUp = 0
                dirty = true
            } else if _histCursor == 0 {
                _histCursor = -1
                _inputLen = 0
                _caret = 0
                _scrollUp = 0
                dirty = true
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
            _histCursor = -1
            _scrollUp = 0
            dirty = true
        }
    }

    /// Pushes one executed command line into the ring history buffer.
    /// @param line Source ASCII line buffer.
    /// @param len Valid byte length.
    private func PushHistory(line[]uint8, len int32) void {
        let slot = _histCount % MaxHistory
        let baseOff = slot * MaxInputLen
        let cLen = if len > MaxInputLen {
            MaxInputLen
        } else {
            len
        }
        var i int32 = 0
        while i < cLen {
            _histBuf[baseOff + i] = line[i]
            i = i + 1
        }
        _histLens[slot] = cLen
        _histCount = _histCount + 1
    }

    /// Loads command history at offset <paramref name="backOffset"/> (0 = most recent) into the active edit line.
    /// @param backOffset Zero-based reverse history offset.
    private func LoadHistoryOffset(backOffset int32) void {
        let absIdx = _histCount - 1 - backOffset
        if absIdx < 0 {
            return
        }
        let slot = absIdx % MaxHistory
        let baseOff = slot * MaxInputLen
        let cLen = _histLens[slot]
        var i int32 = 0
        while i < cLen {
            _inputBuf[i] = _histBuf[baseOff + i]
            i = i + 1
        }
        _inputLen = cLen
        _caret = cLen
    }

    /// Renders the minimal `BASALT` header, scrollable log, and inline prompt immediately following output into the shadow VMO and blits to the UEFI GOP framebuffer.
    /// @param exec Active command executor supplying cwd and prompt identity.
    /// @param log Console output line log.
    private func RenderAndBlit(exec CommandExecutor, log ConsoleLineLog) void {
        if _editor.IsOpen {
            _editor.RenderGop(ShadowFbBase, _fbW, _fbH, _scale)
            BlitShadowToGop()
            return
        }

        let headerH = 28U * _scale
        let padX = 12U * _scale
        let lineH = 20U * _scale
        let glyphW = DesktopFont.GlyphWidth * _scale
        let maxCols = int32((_fbW - (padX * 2U)) / glyphW)
        let safeCols = if maxCols > 16 {
            maxCols
        } else {
            16
        }

        DesktopFont.FillRect(ShadowFbBase, _fbW, _fbH, 0U, 0U, _fbW, _fbH, 0xFF090F1AU)
        DesktopFont.FillRect(ShadowFbBase, _fbW, _fbH, 0U, 0U, _fbW, headerH, 0xFF0B1120U)
        DesktopFont.FillRect(ShadowFbBase, _fbW, _fbH, 0U, headerH - _scale, _fbW, _scale, 0xFF334155U)

        var hLen int32 = 0
        TextBuf.AppendLiteral(_hdrTmp, ref hLen, 160, "BASALT")
        let _ = DesktopFont.DrawBuf(
            ShadowFbBase,
            _fbW,
            _fbH,
            padX,
            6U * _scale,
            _hdrTmp,
            0,
            hLen,
            _scale,
            0xFF38BDF8U,
            safeCols
        )

        let bodyTop = headerH + (8U * _scale)
        let bodyH = if _fbH > bodyTop + (8U * _scale) {
            _fbH - bodyTop - (8U * _scale)
        } else {
            lineH
        }
        var visLines = int32(bodyH / lineH)
        if visLines < 1 {
            visLines = 1
        }

        var prefixLen int32 = 0
        AppendPromptPrefix(exec, _promptTmp, ref prefixLen, 640)
        let sLen = CommandCompleter.SuggestSuffix(_inputBuf, _inputLen, _sugTmp, 32)
        let totalPromptChars = prefixLen + _inputLen + sLen + 1
        var promptRows = (totalPromptChars + safeCols - 1) / safeCols
        if promptRows < 1 {
            promptRows = 1
        }
        if promptRows > 4 {
            promptRows = 4
        }

        let total = log.Count()
        let oldestAbs = if log.TotalLines > ConsoleLineLog.MaxLines {
            log.TotalLines - ConsoleLineLog.MaxLines
        } else {
            0
        }

        var endLine = total - _scrollUp
        if endLine < 0 {
            endLine = 0
        }
        let maxLogRows = if _scrollUp == 0 {
            if visLines > promptRows {
                visLines - promptRows
            } else {
                0
            }
        } else {
            visLines
        }
        var startLine = endLine - maxLogRows
        if startLine < 0 {
            startLine = 0
        }

        var row int32 = 0
        var idx = startLine
        while idx < endLine && row < maxLogRows {
            let slot = (oldestAbs + idx) % ConsoleLineLog.MaxLines
            let py = bodyTop + (uint32(row) * lineH)
            let _ = DesktopFont.DrawBuf(
                ShadowFbBase,
                _fbW,
                _fbH,
                padX,
                py,
                log.Chars,
                slot * ConsoleLineLog.LineCols,
                log.Lens[slot],
                _scale,
                log.Colors[slot],
                safeCols
            )
            idx = idx + 1
            row = row + 1
        }

        if _scrollUp > 0 {
            BlitShadowToGop()
            return
        }

        var fullLen = prefixLen
        TextBuf.AppendSlice(_promptTmp, ref fullLen, 640, _inputBuf, 0, _inputLen)
        let inputEndPos = fullLen
        TextBuf.AppendSlice(_promptTmp, ref fullLen, 640, _sugTmp, 0, sLen)

        let promptBaseY = bodyTop + (uint32(row) * lineH)
        var pRow int32 = 0
        while pRow < promptRows {
            let rowStart = pRow * safeCols
            if rowStart >= fullLen {
                break
            }
            var rowEnd = rowStart + safeCols
            if rowEnd > fullLen {
                rowEnd = fullLen
            }
            let py = promptBaseY + (uint32(pRow) * lineH)
            var col = rowStart
            while col < rowEnd {
                var segEnd = rowEnd
                var segColor uint32 = 0xFFF8FAFCU
                if col < prefixLen {
                    if segEnd > prefixLen {
                        segEnd = prefixLen
                    }
                    segColor = 0xFF38BDF8U
                } else if col < inputEndPos {
                    if segEnd > inputEndPos {
                        segEnd = inputEndPos
                    }
                    segColor = 0xFFF8FAFCU
                } else {
                    segColor = 0xFF475569U
                }
                let segX = padX + (uint32(col - rowStart) * glyphW)
                let _ = DesktopFont.DrawBuf(
                    ShadowFbBase,
                    _fbW,
                    _fbH,
                    segX,
                    py,
                    _promptTmp,
                    col,
                    segEnd - col,
                    _scale,
                    segColor,
                    segEnd - col
                )
                col = segEnd
            }
            pRow = pRow + 1
        }

        let absCaret = prefixLen + _caret
        var caretRow = absCaret / safeCols
        var caretCol = absCaret % safeCols
        if caretRow >= promptRows {
            caretRow = promptRows - 1
            caretCol = safeCols - 1
        }
        let caretX = padX + (uint32(caretCol) * glyphW)
        let caretY = promptBaseY + (uint32(caretRow) * lineH)
        DesktopFont.FillRect(ShadowFbBase, _fbW, _fbH, caretX, caretY, 2U * _scale, 16U * _scale, 0xFF38BDF8U)

        BlitShadowToGop()
    }

    /// Blits the cacheable BGRA8888 shadow buffer into the UEFI GOP scanout framebuffer honoring stride and pixel format.
    private func BlitShadowToGop() void {
        let srcStride = uint64(_fbW) * 4UL
        let dstStride = uint64(_fbStride) * 4UL
        var y uint32 = 0U
        while y < _fbH {
            let srcRow = ShadowFbBase + (uint64(y) * srcStride)
            let dstRow = GopFbBase + (uint64(y) * dstStride)
            if _fbFormat == 1U {
                SipAbi.MemCopy(dstRow, srcRow, srcStride)
            } else {
                var x uint32 = 0U
                while x < _fbW {
                    let bgra = SipAbi.ReadU32(srcRow + (uint64(x) * 4UL))
                    let rgba = (bgra & 0xFF00FF00U) | ((bgra & 0x000000FFU) << 16) | ((bgra >> 16) & 0x000000FFU)
                    SipAbi.WriteU32(dstRow + (uint64(x) * 4UL), rgba)
                    x = x + 1U
                }
            }
            y = y + 1U
        }
        SipAbi.MemoryFence()
    }

    /// Unmaps and closes bootstrap handles on early CONSOLE.EXE startup failure.
    /// @param dirEp Supervisor directory endpoint handle.
    /// @param dirRingVmo Derived directory ring VMO handle.
    /// @param resVmo Derived console result VMO handle.
    private func CleanupEarly(dirEp uint64, dirRingVmo uint64, resVmo uint64) void {
        if dirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(dirRingVmo, 1UL)
        }
        if dirEp != 0UL {
            let _ = SipAbi.CapRevoke(dirEp, 0UL)
        }
        if resVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, resVmo, ResultBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(resVmo, 1UL)
        }
    }
}
