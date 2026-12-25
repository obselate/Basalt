package Basalt.ConsoleCore

import Basalt.Sip.Common

/// Interactive full-screen file pager (`file view`) and text editor (`file edit`) supporting both UEFI GOP and headless UART serial consoles.
public class ConsolePagerEditor {
    /// Inactive mode indicating the console is at the normal command prompt.
    public const ModeNone uint32 = 0U

    /// Read-only interactive pager mode (`file view`).
    public const ModeView uint32 = 1U

    /// Interactive text editor mode (`file edit`).
    public const ModeEdit uint32 = 2U

    /// Maximum editable or viewable UTF-8/ASCII file size in bytes (64 KB).
    public const MaxBufferBytes int32 = 65536

    /// Initial capacity of the indexed visual line arrays (grown dynamically as needed).
    private const MaxLineEntries int32 = 2048

    /// Current allocated capacity of <see cref="_lineOffs"/> and <see cref="_lineLens"/>.
    private var _lineCap int32 = 2048

    /// Current active modal state (`ModeNone`, `ModeView`, or `ModeEdit`).
    public var Mode uint32 = 0U

    /// True while either the pager or editor owns console input and rendering.
    public var IsOpen bool = false

    /// True when the editor buffer has unsaved modifications.
    public var Modified bool = false

    /// Target file path ASCII buffer.
    public var FilePath[]uint8 = [256]uint8{}

    /// Valid byte length of <see cref="FilePath"/>.
    public var FilePathLen int32 = 0

    /// Full file text contents buffer.
    private var _buf[]uint8 = [65536]uint8{}

    /// Valid byte count inside <see cref="_buf"/>.
    private var _len int32 = 0

    /// Byte offset of the insertion caret inside <see cref="_buf"/> during edit mode.
    private var _caret int32 = 0

    /// Zero-based first visible line index in the viewport.
    private var _topLine int32 = 0

    /// Starting byte offset of each indexed line inside <see cref="_buf"/>.
    private var _lineOffs[]int32 = [2048]int32{}

    /// Byte length (excluding trailing LF) of each indexed line inside <see cref="_buf"/>.
    private var _lineLens[]int32 = [2048]int32{}

    /// Total indexed line count in the active buffer (at least 1).
    private var _lineCount int32 = 1

    /// Zero-based line index of <see cref="_caret"/>.
    private var _caretLine int32 = 0

    /// Zero-based column offset of <see cref="_caret"/> within <see cref="_caretLine"/>.
    private var _caretCol int32 = 0

    /// Latest status message shown in the bottom bar and echoed on close.
    public var StatusMsg[]uint8 = [160]uint8{}

    /// Valid byte length of <see cref="StatusMsg"/>.
    public var StatusLen int32 = 0

    /// Reusable header bar formatting buffer.
    private var _hdrTmp[]uint8 = [160]uint8{}

    /// Reusable line number prefix buffer.
    private var _numTmp[]uint8 = [16]uint8{}

    /// Last visible page height in lines used for PageUp/PageDown scrolling.
    private var _pageLines int32 = 20

    /// Initializes an idle console pager and editor instance.
    public init() { }

    /// Opens <paramref name="pathBuf"/> in read-only pager (`ModeView`) or read-write editor (`ModeEdit`) mode.
    /// @param exec Active command executor providing BasaltFS file I/O.
    /// @param mode Requested modal mode (`ModeView` or `ModeEdit`).
    /// @param pathBuf Normalized target path bytes.
    /// @param pathLen Valid byte length of <paramref name="pathBuf"/>.
    /// @returns True when the pager or editor opened successfully.
    public func Open(exec CommandExecutor, mode uint32, pathBuf[]uint8, pathLen int32) bool {
        if pathLen <= 0 || pathLen > 255 {
            return false
        }
        var i int32 = 0
        while i < pathLen {
            FilePath[i] = pathBuf[i]
            i = i + 1
        }
        FilePathLen = pathLen
        _len = 0
        _caret = 0
        _topLine = 0
        Modified = false
        StatusLen = 0

        var fileBytes int32 = 0
        var existed = false
        if !exec.ReadFileIntoBuffer(FilePath, FilePathLen, _buf, MaxBufferBytes, out fileBytes, out existed) {
            if mode == ModeView {
                return false
            }
            fileBytes = 0
        }
        if mode == ModeView && !existed {
            return false
        }
        _len = SanitizeCrLf(_buf, fileBytes)
        Mode = mode
        IsOpen = true
        RebuildLineIndex()
        if mode == ModeEdit {
            if existed {
                SetStatusLiteral("Opened for editing (Ctrl+S save, Ctrl+Q quit)")
            } else {
                SetStatusLiteral("New file (Ctrl+S save, Ctrl+Q quit)")
            }
        } else {
            SetStatusLiteral("Pager active (Up/Down/PgUp/PgDn/Home/End, q quit)")
        }
        return true
    }

    /// Processes one packed key event while the pager or editor is open.
    /// @param packedEvent Packed `(mods << 16) | keyCode` key event.
    /// @param exec Active command executor for saving edits to BasaltFS.
    /// @param dirty Set true when the display or UART view should refresh.
    /// @returns True while the modal session remains open, or false once closed.
    public func HandleKeyEvent(packedEvent uint32, exec CommandExecutor, ref dirty bool) bool {
        if !IsOpen {
            return false
        }
        let code = packedEvent & 0xFFFFU
        let mods = packedEvent >> 16
        let ctrlHeld = (mods & InputNetworkProtocol.ModCtrl) != 0U

        if Mode == ModeView {
            return HandleViewKey(code, ctrlHeld, ref dirty)
        }
        return HandleEditKey(code, ctrlHeld, exec, ref dirty)
    }

    /// Processes one key event in read-only pager mode.
    /// @param code Low 16-bit ASCII or special key code.
    /// @param ctrlHeld True when Control is held.
    /// @param dirty Set true when repaint is required.
    /// @returns True while the pager remains open, or false on quit.
    private func HandleViewKey(code uint32, ctrlHeld bool, ref dirty bool) bool {
        if code == 113U ||
            code == 81U ||
            code == 27U ||
            (ctrlHeld && (code == 99U || code == 67U || code == 113U || code == 81U)) {
            CloseModal()
            dirty = true
            return false
        }
        let maxTop = if _lineCount > 1 {
            _lineCount - 1
        } else {
            0
        }
        if code == InputNetworkProtocol.KeyDown || code == 106U || code == 10U || code == 13U {
            if _topLine < maxTop {
                _topLine = _topLine + 1
                dirty = true
            }
            return true
        }
        if code == InputNetworkProtocol.KeyUp || code == 107U {
            if _topLine > 0 {
                _topLine = _topLine - 1
                dirty = true
            }
            return true
        }
        if code == InputNetworkProtocol.KeyPageDown || code == 32U {
            _topLine = _topLine + _pageLines
            if _topLine > maxTop {
                _topLine = maxTop
            }
            dirty = true
            return true
        }
        if code == InputNetworkProtocol.KeyPageUp || code == 98U {
            _topLine = if _topLine > _pageLines {
                _topLine - _pageLines
            } else {
                0
            }
            dirty = true
            return true
        }
        if code == InputNetworkProtocol.KeyHome || code == 103U {
            _topLine = 0
            dirty = true
            return true
        }
        if code == InputNetworkProtocol.KeyEnd || code == 71U {
            _topLine = if _lineCount > _pageLines {
                _lineCount - _pageLines
            } else {
                0
            }
            dirty = true
            return true
        }
        return true
    }

    /// Processes one key event in interactive text editor mode.
    /// @param code Low 16-bit ASCII or special key code.
    /// @param ctrlHeld True when Control is held.
    /// @param exec Active command executor for BasaltFS persistence.
    /// @param dirty Set true when repaint is required.
    /// @returns True while the editor remains open, or false on quit.
    private func HandleEditKey(code uint32, ctrlHeld bool, exec CommandExecutor, ref dirty bool) bool {
        if code == 27U || (ctrlHeld && (code == 113U || code == 81U || code == 99U || code == 67U)) {
            CloseModal()
            dirty = true
            return false
        }
        if ctrlHeld && (code == 115U || code == 83U) {
            SaveActiveFile(exec)
            dirty = true
            return true
        }
        if code == InputNetworkProtocol.KeyLeft {
            if _caret > 0 {
                _caret = _caret - 1
                UpdateCaretLineCol()
                EnsureCaretVisible()
                dirty = true
            }
            return true
        }
        if code == InputNetworkProtocol.KeyRight {
            if _caret < _len {
                _caret = _caret + 1
                UpdateCaretLineCol()
                EnsureCaretVisible()
                dirty = true
            }
            return true
        }
        if code == InputNetworkProtocol.KeyHome {
            _caret = _lineOffs[_caretLine]
            _caretCol = 0
            dirty = true
            return true
        }
        if code == InputNetworkProtocol.KeyEnd {
            _caret = _lineOffs[_caretLine] + _lineLens[_caretLine]
            _caretCol = _lineLens[_caretLine]
            dirty = true
            return true
        }
        if code == InputNetworkProtocol.KeyUp {
            if _caretLine > 0 {
                let targetLine = _caretLine - 1
                let col = if _caretCol > _lineLens[targetLine] {
                    _lineLens[targetLine]
                } else {
                    _caretCol
                }
                _caret = _lineOffs[targetLine] + col
                _caretLine = targetLine
                _caretCol = col
                EnsureCaretVisible()
                dirty = true
            }
            return true
        }
        if code == InputNetworkProtocol.KeyDown {
            if _caretLine + 1 < _lineCount {
                let targetLine = _caretLine + 1
                let col = if _caretCol > _lineLens[targetLine] {
                    _lineLens[targetLine]
                } else {
                    _caretCol
                }
                _caret = _lineOffs[targetLine] + col
                _caretLine = targetLine
                _caretCol = col
                EnsureCaretVisible()
                dirty = true
            }
            return true
        }
        if code == InputNetworkProtocol.KeyPageUp {
            let targetLine = if _caretLine > _pageLines {
                _caretLine - _pageLines
            } else {
                0
            }
            let col = if _caretCol > _lineLens[targetLine] {
                _lineLens[targetLine]
            } else {
                _caretCol
            }
            _caret = _lineOffs[targetLine] + col
            _caretLine = targetLine
            _caretCol = col
            EnsureCaretVisible()
            dirty = true
            return true
        }
        if code == InputNetworkProtocol.KeyPageDown {
            var targetLine = _caretLine + _pageLines
            if targetLine >= _lineCount {
                targetLine = _lineCount - 1
            }
            let col = if _caretCol > _lineLens[targetLine] {
                _lineLens[targetLine]
            } else {
                _caretCol
            }
            _caret = _lineOffs[targetLine] + col
            _caretLine = targetLine
            _caretCol = col
            EnsureCaretVisible()
            dirty = true
            return true
        }
        if code == 8U || code == 127U {
            if _caret > 0 {
                var i = _caret - 1
                while i + 1 < _len {
                    _buf[i] = _buf[i + 1]
                    i = i + 1
                }
                _len = _len - 1
                _caret = _caret - 1
                Modified = true
                RebuildLineIndex()
                EnsureCaretVisible()
                dirty = true
            }
            return true
        }
        if code == InputNetworkProtocol.KeyDelete {
            if _caret < _len {
                var i = _caret
                while i + 1 < _len {
                    _buf[i] = _buf[i + 1]
                    i = i + 1
                }
                _len = _len - 1
                Modified = true
                RebuildLineIndex()
                EnsureCaretVisible()
                dirty = true
            }
            return true
        }
        if code == 10U || code == 13U {
            if InsertByte(10U) {
                dirty = true
            }
            return true
        }
        if code == 9U {
            var sp int32 = 0
            while sp < 4 {
                if !InsertByte(32U) {
                    break
                }
                sp = sp + 1
            }
            dirty = true
            return true
        }
        if !ctrlHeld && code >= 32U && code <= 126U {
            if InsertByte(uint8(code)) {
                dirty = true
            }
            return true
        }
        return true
    }

    /// Renders the active pager or editor screen into the shadow framebuffer.
    /// @param shadowFbBase Mapped virtual base address of the shadow BGRA framebuffer.
    /// @param fbW Framebuffer width in pixels.
    /// @param fbH Framebuffer height in pixels.
    /// @param scale Integer HiDPI scaling factor (`1` or `2`).
    public func RenderGop(shadowFbBase uint64, fbW uint32, fbH uint32, scale uint32) void {
        let headerH = 34U * scale
        let footerH = 32U * scale
        let padX = 12U * scale
        let lineH = 20U * scale
        let glyphW = DesktopFont.GlyphWidth * scale

        DesktopFont.FillRect(shadowFbBase, fbW, fbH, 0U, 0U, fbW, fbH, 0xFF090F1AU)
        DesktopFont.FillRect(shadowFbBase, fbW, fbH, 0U, 0U, fbW, headerH, 0xFF1E293BU)
        DesktopFont.FillRect(shadowFbBase, fbW, fbH, 0U, headerH - scale, fbW, scale, 0xFF38BDF8U)

        let maxCols = int32((fbW - (padX * 2U)) / glyphW)
        var hLen int32 = 0
        TextBuf.AppendLiteral(
            _hdrTmp,
            ref hLen,
            160,
            if Mode == ModeEdit {
                "EDIT  "
            } else {
                "VIEW  "
            }
        )
        TextBuf.AppendSlice(_hdrTmp, ref hLen, 160, FilePath, 0, FilePathLen)
        if Mode == ModeEdit && Modified {
            TextBuf.AppendLiteral(_hdrTmp, ref hLen, 160, " *")
        }
        TextBuf.AppendLiteral(_hdrTmp, ref hLen, 160, "  |  Ln ")
        TextBuf.AppendU64(
            _hdrTmp,
            ref hLen,
            160,
            uint64(
                if Mode == ModeEdit {
                    _caretLine + 1
                } else {
                    _topLine + 1
                }
            )
        )
        TextBuf.AppendLiteral(_hdrTmp, ref hLen, 160, "/")
        TextBuf.AppendU64(_hdrTmp, ref hLen, 160, uint64(_lineCount))
        if Mode == ModeEdit {
            TextBuf.AppendLiteral(_hdrTmp, ref hLen, 160, " Col ")
            TextBuf.AppendU64(_hdrTmp, ref hLen, 160, uint64(_caretCol + 1))
        }
        let _ = DesktopFont.DrawBuf(
            shadowFbBase,
            fbW,
            fbH,
            padX,
            9U * scale,
            _hdrTmp,
            0,
            hLen,
            scale,
            0xFF38BDF8U,
            maxCols
        )

        let footerY = if fbH > footerH {
            fbH - footerH
        } else {
            headerH
        }
        let bodyTop = headerH + (6U * scale)
        let bodyH = if footerY > bodyTop + (4U * scale) {
            footerY - bodyTop - (4U * scale)
        } else {
            lineH
        }
        let visLines = int32(bodyH / lineH)
        if visLines > 0 {
            _pageLines = visLines
        }

        let gutterChars int32 = 6
        let textX = padX + (uint32(gutterChars) * glyphW)
        let textCols = if maxCols > gutterChars {
            maxCols - gutterChars
        } else {
            16
        }

        var row int32 = 0
        while row < visLines {
            let lineIdx = _topLine + row
            if lineIdx >= _lineCount {
                break
            }
            let py = bodyTop + (uint32(row) * lineH)
            var nLen int32 = 0
            TextBuf.AppendU64(_numTmp, ref nLen, 16, uint64(lineIdx + 1))
            let _ = DesktopFont.DrawBuf(shadowFbBase, fbW, fbH, padX, py, _numTmp, 0, nLen, scale, 0xFF64748BU, 5)
            let lOff = _lineOffs[lineIdx]
            let lLen = _lineLens[lineIdx]
            let _ = DesktopFont.DrawBuf(
                shadowFbBase,
                fbW,
                fbH,
                textX,
                py,
                _buf,
                lOff,
                lLen,
                scale,
                0xFFF8FAFCU,
                textCols
            )
            if Mode == ModeEdit && lineIdx == _caretLine {
                let drawCol = if _caretCol < textCols {
                    _caretCol
                } else {
                    textCols - 1
                }
                let caretX = textX + (uint32(drawCol) * glyphW)
                DesktopFont.FillRect(shadowFbBase, fbW, fbH, caretX, py, 2U * scale, 16U * scale, 0xFF38BDF8U)
            }
            row = row + 1
        }

        DesktopFont.FillRect(shadowFbBase, fbW, fbH, 0U, footerY, fbW, footerH, 0xFF111827U)
        DesktopFont.FillRect(shadowFbBase, fbW, fbH, 0U, footerY, fbW, scale, 0xFF334155U)
        let _ = DesktopFont.DrawBuf(
            shadowFbBase,
            fbW,
            fbH,
            padX,
            footerY + (8U * scale),
            StatusMsg,
            0,
            StatusLen,
            scale,
            0xFF94A3B8U,
            maxCols
        )
    }

    /// Formats a compact single-line UART status banner representing the active pager or editor view.
    /// @param dst Destination ASCII buffer.
    /// @param cap Capacity of <paramref name="dst"/>.
    /// @returns Byte length written into <paramref name="dst"/>.
    public func FormatUartStatusLine(dst[]uint8, cap int32) int32 {
        var len int32 = 0
        TextBuf.AppendByte(dst, ref len, cap, 13U)
        TextBuf.AppendLiteral(
            dst,
            ref len,
            cap,
            if Mode == ModeEdit {
                "[EDIT "
            } else {
                "[VIEW "
            }
        )
        TextBuf.AppendSlice(dst, ref len, cap, FilePath, 0, FilePathLen)
        if Mode == ModeEdit && Modified {
            TextBuf.AppendLiteral(dst, ref len, cap, "*")
        }
        TextBuf.AppendLiteral(dst, ref len, cap, " L")
        TextBuf.AppendU64(
            dst,
            ref len,
            cap,
            uint64(
                if Mode == ModeEdit {
                    _caretLine + 1
                } else {
                    _topLine + 1
                }
            )
        )
        TextBuf.AppendLiteral(dst, ref len, cap, "/")
        TextBuf.AppendU64(dst, ref len, cap, uint64(_lineCount))
        TextBuf.AppendLiteral(dst, ref len, cap, "] ")
        TextBuf.AppendSlice(dst, ref len, cap, StatusMsg, 0, StatusLen)
        TextBuf.AppendByte(dst, ref len, cap, 27U)
        TextBuf.AppendLiteral(dst, ref len, cap, "[K")
        return len
    }

    /// Inserts a single byte at <see cref="_caret"/>, shifting trailing bytes right.
    /// @param ch Byte value to insert.
    /// @returns True when inserted, or false when the 64 KB buffer is full.
    private func InsertByte(ch uint8) bool {
        if _len >= MaxBufferBytes {
            SetStatusLiteral("Buffer full (64 KB limit)")
            return false
        }
        var i = _len
        while i > _caret {
            _buf[i] = _buf[i - 1]
            i = i - 1
        }
        _buf[_caret] = ch
        _len = _len + 1
        _caret = _caret + 1
        Modified = true
        RebuildLineIndex()
        EnsureCaretVisible()
        return true
    }

    /// Persists the active editor buffer to BasaltFS using <paramref name="exec"/>.
    /// @param exec Active command executor owning FS.ROOT IPC.
    private func SaveActiveFile(exec CommandExecutor) void {
        var pIno uint32 = 0U
        var ino uint32 = 0U
        var kind uint32 = 0U
        var bLen uint64 = 0UL
        var leafOff int32 = 0
        var leafLen int32 = 0
        if !exec.ResolvePathUtf8(
            FilePath,
            0,
            FilePathLen,
            out pIno,
            out ino,
            out kind,
            out bLen,
            out leafOff,
            out leafLen
        ) ||
            pIno == 0U ||
            leafLen <= 0 ||
            leafLen > 255 {
            SetStatusLiteral("Save failed: invalid parent directory")
            return
        }
        if !exec.WriteBytesFileUtf8(pIno, FilePath, leafOff, leafLen, _buf, 0, _len) {
            SetStatusLiteral("Save failed: BasaltFS write error")
            return
        }
        exec.RefreshStatusTelemetry()
        Modified = false
        StatusLen = 0
        TextBuf.AppendLiteral(StatusMsg, ref StatusLen, 160, "Saved ")
        TextBuf.AppendU64(StatusMsg, ref StatusLen, 160, uint64(_len))
        TextBuf.AppendLiteral(StatusMsg, ref StatusLen, 160, " bytes (Ctrl+Q quit)")
    }

    /// Closes the active pager or editor and clears modal state.
    private func CloseModal() void {
        Mode = ModeNone
        IsOpen = false
    }

    /// Normalizes CR+LF pairs in-place into single LF bytes so line navigation stays consistent.
    /// @param buf Target text buffer.
    /// @param rawLen Initial byte count.
    /// @returns Normalized byte count.
    private func SanitizeCrLf(buf[]uint8, rawLen int32) int32 {
        var r int32 = 0
        var w int32 = 0
        while r < rawLen {
            let b = buf[r]
            if b == 13U {
                if r + 1 < rawLen && buf[r + 1] == 10U {
                    r = r + 1
                    continue
                }
                buf[w] = 10U
                w = w + 1
            } else {
                buf[w] = b
                w = w + 1
            }
            r = r + 1
        }
        return w
    }

    /// Ensures <see cref="_lineOffs"/> and <see cref="_lineLens"/> hold at least <paramref name="needed"/> entries.
    /// @param needed Minimum number of line index entries required.
    private func EnsureLineCapacity(needed int32) void {
        if needed <= _lineCap {
            return
        }
        var newCap = _lineCap
        if newCap <= 0 {
            newCap = MaxLineEntries
        }
        while newCap < needed {
            newCap = newCap * 2
        }
        let nextOffs = [newCap]int32{}
        let nextLens = [newCap]int32{}
        var j int32 = 0
        while j < _lineCount {
            nextOffs[j] = _lineOffs[j]
            nextLens[j] = _lineLens[j]
            j = j + 1
        }
        SipHeap.Release(_lineOffs)
        SipHeap.Release(_lineLens)
        _lineOffs = nextOffs
        _lineLens = nextLens
        _lineCap = newCap
    }

    /// Recomputes line offsets, line lengths, and caret line/column coordinates from <see cref="_buf"/>.
    private func RebuildLineIndex() void {
        _lineCount = 0
        var lineStart int32 = 0
        var i int32 = 0
        while i < _len {
            if _buf[i] == 10U {
                EnsureLineCapacity(_lineCount + 2)
                _lineOffs[_lineCount] = lineStart
                _lineLens[_lineCount] = i - lineStart
                _lineCount = _lineCount + 1
                lineStart = i + 1
            }
            i = i + 1
        }
        EnsureLineCapacity(_lineCount + 1)
        _lineOffs[_lineCount] = lineStart
        _lineLens[_lineCount] = _len - lineStart
        _lineCount = _lineCount + 1
        UpdateCaretLineCol()
    }

    /// Updates <see cref="_caretLine"/> and <see cref="_caretCol"/> from byte offset <see cref="_caret"/>.
    private func UpdateCaretLineCol() void {
        var l int32 = 0
        while l + 1 < _lineCount {
            if _caret < _lineOffs[l + 1] {
                break
            }
            l = l + 1
        }
        _caretLine = l
        _caretCol = _caret - _lineOffs[l]
        if _caretCol < 0 {
            _caretCol = 0
        }
    }

    /// Adjusts <see cref="_topLine"/> so <see cref="_caretLine"/> remains inside the visible viewport.
    private func EnsureCaretVisible() void {
        if _caretLine < _topLine {
            _topLine = _caretLine
        } else if _caretLine >= _topLine + _pageLines {
            _topLine = _caretLine - _pageLines + 1
        }
        if _topLine < 0 {
            _topLine = 0
        }
    }

    /// Sets the bottom status bar text to <paramref name="msg"/>.
    /// @param msg Static status literal.
    private func SetStatusLiteral(msg string) void {
        StatusLen = 0
        TextBuf.AppendLiteral(StatusMsg, ref StatusLen, 160, msg)
    }
}
