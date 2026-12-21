package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common

/// Persists per-app window placements (`/data/placements.cfg`) and manages opt-in restart session restore candidates (`/data/session.cfg`).
public shared class SessionPlacementStore {
    /// Maximum tracked per-app placement records.
    public const MaxPlacements int32 = 16

    /// Maximum restore candidate packages shown after a planned restart.
    public const MaxRestoreCandidates int32 = 12

    /// Stride in bytes of one fixed binary placement record (`hash64 + x + y + w + h + state + valid`).
    private const PlacementRecordBytes int32 = 32

    /// Total serialized byte size of `/data/placements.cfg`.
    private const PlacementsFileBytes int32 = 512

    /// Maximum bytes read from `/data/session.cfg`.
    private const SessionFileMaxBytes int32 = 512

    /// Stride in bytes of each stored restore candidate package ID.
    public const RestoreIdStride int32 = 48

    /// Number of valid placement records currently loaded.
    public var PlacementCount int32 = 0

    /// Per-record 64-bit FNV-1a hash of the lowercase package identifier.
    private var _placeHash[]uint64 = [16]uint64{}

    /// Per-record saved floating X coordinate.
    private var _placeX[]uint32 = [16]uint32{}

    /// Per-record saved floating Y coordinate.
    private var _placeY[]uint32 = [16]uint32{}

    /// Per-record saved floating width.
    private var _placeW[]uint32 = [16]uint32{}

    /// Per-record saved floating height.
    private var _placeH[]uint32 = [16]uint32{}

    /// Per-record saved window state (`WindowStateFloating` or `WindowStateMaximized`).
    private var _placeState[]uint32 = [16]uint32{}

    /// Number of eligible session restore candidates loaded from `/data/session.cfg`.
    public var RestorePkgCount int32 = 0

    /// Flat ASCII package ID buffer for restore candidates (`MaxRestoreCandidates * RestoreIdStride`).
    public var RestorePkgIds[]uint8 = [576]uint8{}

    /// Valid byte lengths of each entry in <see cref="RestorePkgIds"/>.
    public var RestorePkgLens[]int32 = [12]int32{}

    /// User selection toggles for each restore candidate (always initialized `false`).
    public var RestoreSelected[]bool = [12]bool{}

    /// Tracks which compositor window IDs have already received initial placement application.
    private var _seenWinIds[]uint32 = [64]uint32{}

    /// Tracks the last known owning app slot for each seen window ID.
    private var _seenWinApp[]int32 = [64]int32{}

    /// Count of tracked window IDs in <see cref="_seenWinIds"/>.
    private var _seenCount int32 = 0

    /// Scoped `/apps/basalt.desktop` filesystem client, or nil when unavailable.
    private var _appFs BasaltFs? = nil

    /// Reusable 512-byte serialization buffer for `/data/placements.cfg`.
    private var _placeBuf[]uint8 = [512]uint8{}

    /// Reusable 512-byte serialization buffer for `/data/session.cfg`.
    private var _sessionBuf[]uint8 = [512]uint8{}

    /// Initializes the store with <paramref name="appFs"/> and loads any persisted placements.
    /// @param appFs Optional scoped `/apps/basalt.desktop` filesystem client.
    public func Initialize(appFs BasaltFs?) void {
        _appFs = appFs
        PlacementCount = 0
        RestorePkgCount = 0
        _seenCount = 0
        LoadPlacements()
    }

    /// Loads per-app placement records from `/data/placements.cfg`.
    public func LoadPlacements() void {
        PlacementCount = 0
        let fs BasaltFs? = _appFs
        if fs == nil {
            return
        }
        var n int32 = 0
        if fs.ReadAllBytes("/data/placements.cfg", _placeBuf, out n) != SipServiceProtocol.RpcOk ||
            n < PlacementRecordBytes {
            return
        }
        var off int32 = 0
        while (off + PlacementRecordBytes) <= n && PlacementCount < MaxPlacements {
            let valid = ReadU32Le(_placeBuf, off + 28)
            if valid != 0U {
                let idx = PlacementCount
                _placeHash[idx] = ReadU64Le(_placeBuf, off)
                _placeX[idx] = ReadU32Le(_placeBuf, off + 8)
                _placeY[idx] = ReadU32Le(_placeBuf, off + 12)
                _placeW[idx] = ReadU32Le(_placeBuf, off + 16)
                _placeH[idx] = ReadU32Le(_placeBuf, off + 20)
                _placeState[idx] = ReadU32Le(_placeBuf, off + 24)
                PlacementCount = idx + 1
            }
            off = off + PlacementRecordBytes
        }
    }

    /// Persists all loaded placement records into `/data/placements.cfg`.
    public func SavePlacements() void {
        let fs BasaltFs? = _appFs
        if fs == nil {
            return
        }
        var i int32 = 0
        while i < PlacementsFileBytes {
            _placeBuf[i] = 0U
            i = i + 1
        }
        var r int32 = 0
        while r < PlacementCount && r < MaxPlacements {
            let off = r * PlacementRecordBytes
            WriteU64Le(_placeBuf, off, _placeHash[r])
            WriteU32Le(_placeBuf, off + 8, _placeX[r])
            WriteU32Le(_placeBuf, off + 12, _placeY[r])
            WriteU32Le(_placeBuf, off + 16, _placeW[r])
            WriteU32Le(_placeBuf, off + 20, _placeH[r])
            WriteU32Le(_placeBuf, off + 24, _placeState[r])
            WriteU32Le(_placeBuf, off + 28, 1U)
            r = r + 1
        }
        let _ = fs.WriteAllBytes("/data", "placements.cfg", _placeBuf, PlacementCount * PlacementRecordBytes)
    }

    /// Updates or inserts a placement record for <paramref name="pkgId"/> (never storing minimized state).
    /// @param pkgId Lowercase ASCII package identifier.
    /// @param x Floating X coordinate.
    /// @param y Floating Y coordinate.
    /// @param w Floating width.
    /// @param h Floating height.
    /// @param state Window state (`WindowStateMaximized` preserved, otherwise `WindowStateFloating`).
    public func RecordPlacement(pkgId string, x uint32, y uint32, w uint32, h uint32, state uint32) void {
        let hash = HashAscii(pkgId)
        if hash == 0UL || w < 100U || h < 80U {
            return
        }
        let effState = if state == VulkanCapsuleProtocol.WindowStateMaximized {
            VulkanCapsuleProtocol.WindowStateMaximized
        } else {
            VulkanCapsuleProtocol.WindowStateFloating
        }
        var idx = FindPlacementByHash(hash)
        if idx < 0 {
            if PlacementCount >= MaxPlacements {
                return
            }
            idx = PlacementCount
            PlacementCount = PlacementCount + 1
        }
        _placeHash[idx] = hash
        _placeX[idx] = x
        _placeY[idx] = y
        _placeW[idx] = w
        _placeH[idx] = h
        _placeState[idx] = effState
    }

    /// Looks up a saved placement record for <paramref name="pkgId"/>.
    /// @param pkgId Lowercase ASCII package identifier.
    /// @param outX Receives saved X coordinate.
    /// @param outY Receives saved Y coordinate.
    /// @param outW Receives saved width.
    /// @param outH Receives saved height.
    /// @param outState Receives saved state (`Floating` or `Maximized`).
    /// @returns True when a saved placement exists.
    public func TryGetPlacement(
        pkgId string,
        out outX uint32,
        out outY uint32,
        out outW uint32,
        out outH uint32,
        out outState uint32
    ) bool {
        outX = 0U
        outY = 0U
        outW = 0U
        outH = 0U
        outState = VulkanCapsuleProtocol.WindowStateFloating
        let idx = FindPlacementByHash(HashAscii(pkgId))
        if idx < 0 {
            return false
        }
        outX = _placeX[idx]
        outY = _placeY[idx]
        outW = _placeW[idx]
        outH = _placeH[idx]
        outState = _placeState[idx]
        return true
    }

    /// Applies saved or offset placement to newly opened cataloged app windows and saves updated floating bounds.
    /// @param desktop Connected `UI.COMP` session.
    /// @param deskW Desktop width in pixels.
    /// @param deskH Desktop height in pixels.
    /// @param scale HiDPI scale factor.
    public func OnWindowsRefreshed(desktop BasaltDesktopSession, deskW uint32, deskH uint32, scale uint32) void {
        var dirty = false
        var i int32 = 0
        while i < ShellStateStore.WindowCount {
            let info = ShellStateStore.Windows[i]
            let isOverlay = (
                info.Flags & (
                    VulkanCapsuleProtocol.WindowFlagShellOverlay | VulkanCapsuleProtocol.WindowFlagTrustedOverlay
                )
            ) != 0U
            if isOverlay || info.IsChromeless {
                i = i + 1
                continue
            }
            let appIdx = FindCatalogedAppForWindow(info)
            if appIdx < 0 {
                i = i + 1
                continue
            }
            let pkgId = ShellStateStore.GetAppPackageIdString(appIdx)
            if pkgId.Length == 0 {
                i = i + 1
                continue
            }
            if !IsWindowSeen(info.WindowId) {
                MarkWindowSeen(info.WindowId, appIdx)
                let priorWinIdx = FindPriorWindowOfApp(info.WindowId, appIdx)
                if priorWinIdx >= 0 {
                    let prev = ShellStateStore.Windows[priorWinIdx]
                    let step = 28U * scale
                    let nx = if (prev.X + step + info.Width) < deskW {
                        prev.X + step
                    } else {
                        24U * scale
                    }
                    let ny = if (prev.Y + step + info.Height) < deskH {
                        prev.Y + step
                    } else {
                        36U * scale
                    }
                    let _ = desktop.MoveWindow(info.WindowId, nx, ny)
                } else {
                    var sx uint32 = 0U
                    var sy uint32 = 0U
                    var sw uint32 = 0U
                    var sh uint32 = 0U
                    var sst uint32 = 0U
                    if TryGetPlacement(pkgId, out sx, out sy, out sw, out sh, out sst) {
                        let cw = if sw > deskW {
                            deskW
                        } else {
                            sw
                        }
                        let ch = if sh > (deskH - (48U * scale)) {
                            deskH - (48U * scale)
                        } else {
                            sh
                        }
                        let cx = if (sx + cw) > deskW {
                            if deskW > cw {
                                deskW - cw
                            } else {
                                0U
                            }
                        } else {
                            sx
                        }
                        let cy = if (sy + ch) > deskH {
                            if deskH > ch {
                                deskH - ch
                            } else {
                                24U * scale
                            }
                        } else {
                            sy
                        }
                        if cw >= 100U && ch >= 80U {
                            let _ = desktop.ResizeWindow(info.WindowId, cw, ch)
                            let _ = desktop.MoveWindow(info.WindowId, cx, cy)
                            if sst == VulkanCapsuleProtocol.WindowStateMaximized {
                                let _ = desktop.SetWindowState(
                                    info.WindowId,
                                    VulkanCapsuleProtocol.WindowActionMaximize
                                )
                            }
                        }
                    }
                }
            } else if info.WindowState == VulkanCapsuleProtocol.WindowStateFloating && !info.IsDisplaced {
                let hash = HashAscii(pkgId)
                let idx = FindPlacementByHash(hash)
                if idx < 0 ||
                    _placeX[idx] != info.X ||
                    _placeY[idx] != info.Y ||
                    _placeW[idx] != info.Width ||
                    _placeH[idx] != info.Height ||
                    _placeState[idx] != VulkanCapsuleProtocol
                    .WindowStateFloating {
                    RecordPlacement(
                        pkgId,
                        info.X,
                        info.Y,
                        info.Width,
                        info.Height,
                        VulkanCapsuleProtocol.WindowStateFloating
                    )
                    dirty = true
                }
            } else if info.WindowState == VulkanCapsuleProtocol.WindowStateMaximized {
                let hash = HashAscii(pkgId)
                let idx = FindPlacementByHash(hash)
                if idx >= 0 && _placeState[idx] != VulkanCapsuleProtocol.WindowStateMaximized {
                    _placeState[idx] = VulkanCapsuleProtocol.WindowStateMaximized
                    dirty = true
                }
            }
            i = i + 1
        }
        PruneClosedWindows()
        if dirty {
            SavePlacements()
        }
    }

    /// Saves currently open eligible apps (excluding `basalt.terminal`) into `/data/session.cfg` for opt-in restart restore.
    public func SaveCleanSession() void {
        let fs BasaltFs? = _appFs
        if fs == nil {
            return
        }
        var len int32 = 0
        var a int32 = 0
        while a < ShellStateStore.AppCount {
            if ShellStateStore.AppWinCount[a] > 0 {
                let pkgId = ShellStateStore.GetAppPackageIdString(a)
                if pkgId.Length > 0 && !IsExcludedFromSessionRestore(pkgId) {
                    if (len + pkgId.Length + 1) <= SessionFileMaxBytes {
                        var k int32 = 0
                        while k < pkgId.Length {
                            _sessionBuf[len] = uint8(pkgId[k])
                            len = len + 1
                            k = k + 1
                        }
                        _sessionBuf[len] = 10U
                        len = len + 1
                    }
                }
            }
            a = a + 1
        }
        let _ = fs.WriteAllBytes("/data", "session.cfg", _sessionBuf, len)
        SavePlacements()
    }

    /// Loads pending restore candidates from `/data/session.cfg` with all selections defaulting to false, then clears the file.
    public func LoadPendingSession() void {
        RestorePkgCount = 0
        let fs BasaltFs? = _appFs
        if fs == nil {
            return
        }
        var n int32 = 0
        if fs.ReadAllBytes("/data/session.cfg", _sessionBuf, out n) != SipServiceProtocol.RpcOk || n <= 0 {
            return
        }
        ParseSessionCandidates(_sessionBuf, n)
        let _ = fs.WriteAllBytes("/data", "session.cfg", _sessionBuf, 0)
    }

    /// Parses newline-delimited package IDs from <paramref name="buf"/> into <see cref="RestorePkgIds"/> with selections unchecked.
    /// @param buf Source ASCII buffer.
    /// @param len Valid byte length.
    public func ParseSessionCandidates(buf[]uint8, len int32) void {
        RestorePkgCount = 0
        var pos int32 = 0
        while pos < len && RestorePkgCount < MaxRestoreCandidates {
            let start = pos
            while pos < len && buf[pos] != 10U && buf[pos] != 13U {
                pos = pos + 1
            }
            let itemLen = pos - start
            if itemLen >= 3 &&
                itemLen <= RestoreIdStride &&
                !SliceEqualsLiteral(buf, start, itemLen, "basalt.terminal") {
                let slot = RestorePkgCount
                var c int32 = 0
                while c < itemLen {
                    RestorePkgIds[(slot * RestoreIdStride) + c] = buf[start + c]
                    c = c + 1
                }
                RestorePkgLens[slot] = itemLen
                RestoreSelected[slot] = false
                RestorePkgCount = slot + 1
            }
            while pos < len && (buf[pos] == 10U || buf[pos] == 13U) {
                pos = pos + 1
            }
        }
    }

    /// Resolves a restore candidate slot index back to its known literal package ID for `LaunchApp`.
    /// @param idx Candidate index (`0..RestorePkgCount-1`).
    /// @returns Exact package ID literal, or empty string.
    public func GetRestorePackageIdString(idx int32) string {
        if idx < 0 || idx >= RestorePkgCount {
            return ""
        }
        let off = idx * RestoreIdStride
        let len = RestorePkgLens[idx]
        if SliceEqualsLiteral(RestorePkgIds, off, len, "basalt.files") {
            return "basalt.files"
        }
        if SliceEqualsLiteral(RestorePkgIds, off, len, "basalt.sysmon") {
            return "basalt.sysmon"
        }
        if SliceEqualsLiteral(RestorePkgIds, off, len, "basalt.settings") {
            return "basalt.settings"
        }
        if SliceEqualsLiteral(RestorePkgIds, off, len, "basalt.sample-desktop-app") {
            return "basalt.sample-desktop-app"
        }
        return ""
    }

    /// Returns true when <paramref name="pkgId"/> must not be reopened across restarts.
    /// @param pkgId Lowercase ASCII package identifier.
    /// @returns True for excluded interactive session apps such as Terminal.
    private func IsExcludedFromSessionRestore(pkgId string) bool {
        let excluded = "basalt.terminal"
        if pkgId.Length != excluded.Length {
            return false
        }
        var i int32 = 0
        while i < pkgId.Length {
            if pkgId[i] != excluded[i] {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Matches a window strictly against known cataloged desktop apps (never temporary self-test windows).
    /// @param info Compositor window metadata record.
    /// @returns Matching app slot index, or `-1`.
    private func FindCatalogedAppForWindow(info BasaltWindowInfo) int32 {
        var i int32 = 0
        while i < ShellStateStore.AppCount {
            if ShellStateStore.GetAppPackageIdString(i).Length > 0 && ShellStateStore.WindowBelongsToApp(info, i) {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Searches <see cref="_placeHash"/> for <paramref name="hash"/>.
    /// @param hash 64-bit FNV-1a package hash.
    /// @returns Slot index, or `-1`.
    private func FindPlacementByHash(hash uint64) int32 {
        var i int32 = 0
        while i < PlacementCount {
            if _placeHash[i] == hash {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Returns true if <paramref name="winId"/> has already had initial placement applied.
    /// @param winId One-based compositor window identifier.
    /// @returns True when already tracked.
    private func IsWindowSeen(winId uint32) bool {
        var i int32 = 0
        while i < _seenCount {
            if _seenWinIds[i] == winId {
                return true
            }
            i = i + 1
        }
        return false
    }

    /// Records <paramref name="winId"/> as tracked for <paramref name="appIdx"/>.
    /// @param winId One-based compositor window identifier.
    /// @param appIdx Owning cataloged app slot index.
    private func MarkWindowSeen(winId uint32, appIdx int32) void {
        if _seenCount < 64 {
            _seenWinIds[_seenCount] = winId
            _seenWinApp[_seenCount] = appIdx
            _seenCount = _seenCount + 1
        }
    }

    /// Returns the index in <see cref="ShellStateStore.Windows"/> of another open window owned by <paramref name="appIdx"/>.
    /// @param winId Newly opened window identifier to skip.
    /// @param appIdx Owning cataloged app slot index.
    /// @returns Window array index, or `-1` when this is the first open window for the app.
    private func FindPriorWindowOfApp(winId uint32, appIdx int32) int32 {
        var i int32 = 0
        while i < ShellStateStore.WindowCount {
            let info = ShellStateStore.Windows[i]
            if info.WindowId != winId && ShellStateStore.WindowBelongsToApp(info, appIdx) {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Removes closed windows from <see cref="_seenWinIds"/>.
    private func PruneClosedWindows() void {
        var w int32 = 0
        while w < _seenCount {
            let id = _seenWinIds[w]
            var alive = false
            var i int32 = 0
            while i < ShellStateStore.WindowCount {
                if ShellStateStore.Windows[i].WindowId == id {
                    alive = true
                    break
                }
                i = i + 1
            }
            if !alive {
                _seenCount = _seenCount - 1
                _seenWinIds[w] = _seenWinIds[_seenCount]
                _seenWinApp[w] = _seenWinApp[_seenCount]
            } else {
                w = w + 1
            }
        }
    }

    /// Computes a 64-bit FNV-1a hash of an ASCII string literal.
    /// @param text Input string.
    /// @returns 64-bit FNV-1a digest.
    private func HashAscii(text string) uint64 {
        var h uint64 = 14695981039346656037UL
        var i int32 = 0
        while i < text.Length {
            h = (h ^ uint64(uint8(text[i]))) * 1099511628211UL
            i = i + 1
        }
        return h
    }

    /// Compares a byte slice against an ASCII string literal.
    /// @param buf Source buffer.
    /// @param off Start offset in <paramref name="buf"/>.
    /// @param len Byte length.
    /// @param literal Target literal.
    /// @returns True when equal.
    private func SliceEqualsLiteral(buf[]uint8, off int32, len int32, literal string) bool {
        if len != literal.Length {
            return false
        }
        var i int32 = 0
        while i < len {
            if buf[off + i] != uint8(literal[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Reads a little-endian 32-bit integer from <paramref name="buf"/>.
    /// @param buf Source buffer.
    /// @param off Byte offset.
    /// @returns Decoded uint32 value.
    private func ReadU32Le(buf[]uint8, off int32) uint32 -> uint32(buf[off]) |
    (uint32(buf[off + 1]) << 8) |
    (uint32(buf[off + 2]) << 16) |
    (uint32(buf[off + 3]) << 24)

    /// Writes a little-endian 32-bit integer into <paramref name="buf"/>.
    /// @param buf Destination buffer.
    /// @param off Byte offset.
    /// @param val Value to encode.
    private func WriteU32Le(buf[]uint8, off int32, val uint32) void {
        buf[off] = uint8(val & 0xFFU)
        buf[off + 1] = uint8((val >> 8) & 0xFFU)
        buf[off + 2] = uint8((val >> 16) & 0xFFU)
        buf[off + 3] = uint8((val >> 24) & 0xFFU)
    }

    /// Reads a little-endian 64-bit integer from <paramref name="buf"/>.
    /// @param buf Source buffer.
    /// @param off Byte offset.
    /// @returns Decoded uint64 value.
    private func ReadU64Le(buf[]uint8, off int32) uint64 -> uint64(ReadU32Le(buf, off)) |
    (uint64(ReadU32Le(buf, off + 4)) << 32)

    /// Writes a little-endian 64-bit integer into <paramref name="buf"/>.
    /// @param buf Destination buffer.
    /// @param off Byte offset.
    /// @param val Value to encode.
    private func WriteU64Le(buf[]uint8, off int32, val uint64) void {
        WriteU32Le(buf, off, uint32(val & 0xFFFFFFFFUL))
        WriteU32Le(buf, off + 4, uint32(val >> 32))
    }
}
