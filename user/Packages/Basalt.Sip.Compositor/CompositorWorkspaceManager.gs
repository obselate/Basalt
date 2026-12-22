package Basalt.Sip.Compositor

import Basalt.Sip.Common

/// Tracks linked workspaces, lifetime-bound switcher pins (1..9), 7-tier stacking layers, modal and trusted input guards, MRU focus history, and window metadata.
public shared class CompositorWorkspaceManager {
    /// Maximum supported linked workspaces per desktop session.
    public const MaxWorkspaces int32 = 8

    /// Zero-based index of the currently active linked workspace spanning all displays.
    public var ActiveWorkspace uint32 = 0U

    /// Client session index subscribed to privileged shell action notifications, or -1.
    public var ShellSubscriberSlot int32 = -1

    /// Monotonic focus sequence counter used for MRU ordering.
    private var _nextMruSeq uint32 = 1U

    /// Per-workspace active slot markers.
    private var _wsActive[]uint32 = [8]uint32{}

    /// Per-workspace inline ASCII name word 0.
    private var _wsName0[]uint64 = [8]uint64{}

    /// Per-workspace inline ASCII name word 1.
    private var _wsName1[]uint64 = [8]uint64{}

    /// Per-workspace last focused window identifier.
    private var _wsLastFocused[]uint32 = [8]uint32{}

    /// Numbered switcher pin mapping from pin slot (1..9) to one-based window identifier.
    private var _pinToWin[]uint32 = [10]uint32{}

    /// Per-window assigned linked workspace identifier (0..7).
    private var _winWorkspace[]uint32 = [64]uint32{}

    /// Per-window numbered switcher pin (0 or 1..9).
    private var _winPin[]uint32 = [64]uint32{}

    /// Per-window owning parent window identifier (0..64).
    private var _winParent[]uint32 = [64]uint32{}

    /// Per-window application grouping tag.
    private var _winAppGroup[]uint64 = [64]uint64{}

    /// Per-window active attention flag (1 when requesting attention without focus steal).
    private var _winAttention[]uint32 = [64]uint32{}

    /// Per-window MRU focus sequence stamp.
    private var _winMruSeq[]uint32 = [64]uint32{}

    /// Per-window shared title-bar interactive region left X offset.
    private var _winSharedX[]uint32 = [64]uint32{}

    /// Per-window shared title-bar interactive region top Y offset.
    private var _winSharedY[]uint32 = [64]uint32{}

    /// Per-window shared title-bar interactive region width.
    private var _winSharedW[]uint32 = [64]uint32{}

    /// Per-window shared title-bar interactive region height.
    private var _winSharedH[]uint32 = [64]uint32{}

    /// Resets workspaces to a single "Main" workspace and clears all pins and per-window metadata.
    public func Reset() void {
        ActiveWorkspace = 0U
        ShellSubscriberSlot = -1
        _nextMruSeq = 1U
        var w int32 = 0
        while w < MaxWorkspaces {
            _wsActive[w] = 0U
            _wsName0[w] = 0UL
            _wsName1[w] = 0UL
            _wsLastFocused[w] = 0U
            w = w + 1
        }
        _wsActive[0] = 1U
        _wsName0[0] = 0x000000006E69614DUL
        var p int32 = 0
        while p < 10 {
            _pinToWin[p] = 0U
            p = p + 1
        }
        var s int32 = 0
        while s < CompositorScene.MaxWindows {
            ResetWindow(s)
            s = s + 1
        }
    }

    /// Initializes metadata for a newly created window slot on the active workspace.
    /// @param slot Zero-based window slot index.
    public func InitWindow(slot int32) void {
        if slot < 0 || slot >= CompositorScene.MaxWindows {
            return
        }
        _winWorkspace[slot] = ActiveWorkspace
        _winPin[slot] = 0U
        _winParent[slot] = 0U
        _winAppGroup[slot] = 0UL
        _winAttention[slot] = 0U
        _winMruSeq[slot] = 0U
        _winSharedX[slot] = 0U
        _winSharedY[slot] = 0U
        _winSharedW[slot] = 0U
        _winSharedH[slot] = 0U
    }

    /// Clears all metadata and frees any numbered switcher pin bound to window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    public func ResetWindow(slot int32) void {
        if slot < 0 || slot >= CompositorScene.MaxWindows {
            return
        }
        let winId = CompositorScene.GetWindowId(slot)
        if winId != 0U {
            ClearPinForWindow(winId)
            var w int32 = 0
            while w < MaxWorkspaces {
                if _wsLastFocused[w] == winId {
                    _wsLastFocused[w] = 0U
                }
                w = w + 1
            }
        }
        _winWorkspace[slot] = 0U
        _winPin[slot] = 0U
        _winParent[slot] = 0U
        _winAppGroup[slot] = 0UL
        _winAttention[slot] = 0U
        _winMruSeq[slot] = 0U
        _winSharedX[slot] = 0U
        _winSharedY[slot] = 0U
        _winSharedW[slot] = 0U
        _winSharedH[slot] = 0U
    }

    /// Returns the owning workspace identifier for window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns Zero-based workspace index.
    public func GetWindowWorkspace(slot int32) uint32 -> _winWorkspace[slot]

    /// Returns the numbered switcher pin (`0` or `1..9`) bound to window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns Pin slot, or 0 when unpinned.
    public func GetWindowPin(slot int32) uint32 -> _winPin[slot]

    /// Returns the owning parent window identifier for window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns One-based parent window identifier, or 0 when unowned.
    public func GetWindowParent(slot int32) uint32 -> _winParent[slot]

    /// Returns the application grouping tag for window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns 64-bit application grouping tag.
    public func GetWindowAppGroup(slot int32) uint64 -> _winAppGroup[slot]

    /// Returns true when window <paramref name="slot"/> currently requests attention.
    /// @param slot Zero-based window slot index.
    /// @returns True when attention flag is active.
    public func GetWindowAttention(slot int32) bool -> _winAttention[slot] != 0U

    /// Returns the MRU focus sequence stamp for window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns Monotonic MRU sequence value.
    public func GetWindowMruSeq(slot int32) uint32 -> _winMruSeq[slot]

    /// Reads the declared shared title-bar interactive rectangle for window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @param outX Receives left X offset.
    /// @param outY Receives top Y offset.
    /// @param outW Receives rectangle width.
    /// @param outH Receives rectangle height.
    public func GetSharedTitleRect(
        slot int32,
        out outX uint32,
        out outY uint32,
        out outW uint32,
        out outH uint32
    ) void {
        outX = _winSharedX[slot]
        outY = _winSharedY[slot]
        outW = _winSharedW[slot]
        outH = _winSharedH[slot]
    }

    /// Assigns parent window, modal flag, and application grouping tag for window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @param parentWinId Owning parent window identifier, or 0.
    /// @param appGroupTag 64-bit application grouping tag.
    public func SetRelation(slot int32, parentWinId uint32, appGroupTag uint64) void {
        _winParent[slot] = parentWinId
        _winAppGroup[slot] = appGroupTag
    }

    /// Stores the interactive application control rectangle inside a shared title bar.
    /// @param slot Zero-based window slot index.
    /// @param x Left X offset relative to window left.
    /// @param y Top Y offset relative to title-bar top.
    /// @param w Width in pixels.
    /// @param h Height in pixels.
    public func SetSharedTitleRect(slot int32, x uint32, y uint32, w uint32, h uint32) void {
        _winSharedX[slot] = x
        _winSharedY[slot] = y
        _winSharedW[slot] = w
        _winSharedH[slot] = h
    }

    /// Updates a window attention request without altering focus, stacking, or active workspace.
    /// @param slot Zero-based window slot index.
    /// @param active True to mark attention active, false to clear.
    public func SetAttention(slot int32, active bool) void {
        let nextVal = if active {
            1U
        } else {
            0U
        }
        if _winAttention[slot] != nextVal {
            _winAttention[slot] = nextVal
            EmitShellAction(
                VulkanCapsuleProtocol.ShellActionAttentionChanged,
                CompositorScene.GetWindowId(slot),
                nextVal
            )
        }
    }

    /// Records focus acquisition for window <paramref name="slot"/> in MRU order and clears attention.
    /// @param slot Zero-based focused window slot index.
    public func TouchFocus(slot int32) void {
        if slot < 0 || slot >= CompositorScene.MaxWindows {
            return
        }
        _nextMruSeq = _nextMruSeq + 1U
        if _nextMruSeq == 0U {
            _nextMruSeq = 1U
        }
        _winMruSeq[slot] = _nextMruSeq
        let ws = _winWorkspace[slot]
        let winId = CompositorScene.GetWindowId(slot)
        if ws < uint32(MaxWorkspaces) {
            _wsLastFocused[int32(ws)] = winId
        }
        if _winAttention[slot] != 0U {
            _winAttention[slot] = 0U
            EmitShellAction(VulkanCapsuleProtocol.ShellActionAttentionChanged, winId, 0U)
        }
    }

    /// Computes the strict 7-tier stacking layer priority (0=Normal .. 6=TrustedOverlay) for <paramref name="winFlags"/>.
    /// @param winFlags Window flag bitmask.
    /// @param isPrivileged True when the window belongs to a privileged Base OS or `sys.shell` caller.
    /// @returns Layer tier in `0..6`.
    public func ComputeWindowLayer(winFlags uint32, isPrivileged bool) uint32 {
        if (winFlags & VulkanCapsuleProtocol.WindowFlagTrustedOverlay) != 0U {
            return 6U
        }
        if isPrivileged && (winFlags & VulkanCapsuleProtocol.WindowFlagPopupMenu) != 0U {
            return 5U
        }
        if (winFlags & VulkanCapsuleProtocol.WindowFlagShellOverlay) != 0U ||
            (isPrivileged && (winFlags & VulkanCapsuleProtocol.WindowFlagChromeless) != 0U) {
            return 4U
        }
        let topOrPopup = VulkanCapsuleProtocol.WindowFlagAlwaysOnTop | VulkanCapsuleProtocol.WindowFlagPopupMenu
        if (winFlags & topOrPopup) != 0U {
            return 3U
        }
        if (winFlags & VulkanCapsuleProtocol.WindowFlagModal) != 0U {
            return 2U
        }
        if (winFlags & VulkanCapsuleProtocol.WindowFlagModelessTool) != 0U {
            return 1U
        }
        return 0U
    }

    /// Emits a privileged shell action event to <see cref="ShellSubscriberSlot"/> when registered.
    /// @param action Shell action constant (`VulkanCapsuleProtocol.ShellAction*`).
    /// @param p1 Secondary payload word.
    /// @param p2 Tertiary payload word.
    public func EmitShellAction(action uint32, p1 uint32, p2 uint32) void {
        if ShellSubscriberSlot >= 0 {
            CompositorEventHub.Enqueue(
                ShellSubscriberSlot,
                0U,
                VulkanCapsuleProtocol.CompEventShellAction,
                action,
                p1,
                p2,
                0U
            )
        }
    }

    /// Counts currently active linked workspaces.
    /// @returns Active workspace count in `1..8`.
    public func CountWorkspaces() uint32 {
        var count uint32 = 0U
        var i int32 = 0
        while i < MaxWorkspaces {
            if _wsActive[i] != 0U {
                count = count + 1U
            }
            i = i + 1
        }
        return count
    }

    /// Queries metadata for the currently active linked workspace.
    /// @param outR0 Receives packed `(workspaceCount << 32) | activeWorkspace`.
    /// @param outR1 Receives the last focused window identifier on the active workspace.
    /// @param outR2 Receives ASCII name word 0.
    /// @param outR3 Receives ASCII name word 1.
    public func QueryWorkspace(out outR0 uint64, out outR1 uint64, out outR2 uint64, out outR3 uint64) void {
        let idx = int32(ActiveWorkspace)
        let count = CountWorkspaces()
        outR0 = (uint64(count) << 32) | uint64(ActiveWorkspace)
        outR1 = uint64(_wsLastFocused[idx])
        outR2 = _wsName0[idx]
        outR3 = _wsName1[idx]
    }

    /// Creates a new linked workspace carrying an optional inline ASCII name.
    /// @param name0 Inline ASCII name word 0.
    /// @param name1 Inline ASCII name word 1.
    /// @param outWsId Receives the created workspace index.
    /// @returns RpcOk on success, or RpcErrNoSpace when all 8 slots are used.
    public func CreateWorkspace(name0 uint64, name1 uint64, out outWsId uint32) int32 {
        outWsId = 0U
        var i int32 = 0
        while i < MaxWorkspaces {
            if _wsActive[i] == 0U {
                _wsActive[i] = 1U
                _wsName0[i] = name0
                _wsName1[i] = name1
                _wsLastFocused[i] = 0U
                outWsId = uint32(i)
                return SipServiceProtocol.RpcOk
            }
            i = i + 1
        }
        return SipServiceProtocol.RpcErrNoSpace
    }

    /// Renames an existing active workspace.
    /// @param wsId Zero-based workspace index.
    /// @param name0 New ASCII name word 0.
    /// @param name1 New ASCII name word 1.
    /// @returns RpcOk on success, or RpcErrNotFound when inactive.
    public func RenameWorkspace(wsId uint32, name0 uint64, name1 uint64) int32 {
        if wsId >= uint32(MaxWorkspaces) || _wsActive[int32(wsId)] == 0U {
            return SipServiceProtocol.RpcErrNotFound
        }
        _wsName0[int32(wsId)] = name0
        _wsName1[int32(wsId)] = name1
        return SipServiceProtocol.RpcOk
    }

    /// Removes an inactive-safe empty workspace (never removes the last remaining workspace).
    /// @param wsId Zero-based workspace index to remove.
    /// @returns RpcOk on success, RpcErrInvalid when non-empty or sole workspace, or RpcErrNotFound when inactive.
    public func RemoveEmptyWorkspace(wsId uint32) int32 {
        if wsId >= uint32(MaxWorkspaces) || _wsActive[int32(wsId)] == 0U {
            return SipServiceProtocol.RpcErrNotFound
        }
        if CountWorkspaces() <= 1U {
            return SipServiceProtocol.RpcErrInvalid
        }
        var s int32 = 0
        while s < CompositorScene.MaxWindows {
            if CompositorScene.IsWindowActive(s) && _winWorkspace[s] == wsId {
                return SipServiceProtocol.RpcErrInvalid
            }
            s = s + 1
        }
        _wsActive[int32(wsId)] = 0U
        _wsName0[int32(wsId)] = 0UL
        _wsName1[int32(wsId)] = 0UL
        _wsLastFocused[int32(wsId)] = 0U
        if ActiveWorkspace == wsId {
            var k int32 = 0
            while k < MaxWorkspaces {
                if _wsActive[k] != 0U {
                    ActiveWorkspace = uint32(k)
                    break
                }
                k = k + 1
            }
        }
        return SipServiceProtocol.RpcOk
    }

    /// Switches all linked displays to explicit workspace <paramref name="wsId"/> and returns its last focused window.
    /// @param wsId Zero-based target workspace index.
    /// @param outRestoreWinId Receives the preferred window identifier to focus on the new workspace, or 0.
    /// @returns RpcOk on success, or RpcErrNotFound when inactive.
    public func SwitchWorkspace(wsId uint32, out outRestoreWinId uint32) int32 {
        outRestoreWinId = 0U
        if wsId >= uint32(MaxWorkspaces) || _wsActive[int32(wsId)] == 0U {
            return SipServiceProtocol.RpcErrNotFound
        }
        ActiveWorkspace = wsId
        let lastId = _wsLastFocused[int32(wsId)]
        if lastId != 0U {
            let slot = CompositorScene.FindWindowSlot(lastId)
            if slot >= 0 && _winWorkspace[slot] == wsId {
                if CompositorLayoutEngine.GetWindowState(slot) != VulkanCapsuleProtocol.WindowStateMinimized {
                    outRestoreWinId = lastId
                }
            }
        }
        if outRestoreWinId == 0U {
            let fb = FindFallbackFocusSlot(wsId, -1)
            if fb >= 0 {
                outRestoreWinId = CompositorScene.GetWindowId(fb)
            }
        }
        EmitShellAction(VulkanCapsuleProtocol.ShellActionWorkspaceChanged, wsId, outRestoreWinId)
        return SipServiceProtocol.RpcOk
    }

    /// Steps linked displays relative to <see cref="ActiveWorkspace"/> across active workspace slots.
    /// @param delta Signed step count.
    /// @param outRestoreWinId Receives the preferred window identifier to focus.
    /// @returns RpcOk on success.
    public func SwitchWorkspaceDelta(delta int32, out outRestoreWinId uint32) int32 {
        outRestoreWinId = 0U
        let total = CountWorkspaces()
        if total <= 1U || delta == 0 {
            return SwitchWorkspace(ActiveWorkspace, out outRestoreWinId)
        }
        var order[]uint32 = [8]uint32{}
        var n int32 = 0
        var curPos int32 = 0
        var i int32 = 0
        while i < MaxWorkspaces {
            if _wsActive[i] != 0U {
                if uint32(i) == ActiveWorkspace {
                    curPos = n
                }
                order[n] = uint32(i)
                n = n + 1
            }
            i = i + 1
        }
        var nextPos = (curPos + delta) % n
        if nextPos < 0 {
            nextPos = nextPos + n
        }
        return SwitchWorkspace(order[nextPos], out outRestoreWinId)
    }

    /// Moves window <paramref name="slot"/> to <paramref name="wsId"/> without switching <see cref="ActiveWorkspace"/>.
    /// @param slot Zero-based window slot index.
    /// @param wsId Destination zero-based workspace index.
    /// @returns RpcOk on success, or RpcErrNotFound when workspace is inactive.
    public func MoveWindowToWorkspace(slot int32, wsId uint32) int32 {
        if wsId >= uint32(MaxWorkspaces) || _wsActive[int32(wsId)] == 0U {
            return SipServiceProtocol.RpcErrNotFound
        }
        let winId = CompositorScene.GetWindowId(slot)
        let oldWs = _winWorkspace[slot]
        if oldWs == wsId {
            return SipServiceProtocol.RpcOk
        }
        _winWorkspace[slot] = wsId
        if oldWs < uint32(MaxWorkspaces) && _wsLastFocused[int32(oldWs)] == winId {
            _wsLastFocused[int32(oldWs)] = 0U
        }
        _wsLastFocused[int32(wsId)] = winId
        EmitShellAction(VulkanCapsuleProtocol.ShellActionWindowListChanged, winId, wsId)
        return SipServiceProtocol.RpcOk
    }

    /// Assigns or clears a lifetime-bound numbered switcher pin (`1..9` or `0` to clear) for <paramref name="winId"/>.
    /// @param winId One-based window identifier.
    /// @param pin Pin slot (`0` to clear, or `1..9`).
    /// @returns RpcOk on success, or RpcErrInvalid when pin is out of range.
    public func SetWindowPin(winId uint32, pin uint32) int32 {
        if winId == 0U || pin > 9U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = CompositorScene.FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        ClearPinForWindow(winId)
        if pin > 0U {
            let prevOwner = _pinToWin[int32(pin)]
            if prevOwner != 0U {
                let prevSlot = CompositorScene.FindWindowSlot(prevOwner)
                if prevSlot >= 0 {
                    _winPin[prevSlot] = 0U
                }
            }
            _pinToWin[int32(pin)] = winId
            _winPin[slot] = pin
        }
        EmitShellAction(VulkanCapsuleProtocol.ShellActionWindowListChanged, winId, pin)
        return SipServiceProtocol.RpcOk
    }

    /// Clears any numbered switcher pin bound to <paramref name="winId"/> without disturbing other assignments.
    /// @param winId One-based window identifier.
    public func ClearPinForWindow(winId uint32) void {
        if winId == 0U {
            return
        }
        let slot = CompositorScene.FindWindowSlot(winId)
        if slot >= 0 {
            let oldPin = _winPin[slot]
            if oldPin > 0U && oldPin <= 9U && _pinToWin[int32(oldPin)] == winId {
                _pinToWin[int32(oldPin)] = 0U
            }
            _winPin[slot] = 0U
            return
        }
        var p int32 = 1
        while p <= 9 {
            if _pinToWin[p] == winId {
                _pinToWin[p] = 0U
            }
            p = p + 1
        }
    }

    /// Resolves a numbered switcher pin (`1..9`) to its active window identifier, or 0 when unbound.
    /// @param pin Pin slot (`1..9`).
    /// @returns Bound one-based window identifier, or 0.
    public func ResolvePin(pin uint32) uint32 {
        if pin == 0U || pin > 9U {
            return 0U
        }
        let winId = _pinToWin[int32(pin)]
        if winId == 0U {
            return 0U
        }
        if CompositorScene.FindWindowSlot(winId) < 0 {
            _pinToWin[int32(pin)] = 0U
            return 0U
        }
        return winId
    }

    /// Finds the highest-MRU visible non-overlay window slot in <paramref name="wsId"/> excluding <paramref name="excludeSlot"/>.
    /// @param wsId Target workspace index.
    /// @param excludeSlot Slot index to exclude, or -1.
    /// @returns Slot index, or -1 when no visible window remains.
    public func FindFallbackFocusSlot(wsId uint32, excludeSlot int32) int32 {
        var bestSlot int32 = -1
        var bestSeq uint32 = 0U
        var s int32 = 0
        while s < CompositorScene.MaxWindows {
            if s != excludeSlot && CompositorScene.IsWindowActive(s) &&
                _winWorkspace[s] == wsId &&
                CompositorLayoutEngine.GetWindowState(s) != VulkanCapsuleProtocol.WindowStateMinimized {
                let flags = CompositorScene.GetWindowFlags(s)
                if (
                    flags & (
                        VulkanCapsuleProtocol.WindowFlagChromeless | VulkanCapsuleProtocol.WindowFlagShellOverlay | VulkanCapsuleProtocol.WindowFlagPopupMenu
                    )
                ) == 0U {
                    let seq = _winMruSeq[s]
                    if bestSlot < 0 || seq >= bestSeq {
                        bestSlot = s
                        bestSeq = seq
                    }
                }
            }
            s = s + 1
        }
        return bestSlot
    }

    /// Returns the topmost active trusted permission prompt window slot on the active workspace, or -1.
    /// @returns Zero-based slot index, or -1.
    public func GetActiveTrustedOverlaySlot() int32 {
        var best int32 = -1
        var bestZ uint32 = 0U
        var s int32 = 0
        while s < CompositorScene.MaxWindows {
            if CompositorScene.IsWindowActive(s) &&
                (CompositorScene.GetWindowFlags(s) & VulkanCapsuleProtocol.WindowFlagTrustedOverlay) != 0U {
                let z = CompositorScene.GetWindowZ(s)
                if best < 0 || z >= bestZ {
                    best = s
                    bestZ = z
                }
            }
            s = s + 1
        }
        return best
    }

    /// Returns the active modal child window slot blocking <paramref name="parentSlot"/>, or -1 when unblocked.
    /// @param parentSlot Zero-based candidate parent window slot.
    /// @returns Zero-based blocking modal dialog slot, or -1.
    public func GetBlockingModalSlot(parentSlot int32) int32 {
        if parentSlot < 0 || parentSlot >= CompositorScene.MaxWindows {
            return -1
        }
        let parentId = CompositorScene.GetWindowId(parentSlot)
        var best int32 = -1
        var bestZ uint32 = 0U
        var s int32 = 0
        while s < CompositorScene.MaxWindows {
            if CompositorScene.IsWindowActive(s) &&
                _winParent[s] == parentId &&
                (CompositorScene.GetWindowFlags(s) & VulkanCapsuleProtocol.WindowFlagModal) != 0U &&
                _winWorkspace[s] == ActiveWorkspace {
                let z = CompositorScene.GetWindowZ(s)
                if best < 0 || z >= bestZ {
                    best = s
                    bestZ = z
                }
            }
            s = s + 1
        }
        return best
    }

    /// Returns the topmost active popup or context menu window slot, or -1 when none is open.
    /// @returns Zero-based popup slot index, or -1.
    public func GetTopPopupSlot() int32 {
        var best int32 = -1
        var bestZ uint32 = 0U
        var s int32 = 0
        while s < CompositorScene.MaxWindows {
            if CompositorScene.IsWindowActive(s) &&
                (CompositorScene.GetWindowFlags(s) & VulkanCapsuleProtocol.WindowFlagPopupMenu) != 0U &&
                _winWorkspace[s] == ActiveWorkspace {
                let z = CompositorScene.GetWindowZ(s)
                if best < 0 || z >= bestZ {
                    best = s
                    bestZ = z
                }
            }
            s = s + 1
        }
        return best
    }
}
