package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common

/// Owns persisted Shell v1 preferences, pinned apps, Start folders, running app window grouping, and notification history.
public shared class ShellStateStore {
    /// Maximum tracked installed or pinned applications.
    public const MaxApps int32 = 32

    /// Maximum stored bytes per ASCII package identifier.
    public const AppIdStride int32 = 48

    /// Maximum stored bytes per short display label.
    public const AppLabelStride int32 = 24

    /// Maximum Start app folders.
    public const MaxFolders int32 = 8

    /// Maximum apps per Start app folder.
    public const MaxFolderApps int32 = 8

    /// Maximum cached compositor window snapshots.
    public const MaxWindows int32 = 64

    /// Maximum stored notification history entries.
    public const MaxNotifications int32 = 16

    /// Maximum ASCII characters per notification message.
    public const NotifTextStride int32 = 64

    /// Number of known cataloged apps (`MaxApps`).
    public var AppCount int32 = 0

    /// Per-app package ID byte buffer (`MaxApps * AppIdStride`).
    public var AppIds[]uint8 = [1536]uint8{}

    /// Per-app package ID byte lengths.
    public var AppIdLens[]int32 = [32]int32{}

    /// Per-app display label byte buffer (`MaxApps * AppLabelStride`).
    public var AppLabels[]uint8 = [768]uint8{}

    /// Per-app display label byte lengths.
    public var AppLabelLens[]int32 = [32]int32{}

    /// Per-app pinned flag (1 when pinned to Start and Open Edge).
    public var AppPinned[]uint32 = [32]uint32{}

    /// Per-app running window count from the latest `CompOpListWindows` refresh.
    public var AppWinCount[]int32 = [32]int32{}

    /// Per-app last-used window ID (MRU) across refreshes.
    public var AppLastWinId[]uint32 = [32]uint32{}

    /// Per-app attention indicator flag (1 when any owned window requests attention).
    public var AppAttention[]uint32 = [32]uint32{}

    /// Number of active Start app folders.
    public var FolderCount int32 = 0

    /// Per-folder name byte buffer (`MaxFolders * AppLabelStride`).
    public var FolderNames[]uint8 = [192]uint8{}

    /// Per-folder name byte lengths.
    public var FolderNameLens[]int32 = [8]int32{}

    /// Per-folder app count.
    public var FolderAppCounts[]int32 = [8]int32{}

    /// Per-folder app index references (`MaxFolders * MaxFolderApps`).
    public var FolderAppIndices[]int32 = [64]int32{}

    /// Cached compositor window metadata records populated by <see cref="RefreshWindows"/>.
    public var Windows[]BasaltWindowInfo = [64]BasaltWindowInfo{}

    /// Number of valid entries in <see cref="Windows"/>.
    public var WindowCount int32 = 0

    /// True when any visible window on the active workspace is maximized or fullscreen.
    public var ActiveWorkspaceHasMaximized bool = false

    /// Quick Settings display brightness percentage (`10..100`).
    public var Brightness uint32 = 100U

    /// Active NIC kind reported by `NET.IP` (`InputNetworkProtocol.NicKind*`).
    public var NetNicKind uint32 = 0U

    /// Active local IPv4 address reported by `NET.IP`.
    public var NetIpv4 uint32 = 0U

    /// True when optional `SVC.WIFI` answered `WifiOpQueryStatus`.
    public var WifiInstalled bool = false

    /// Active `Ieee80211Station.State` reported by `SVC.WIFI` (`6` = Connected, `1` = Scanning).
    public var WifiState uint32 = 0U

    /// Quick Settings sound volume percentage (`0..100`).
    public var Volume uint32 = 65U

    /// Quick Settings audio mute toggle.
    public var Muted bool = false

    /// Quick Settings simulated/active Wi-Fi or radio toggle.
    public var NetworkEnabled bool = true

    /// Quick Settings Do Not Disturb toggle suppressing live toast pop-ups.
    public var DoNotDisturb bool = false

    /// Configurable live toast display duration in seconds (`2..15`).
    public var NotificationSeconds uint32 = 5U

    /// Total notifications appended to the history ring.
    public var NotifTotal int32 = 0

    /// Unread notification count shown in Start header.
    public var NotifUnread int32 = 0

    /// Circular notification title/body ASCII buffer (`MaxNotifications * NotifTextStride`).
    public var NotifTexts[]uint8 = [1024]uint8{}

    /// Byte lengths per notification history slot.
    public var NotifLens[]int32 = [16]int32{}

    /// Optional associated window ID per notification slot (0 for system alerts).
    public var NotifWinIds[]uint32 = [16]uint32{}

    /// Optional notification action category (`0`=none, `1`=network, `2`=focus window).
    public var NotifKinds[]uint32 = [16]uint32{}

    /// True while a single temporary toast notification is actively visible.
    public var ToastVisible bool = false

    /// History slot index of the active toast notification.
    public var ToastSlot int32 = 0

    /// TSC timestamp when the active toast expires.
    public var ToastExpireTsc uint64 = 0UL

    /// Scoped `/apps/basalt.desktop` filesystem client, or nil when unavailable.
    private var _appFs BasaltFs? = nil

    /// Reusable 16-byte preference persistence buffer.
    private var _cfgBuf[]uint8 = [16]uint8{}

    /// Reusable 256-byte scratch buffer for reading package lists.
    private var _pkgs[]BasaltPackageSummary = [16]BasaltPackageSummary{}

    /// Reusable 48-byte ASCII staging buffer for package ID comparisons.
    private var _tmpId[]uint8 = [48]uint8{}

    /// Reusable 32-byte ASCII staging buffer for window title comparisons.
    private var _tmpTitle[]uint8 = [32]uint8{}

    /// Initializes the store with default pinned apps, loads persisted settings, and syncs installed packages.
    /// @param appFs Optional scoped `/apps/basalt.desktop` filesystem client.
    /// @param dir Connected `SUP.DIR` session used for `ListPackages`.
    public func Initialize(appFs BasaltFs?, dir ServiceSession) void {
        _appFs = appFs
        AppCount = 0
        FolderCount = 0
        NotifTotal = 0
        NotifUnread = 0
        ToastVisible = false
        WindowCount = 0
        ActiveWorkspaceHasMaximized = false

        AddDefaultApp("basalt.terminal", "Terminal", 1U)
        AddDefaultApp("basalt.files", "Files", 1U)
        AddDefaultApp("basalt.sysmon", "System", 1U)
        AddDefaultApp("basalt.settings", "Settings", 1U)

        LoadPrefs()
        RefreshInstalledApps(dir)
        PushNotification("Basalt Desktop ready", 0U, 0U, 0UL, 2000000000UL)
    }

    /// Loads persisted theme, Do Not Disturb, and toast duration preferences from `/data/theme.cfg`.
    private func LoadPrefs() void {
        let fs BasaltFs? = _appFs
        if fs == nil {
            return
        }
        var bytesRead int32 = 0
        if fs.ReadAllBytes("/data/theme.cfg", _cfgBuf, out bytesRead) == SipServiceProtocol.RpcOk && bytesRead >= 1 {
            let b = _cfgBuf[0]
            if b >= 48U && b <= 50U {
                ShellTheme.ActiveTheme = uint32(b - 48U)
            }
            if bytesRead >= 3 && (_cfgBuf[2] == 48U || _cfgBuf[2] == 49U) {
                DoNotDisturb = _cfgBuf[2] == 49U
            }
            if bytesRead >= 4 && _cfgBuf[3] >= 50U && _cfgBuf[3] <= 57U {
                NotificationSeconds = uint32(_cfgBuf[3] - 48U)
            }
            if bytesRead >= 5 && _cfgBuf[4] >= 10U && _cfgBuf[4] <= 100U {
                Brightness = uint32(_cfgBuf[4])
            }
            if bytesRead >= 6 && _cfgBuf[5] <= 100U {
                Volume = uint32(_cfgBuf[5])
            }
            if bytesRead >= 7 && (_cfgBuf[6] == 48U || _cfgBuf[6] == 49U) {
                Muted = _cfgBuf[6] == 49U
            }
        }
    }

    /// Persists active theme, Do Not Disturb, notification duration, brightness, volume, and mute to `/data/theme.cfg`.
    public func SavePrefs() void {
        let fs BasaltFs? = _appFs
        if fs == nil {
            return
        }
        _cfgBuf[0] = uint8(48U + (ShellTheme.ActiveTheme % 3U))
        _cfgBuf[1] = 10U
        _cfgBuf[2] = if DoNotDisturb {
            49U
        } else {
            48U
        }
        let dur = if NotificationSeconds < 2U {
            2U
        } else if NotificationSeconds > 9U {
            9U
        } else {
            NotificationSeconds
        }
        _cfgBuf[3] = uint8(48U + dur)
        let effBright = if Brightness < 10U {
            10U
        } else if Brightness > 100U {
            100U
        } else {
            Brightness
        }
        _cfgBuf[4] = uint8(effBright)
        _cfgBuf[5] = uint8(
            if Volume > 100U {
                100U
            } else {
                Volume
            }
        )
        _cfgBuf[6] = if Muted {
            49U
        } else {
            48U
        }
        let _ = fs.WriteAllBytes("/data", "theme.cfg", _cfgBuf, 7)
    }

    /// Queries live NIC and optional `SVC.WIFI` status over `SUP.DIR` without failing when Wi-Fi is absent.
    /// @param dir Connected `SUP.DIR` session holding `net.client`.
    /// @returns True when `NET.IP` answered `NetOpQueryNic`.
    public func RefreshNetworkStatus(dir ServiceSession) bool {
        NetNicKind = InputNetworkProtocol.NicKindNone
        NetIpv4 = 0U
        NetworkEnabled = false
        var ok = false
        var netSvc ServiceSession? = nil
        if ServiceSession.Connect(dir, InputNetworkProtocol.ServiceTagNetIp, out netSvc) == SipServiceProtocol.RpcOk &&
            netSvc != nil {
            let r0 = netSvc.Call(InputNetworkProtocol.NetOpQueryNic, 0U, 0UL)
            let r1 = netSvc.Call(InputNetworkProtocol.NetOpQueryNic, 0U, 1UL)
            if r0.IsOk {
                NetIpv4 = uint32(r0.Res2 & 0xFFFFFFFFUL)
                ok = true
            }
            if r1.IsOk {
                NetNicKind = uint32(r1.Res0 & 0xFFFFFFFFUL)
            }
            NetworkEnabled = NetNicKind != InputNetworkProtocol.NicKindNone && NetIpv4 != 0U
            netSvc.Dispose()
        }
        WifiInstalled = false
        WifiState = 0U
        var wifiSvc ServiceSession? = nil
        if ServiceSession.Connect(
            dir,
            InputNetworkProtocol.ServiceTagSvcWifi,
            out wifiSvc
        ) == SipServiceProtocol.RpcOk &&
            wifiSvc != nil {
            let wReply = wifiSvc.Call(1U)
            if wReply.IsOk {
                WifiInstalled = true
                WifiState = uint32((wReply.Res0 >> 8) & 0xFFUL)
            }
            wifiSvc.Dispose()
        }
        return ok
    }

    /// Triggers a DHCPv4 renewal on `NET.IP` and refreshes cached network status.
    /// @param dir Connected `SUP.DIR` session holding `net.client`.
    /// @returns True when DHCP succeeded.
    public func RenewDhcp(dir ServiceSession) bool {
        var ok = false
        var netSvc ServiceSession? = nil
        if ServiceSession.Connect(dir, InputNetworkProtocol.ServiceTagNetIp, out netSvc) == SipServiceProtocol.RpcOk &&
            netSvc != nil {
            ok = netSvc.Call(InputNetworkProtocol.NetOpDhcpConfigure).IsOk
            netSvc.Dispose()
        }
        let _ = RefreshNetworkStatus(dir)
        return ok
    }

    /// Queries installed `KindApp` packages from `SUP.DIR` and registers any new entries into the launcher catalog.
    /// @param dir Connected `SUP.DIR` session.
    public func RefreshInstalledApps(dir ServiceSession) void {
        var pkgCount int32 = 0
        if BasaltSystemDirectory.ListPackages(dir, _pkgs, out pkgCount) != SipServiceProtocol.RpcOk {
            return
        }
        var i int32 = 0
        while i < pkgCount {
            if _pkgs[i].Kind == 2U {
                let idLen = _pkgs[i].CopyIdAscii(_tmpId, 0, 48)
                if idLen > 0 && FindAppIndexBySlice(_tmpId, idLen) < 0 && AppCount < MaxApps {
                    let slot = AppCount
                    var k int32 = 0
                    while k < idLen {
                        AppIds[(slot * AppIdStride) + k] = _tmpId[k]
                        k = k + 1
                    }
                    AppIdLens[slot] = idLen
                    DeriveLabelFromId(slot)
                    AppPinned[slot] = 0U
                    AppWinCount[slot] = 0
                    AppLastWinId[slot] = 0U
                    AppAttention[slot] = 0U
                    AppCount = AppCount + 1
                }
            }
            i = i + 1
        }
    }

    /// Refreshes active window metadata from `UI.COMP`, updates per-app window counts and MRU IDs, and checks maximized state.
    /// @param desktop Connected `UI.COMP` session.
    /// @param activeWs Active workspace identifier.
    public func RefreshWindows(desktop BasaltDesktopSession, activeWs uint32) void {
        var count int32 = 0
        if desktop.ListWindows(Windows, out count) != SipServiceProtocol.RpcOk {
            return
        }
        WindowCount = count
        ActiveWorkspaceHasMaximized = false

        var a int32 = 0
        while a < AppCount {
            AppWinCount[a] = 0
            AppAttention[a] = 0U
            a = a + 1
        }

        let bestMru = [32]uint32{}
        var i int32 = 0
        while i < count {
            let info = Windows[i]
            let isOverlay = (
                info.Flags & (
                    VulkanCapsuleProtocol.WindowFlagShellOverlay | VulkanCapsuleProtocol.WindowFlagTrustedOverlay
                )
            ) != 0U
            if !isOverlay && !info.IsChromeless {
                if info.WorkspaceId == activeWs &&
                    !info.IsMinimized &&
                    (
                    info.WindowState == VulkanCapsuleProtocol.WindowStateMaximized ||
                        info.WindowState == VulkanCapsuleProtocol.WindowStateFullscreen
                ) {
                    ActiveWorkspaceHasMaximized = true
                }
                let appIdx = MatchWindowToApp(info)
                if appIdx >= 0 {
                    AppWinCount[appIdx] = AppWinCount[appIdx] + 1
                    if info.NeedsAttention {
                        AppAttention[appIdx] = 1U
                    }
                    if info.MruSeq >= bestMru[appIdx] {
                        bestMru[appIdx] = info.MruSeq
                        AppLastWinId[appIdx] = info.WindowId
                    }
                }
            }
            i = i + 1
        }
    }

    /// Returns true when <paramref name="info"/> belongs to app slot <paramref name="appIdx"/>.
    /// @param info Compositor window metadata record.
    /// @param appIdx Zero-based app slot index.
    /// @returns True when matched.
    public func WindowBelongsToApp(info BasaltWindowInfo, appIdx int32) bool -> MatchWindowToApp(info) == appIdx

    /// Resolves a package ID string literal to its slot index in <see cref="AppIds"/>.
    /// @param id Package identifier literal.
    /// @returns Zero-based slot index, or `-1` when not registered.
    public func FindAppIndexByLiteral(id string) int32 {
        var len int32 = 0
        while len < id.Length && len < 48 {
            _tmpId[len] = uint8(id[len])
            len = len + 1
        }
        return FindAppIndexBySlice(_tmpId, len)
    }

    /// Copies the ASCII package identifier of <paramref name="appIdx"/> as a string via fixed literal matching for `LaunchApp`.
    /// @param appIdx Zero-based app slot index.
    /// @returns Exact package ID literal for built-in apps, or empty string.
    public func GetAppPackageIdString(appIdx int32) string {
        if appIdx < 0 || appIdx >= AppCount {
            return ""
        }
        if AppIdEqualsLiteral(appIdx, "basalt.terminal") {
            return "basalt.terminal"
        }
        if AppIdEqualsLiteral(appIdx, "basalt.files") {
            return "basalt.files"
        }
        if AppIdEqualsLiteral(appIdx, "basalt.sysmon") {
            return "basalt.sysmon"
        }
        if AppIdEqualsLiteral(appIdx, "basalt.settings") {
            return "basalt.settings"
        }
        if AppIdEqualsLiteral(appIdx, "basalt.sample-desktop-app") {
            return "basalt.sample-desktop-app"
        }
        if AppIdEqualsLiteral(appIdx, "basalt.qoi-inspector") {
            return "basalt.qoi-inspector"
        }
        if AppIdEqualsLiteral(appIdx, "basalt.catalog") {
            return "basalt.catalog"
        }
        return ""
    }

    /// Creates a new Start app folder containing <paramref name="appIdxA"/> and <paramref name="appIdxB"/>.
    /// @param name Folder display name literal.
    /// @param appIdxA First app slot index.
    /// @param appIdxB Second app slot index.
    /// @returns Zero-based folder index, or `-1` when full or invalid.
    public func CreateFolder(name string, appIdxA int32, appIdxB int32) int32 {
        if FolderCount >= MaxFolders || appIdxA < 0 || appIdxB < 0 || appIdxA == appIdxB {
            return -1
        }
        let fIdx = FolderCount
        var len int32 = 0
        let nameBase = fIdx * AppLabelStride
        var i int32 = 0
        while i < name.Length && len < AppLabelStride {
            FolderNames[nameBase + len] = uint8(name[i])
            len = len + 1
            i = i + 1
        }
        FolderNameLens[fIdx] = len
        FolderAppIndices[fIdx * MaxFolderApps] = appIdxA
        FolderAppIndices[(fIdx * MaxFolderApps) + 1] = appIdxB
        FolderAppCounts[fIdx] = 2
        FolderCount = FolderCount + 1
        return fIdx
    }

    /// Removes an app from folder <paramref name="folderIdx"/> and dissolves the folder when fewer than two apps remain.
    /// @param folderIdx Zero-based folder index.
    /// @param appIdx App slot index to remove.
    public func RemoveAppFromFolder(folderIdx int32, appIdx int32) void {
        if folderIdx < 0 || folderIdx >= FolderCount {
            return
        }
        let baseOff = folderIdx * MaxFolderApps
        var cnt = FolderAppCounts[folderIdx]
        var i int32 = 0
        while i < cnt {
            if FolderAppIndices[baseOff + i] == appIdx {
                var k = i
                while (k + 1) < cnt {
                    FolderAppIndices[baseOff + k] = FolderAppIndices[baseOff + k + 1]
                    k = k + 1
                }
                cnt = cnt - 1
                FolderAppCounts[folderIdx] = cnt
                break
            }
            i = i + 1
        }
        if cnt <= 1 {
            var f = folderIdx
            while (f + 1) < FolderCount {
                let dstBase = f * MaxFolderApps
                let srcBase = (f + 1) * MaxFolderApps
                var m int32 = 0
                while m < MaxFolderApps {
                    FolderAppIndices[dstBase + m] = FolderAppIndices[srcBase + m]
                    m = m + 1
                }
                var c int32 = 0
                while c < AppLabelStride {
                    FolderNames[(f * AppLabelStride) + c] = FolderNames[((f + 1) * AppLabelStride) + c]
                    c = c + 1
                }
                FolderNameLens[f] = FolderNameLens[f + 1]
                FolderAppCounts[f] = FolderAppCounts[f + 1]
                f = f + 1
            }
            FolderCount = FolderCount - 1
        }
    }

    /// Returns true when <paramref name="appIdx"/> belongs to any Start folder.
    /// @param appIdx Zero-based app slot index.
    /// @returns True when contained in a folder.
    public func IsAppInAnyFolder(appIdx int32) bool {
        var f int32 = 0
        while f < FolderCount {
            let baseOff = f * MaxFolderApps
            var i int32 = 0
            while i < FolderAppCounts[f] {
                if FolderAppIndices[baseOff + i] == appIdx {
                    return true
                }
                i = i + 1
            }
            f = f + 1
        }
        return false
    }

    /// Appends a notification into history and arms the single live toast when Do Not Disturb is off.
    /// @param text Short ASCII notification text.
    /// @param kind Action category (`0`=info, `1`=network, `2`=focus window).
    /// @param winId Associated window ID or 0.
    /// @param nowTsc Current monotonic TSC timestamp.
    /// @param tscHz Calibrated TSC frequency in Hertz.
    public func PushNotification(text string, kind uint32, winId uint32, nowTsc uint64, tscHz uint64) void {
        let slot = NotifTotal % MaxNotifications
        var len int32 = 0
        let dstOff = slot * NotifTextStride
        var i int32 = 0
        while i < text.Length && len < NotifTextStride {
            NotifTexts[dstOff + len] = uint8(text[i])
            len = len + 1
            i = i + 1
        }
        NotifLens[slot] = len
        NotifKinds[slot] = kind
        NotifWinIds[slot] = winId
        NotifTotal = NotifTotal + 1
        NotifUnread = NotifUnread + 1
        if !DoNotDisturb && tscHz >= 1000000UL {
            ToastVisible = true
            ToastSlot = slot
            ToastExpireTsc = nowTsc + (uint64(NotificationSeconds) * tscHz)
        }
    }

    /// Checks whether the active toast expired and clears it if elapsed.
    /// @param nowTsc Current monotonic TSC timestamp.
    /// @returns True when the toast transitioned from visible to hidden.
    public func TickToast(nowTsc uint64) bool {
        if ToastVisible && ToastExpireTsc != 0UL && nowTsc >= ToastExpireTsc {
            ToastVisible = false
            ToastExpireTsc = 0UL
            return true
        }
        return false
    }

    /// Adds a built-in catalog entry with an explicit display label.
    /// @param id Package identifier literal.
    /// @param label Display label literal.
    /// @param pinned Initial pinned state (`1` or `0`).
    private func AddDefaultApp(id string, label string, pinned uint32) void {
        if AppCount >= MaxApps {
            return
        }
        let slot = AppCount
        var i int32 = 0
        while i < id.Length && i < AppIdStride {
            AppIds[(slot * AppIdStride) + i] = uint8(id[i])
            i = i + 1
        }
        AppIdLens[slot] = i
        var l int32 = 0
        while l < label.Length && l < AppLabelStride {
            AppLabels[(slot * AppLabelStride) + l] = uint8(label[l])
            l = l + 1
        }
        AppLabelLens[slot] = l
        AppPinned[slot] = pinned
        AppWinCount[slot] = 0
        AppLastWinId[slot] = 0U
        AppAttention[slot] = 0U
        AppCount = AppCount + 1
    }

    /// Derives a short display label from the suffix after the last dot in a package ID.
    /// @param slot App slot index.
    private func DeriveLabelFromId(slot int32) void {
        let baseOff = slot * AppIdStride
        let idLen = AppIdLens[slot]
        var start int32 = 0
        var i int32 = 0
        while i < idLen {
            if AppIds[baseOff + i] == 46U {
                start = i + 1
            }
            i = i + 1
        }
        var outLen int32 = 0
        var k = start
        while k < idLen && outLen < AppLabelStride {
            var ch = AppIds[baseOff + k]
            if outLen == 0 && ch >= 97U && ch <= 122U {
                ch = ch - 32U
            }
            AppLabels[(slot * AppLabelStride) + outLen] = ch
            outLen = outLen + 1
            k = k + 1
        }
        AppLabelLens[slot] = outLen
    }

    /// Finds an app slot index matching the ASCII package ID slice in <paramref name="buf"/>.
    /// @param buf Package ID byte array.
    /// @param len Valid length in <paramref name="buf"/>.
    /// @returns Zero-based app slot index, or `-1`.
    private func FindAppIndexBySlice(buf[]uint8, len int32) int32 {
        var i int32 = 0
        while i < AppCount {
            if ShellTheme.SliceEqualsIgnoreCase(AppIds, i * AppIdStride, AppIdLens[i], buf, 0, len) {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Returns true when slot <paramref name="appIdx"/> has package ID matching <paramref name="literal"/>.
    /// @param appIdx Zero-based app slot index.
    /// @param literal Lowercase ASCII package ID literal.
    /// @returns True when matched.
    private func AppIdEqualsLiteral(appIdx int32, literal string) bool {
        let len = AppIdLens[appIdx]
        if len != literal.Length {
            return false
        }
        let baseOff = appIdx * AppIdStride
        var i int32 = 0
        while i < len {
            if AppIds[baseOff + i] != uint8(literal[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Matches a compositor window record to its owning app slot via title prefix.
    /// @param info Compositor window metadata record.
    /// @returns Zero-based app slot index, or `-1` when unmatched.
    private func MatchWindowToApp(info BasaltWindowInfo) int32 {
        let tLen = info.CopyTitleAscii(_tmpTitle, 0, 32)
        if tLen <= 0 {
            return -1
        }
        var a int32 = 0
        while a < AppCount {
            if AppLabelLens[a] > 0 && ShellTheme.SliceStartsWithIgnoreCase(
                _tmpTitle,
                0,
                tLen,
                AppLabels,
                a * AppLabelStride,
                AppLabelLens[a]
            ) {
                return a
            }
            a = a + 1
        }
        let term = FindAppIndexByLiteral("basalt.terminal")
        if term >= 0 &&
            tLen >= 4 &&
            _tmpTitle[0] == 84U &&
            _tmpTitle[1] == 69U &&
            _tmpTitle[2] == 82U &&
            _tmpTitle[3] == 77U {
            return term
        }
        let files = FindAppIndexByLiteral("basalt.files")
        if files >= 0 &&
            tLen >= 5 &&
            _tmpTitle[0] == 70U &&
            _tmpTitle[1] == 73U &&
            _tmpTitle[2] == 76U &&
            _tmpTitle[3] == 69U {
            return files
        }
        let sysm = FindAppIndexByLiteral("basalt.sysmon")
        if sysm >= 0 &&
            tLen >= 6 &&
            _tmpTitle[0] == 83U &&
            _tmpTitle[1] == 89U &&
            _tmpTitle[2] == 83U &&
            _tmpTitle[3] == 77U {
            return sysm
        }
        let sett = FindAppIndexByLiteral("basalt.settings")
        if sett >= 0 &&
            tLen >= 4 &&
            _tmpTitle[0] == 83U &&
            _tmpTitle[1] == 69U &&
            _tmpTitle[2] == 84U &&
            _tmpTitle[3] == 84U {
            return sett
        }
        return -1
    }
}
