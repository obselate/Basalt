package Basalt.Sip.Compositor

import Basalt.Sdk
import Basalt.Sip.Common

/// Manages compositor desktop swapchains, client window Z-ordering, double-buffered scissor damage tracking, Vulkan command recording, and transparent GPU.VK reconnects.
public shared class CompositorScene {
    /// Maximum concurrently tracked compositor client windows.
    public const MaxWindows int32 = 64

    /// Maximum concurrently open windows allowed for an unprivileged client session.
    public const MaxWindowsPerClient int32 = 16

    /// Virtual mapping base for the 64 KB compositor Vulkan command buffer VMO.
    private const CmdBufBase uint64 = 0x0000008002100000UL

    /// Virtual mapping base for the 4 KB compositor timeline semaphore VMO.
    private const TimelineBase uint64 = 0x0000008002110000UL

    /// Virtual scratch mapping base for populating the 4 KB 32x32 cursor sprite VMO.
    private const CursorScratchBase uint64 = 0x0000008002120000UL

    /// Virtual scratch mapping base for writing CompOpListWindows output records.
    private const ListScratchBase uint64 = 0x0000008002130000UL

    /// Byte length of the compositor Vulkan command buffer VMO (64 KB).
    private const CmdBufBytes uint64 = 65536UL

    /// Maximum command-buffer write offset leaving room for the mandatory 16-byte VkCmdEndRendering packet.
    private const CmdBufWriteLimit uint64 = 65520UL

    /// Active desktop scanout width in pixels (640 in CI mode or native GOP width in interactive mode).
    public var ActiveWidth uint32 = VulkanCapsuleProtocol.DesktopWidth

    /// Active desktop scanout height in pixels (480 in CI mode or native GOP height in interactive mode).
    public var ActiveHeight uint32 = VulkanCapsuleProtocol.DesktopHeight

    /// Active desktop scanout stride in bytes.
    public var ActiveStrideBytes uint32 = VulkanCapsuleProtocol.DesktopStrideBytes

    /// Active page-aligned desktop scanout swapchain VMO byte length.
    public var ActiveByteLength uint64 = VulkanCapsuleProtocol.DesktopByteLength

    /// Active integer HiDPI UI scaling factor (2 when ActiveWidth >= 1920, otherwise 1).
    public var UiScale uint32 = 1U

    /// True when running in full-resolution interactive desktop mode rather than 640x480 automated verification mode.
    public var InteractiveMode bool = false

    /// Cumulative composited desktop frame counter.
    public var CompositedFrames uint64 = 0UL

    /// Cumulative count of composited frames that used partial scissor damage tracking instead of full-screen repaint.
    public var PartialDamageFrames uint64 = 0UL

    /// Elapsed TSC cycles spent composing and presenting the most recent desktop frame.
    public var LastFrameCycles uint64 = 0UL

    /// Peak TSC cycles observed across all composited desktop frames since initialization.
    public var MaxFrameCycles uint64 = 0UL

    /// FNV-1a 64-bit digest of the most recently presented desktop scanout frame.
    public var LastFrameHash uint64 = 0UL

    /// Active hardware backend kind reported by GPU.VK.
    public var GpuBackendKind uint32 = 0U

    /// Number of active scanout displays reported by GPU.VK (minimum 1).
    public var DisplayCount uint32 = 1U

    /// Active scanout refresh rate in millihertz reported by GPU.VK.
    public var RefreshMilliHz uint32 = 60000U

    /// Monotonic TSC timestamp of the most recently completed compositor present.
    public var LastPresentTsc uint64 = 0UL

    /// Number of transparent GPU.VK reconnects completed after driver respawns.
    public var GpuReconnectCount uint32 = 0U

    /// Current desktop cursor X coordinate updated by CompOpPointerInput.
    public var CursorX uint32 = 0U

    /// Current desktop cursor Y coordinate updated by CompOpPointerInput.
    public var CursorY uint32 = 0U

    /// One-based identifier of the currently focused compositor window, or 0 if none.
    public var FocusedWindowId uint32 = 0U

    /// One-based identifier of the window currently holding relative pointer capture, or 0 when released.
    public var CapturedWinId uint32 = 0U

    /// Software display dimming brightness percentage clamped to `10..100`.
    public var DisplayBrightness uint32 = 100U

    /// Diagnostic failure code recorded if <see cref="Initialize"/> fails.
    public var LastInitError uint64 = 0UL

    /// Connected Supervisor SUP.DIR directory session.
    private var _dirSession ServiceSession? = nil

    /// Active GPU.VK client service session.
    private var _gpuSession ServiceSession? = nil

    /// Root 640x480 desktop scanout swapchain buffer 0 VMO handle.
    private var _scanoutVmo0 uint64 = 0UL

    /// Root 640x480 desktop scanout swapchain buffer 1 VMO handle.
    private var _scanoutVmo1 uint64 = 0UL

    /// Registered GPU.VK image identifier for scanout buffer 0.
    private var _scanoutImg0 uint32 = 0U

    /// Registered GPU.VK image identifier for scanout buffer 1.
    private var _scanoutImg1 uint32 = 0U

    /// Root 4 KB 32x32 B8G8R8A8 alpha-blended cursor sprite VMO handle used in interactive desktop mode.
    private var _cursorVmo uint64 = 0UL

    /// Registered GPU.VK image identifier for the 32x32 cursor sprite.
    private var _cursorGpuImg uint32 = 0U

    /// Root R8_UNORM anti-aliased glyph atlas VMO handle used in interactive desktop mode.
    private var _fontAtlasVmo uint64 = 0UL

    /// Registered GPU.VK image identifier for the R8_UNORM glyph atlas.
    private var _fontAtlasGpuImg uint32 = 0U

    /// Previous pointer button bitmask used for click and title-bar drag edge detection.
    private var _prevPointerButtons uint32 = 0U

    /// One-based identifier of the window currently hovered by the pointer, or 0.
    private var _hoverWinId uint32 = 0U

    /// Zero-based window slot currently being dragged by its title bar, or -1 when idle.
    private var _dragSlot int32 = -1

    /// Root 16 KB compositor Vulkan command buffer VMO handle.
    private var _cmdVmo uint64 = 0UL

    /// Root 4 KB compositor Vulkan timeline semaphore VMO handle.
    private var _timelineVmo uint64 = 0UL

    /// Registered GPU.VK timeline semaphore identifier.
    private var _gpuTimelineId uint32 = 0U

    /// Monotonic compositor timeline semaphore counter.
    private var _timelineSeq uint64 = 0UL

    /// Per-window active flags.
    private var _winActive[]uint32 = [64]uint32{}

    /// Per-window monotonically assigned non-reused identifiers (0 when slot is inactive).
    private var _winId[]uint32 = [64]uint32{}

    /// Per-window privilege flags (1 when created by a privileged Base OS or `sys.shell` caller).
    private var _winPrivileged[]uint8 = [64]uint8{}

    /// Monotonic generator for non-zero compositor window identifiers.
    private var _nextWindowId uint32 = 1U

    /// Per-window owning client session indices.
    private var _winOwner[]int32 = [64]int32{}

    /// Per-window screen X coordinates.
    private var _winX[]uint32 = [64]uint32{}

    /// Per-window screen Y coordinates.
    private var _winY[]uint32 = [64]uint32{}

    /// Per-window widths in pixels.
    private var _winW[]uint32 = [64]uint32{}

    /// Per-window heights in pixels.
    private var _winH[]uint32 = [64]uint32{}

    /// Per-window Z-order priorities (higher values composite on top).
    private var _winZ[]uint32 = [64]uint32{}

    /// Per-window creation flags (such as WindowFlagChromeless).
    private var _winFlags[]uint32 = [64]uint32{}

    /// Per-window first 8-byte ASCII title chunks.
    private var _winTitle0[]uint64 = [64]uint64{}

    /// Per-window second 8-byte ASCII title chunks.
    private var _winTitle1[]uint64 = [64]uint64{}

    /// Per-window retained client swapchain VMO grants (carrying RightsGrant for GPU re-registration).
    private var _winSurfaceVmo[]uint64 = [64]uint64{}

    /// Per-window swapchain VMO page-aligned byte lengths.
    private var _winByteLen[]uint64 = [64]uint64{}

    /// Per-window swapchain row strides in bytes.
    private var _winStride[]uint32 = [64]uint32{}

    /// Per-window attached swapchain pixel widths (may differ from _winW while client processes a resize event).
    private var _winSurfW[]uint32 = [64]uint32{}

    /// Per-window attached swapchain pixel heights (may differ from _winH while client processes a resize event).
    private var _winSurfH[]uint32 = [64]uint32{}

    /// Per-window GPU.VK registered image identifiers.
    private var _winGpuImg[]uint32 = [64]uint32{}

    /// Per-window maximized state flags (1 when maximized, 0 when normal).
    private var _winMaximized[]uint32 = [64]uint32{}

    /// Per-window saved restore X coordinates captured prior to maximizing.
    private var _winSavedX[]uint32 = [64]uint32{}

    /// Per-window saved restore Y coordinates captured prior to maximizing.
    private var _winSavedY[]uint32 = [64]uint32{}

    /// Per-window saved restore widths captured prior to maximizing.
    private var _winSavedW[]uint32 = [64]uint32{}

    /// Per-window saved restore heights captured prior to maximizing.
    private var _winSavedH[]uint32 = [64]uint32{}

    /// Per-window most recently sent liveness ping nonce (0 when idle).
    private var _winPingNonce[]uint32 = [64]uint32{}

    /// Per-window TSC timestamp when the current pending ping was emitted.
    private var _winPingSentTsc[]uint64 = [64]uint64{}

    /// Per-window most recently echoed liveness pong nonce.
    private var _winLastPongNonce[]uint32 = [64]uint32{}

    /// Monotonic fallback nonce generator for compositor-initiated recovery pings.
    private var _nextPingNonce uint32 = 1U

    /// Pre-sorted active window slot indices ordered ascending by Z-order for zero-allocation frame recording.
    private var _zSortedSlots[]int32 = [64]int32{}

    /// Count of active windows currently stored in <see cref="_zSortedSlots"/>.
    private var _activeWinCount int32 = 0

    /// Per-scanout-buffer dirty flag (index 0 or 1).
    private var _bufDirtyValid[]uint32 = [2]uint32{}

    /// Per-scanout-buffer dirty bounding box left X coordinate.
    private var _bufDirtyX0[]uint32 = [2]uint32{}

    /// Per-scanout-buffer dirty bounding box top Y coordinate.
    private var _bufDirtyY0[]uint32 = [2]uint32{}

    /// Per-scanout-buffer dirty bounding box exclusive right X coordinate.
    private var _bufDirtyX1[]uint32 = [2]uint32{}

    /// Per-scanout-buffer dirty bounding box exclusive bottom Y coordinate.
    private var _bufDirtyY1[]uint32 = [2]uint32{}

    /// Connects to GPU.VK through <paramref name="dirSession"/>, discovers display geometry, and initializes compositor swapchains and resources.
    /// @param dirSession Connected Supervisor SUP.DIR service session.
    /// @param interactive True to enable full-resolution HiDPI desktop chrome, AA font atlas, and cursor overlay.
    /// @returns True when GPU.VK connected and scanout swapchains registered cleanly.
    public func Initialize(dirSession ServiceSession?, interactive bool) bool {
        LastInitError = 0UL
        _dirSession = dirSession
        if dirSession == nil {
            LastInitError = 0xDEAD3C11UL
            return false
        }
        CompositedFrames = 0UL
        PartialDamageFrames = 0UL
        LastFrameCycles = 0UL
        MaxFrameCycles = 0UL
        LastFrameHash = 0UL
        GpuBackendKind = 0U
        GpuReconnectCount = 0U
        _timelineSeq = 0UL
        _activeWinCount = 0
        _prevPointerButtons = 0U
        _hoverWinId = 0U
        _dragSlot = -1
        InteractiveMode = interactive
        CompositorWorkspaceManager.Reset()
        CompositorLayoutEngine.Reset()
        CompositorInputRouter.Reset()

        if !ConnectGpuSessionAndQueryDisplay(out var reqWidth, out var reqHeight) {
            Shutdown()
            return false
        }

        ActiveWidth = VulkanCapsuleProtocol.DesktopWidth
        ActiveHeight = VulkanCapsuleProtocol.DesktopHeight
        if interactive && reqWidth >= 640U && reqHeight >= 480U && reqWidth <= 4096U && reqHeight <= 2160U {
            let candidateBytes = ((uint64(reqWidth) * 4UL * uint64(reqHeight)) + 4095UL) & 0xFFFFFFFFFFFFF000UL
            if candidateBytes <= 67108864UL {
                ActiveWidth = reqWidth
                ActiveHeight = reqHeight
            }
        }
        ActiveStrideBytes = ActiveWidth * 4U
        ActiveByteLength = ((uint64(ActiveStrideBytes) * uint64(ActiveHeight)) + 4095UL) & 0xFFFFFFFFFFFFF000UL
        UiScale = if interactive && ActiveWidth >= 1920U {
            2U
        } else {
            1U
        }
        CursorX = if interactive {
            ActiveWidth / 2U
        } else {
            0U
        }
        CursorY = if interactive {
            ActiveHeight / 2U
        } else {
            0U
        }
        MarkFullScreenDirty()

        var mapped uint64 = 0UL
        var ok bool = SipAbi.VmoCreate(ActiveByteLength, out _scanoutVmo0) == 0L
        if ok {
            ok = SipAbi.VmoCreate(ActiveByteLength, out _scanoutVmo1) == 0L
        }
        if ok {
            ok = SipAbi.VmoCreate(CmdBufBytes, out _cmdVmo) == 0L
        }
        if ok {
            ok = SipAbi.VmoMap(0UL, _cmdVmo, CmdBufBase, 0UL, CmdBufBytes, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if ok {
            ok = SipAbi.VmoCreate(4096UL, out _timelineVmo) == 0L
        }
        if ok {
            ok = SipAbi.VmoMap(0UL, _timelineVmo, TimelineBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if ok && interactive {
            ok = CreateCursorSpriteVmo()
        }
        if ok && interactive {
            ok = CompositorFontAtlas.CreateAtlasVmo(UiScale, out _fontAtlasVmo)
        }
        if !ok {
            LastInitError = 0xDEAD3C14UL
            Shutdown()
            return false
        }

        SipAbi.WriteU64(TimelineBase + 0x00UL, 0UL)
        SipAbi.MemoryFence()

        if !RegisterAllResourcesOnActiveGpuSession(false) {
            Shutdown()
            return false
        }
        return true
    }

    /// Creates a positioned Z-ordered compositor client window and returns its monotonic WindowId.
    /// @param sessionIdx Owning client session index.
    /// @param isPrivileged True when created by a privileged Base OS or `sys.shell` caller.
    /// @param x Screen left X coordinate.
    /// @param y Screen top Y coordinate.
    /// @param w Window width in pixels.
    /// @param h Window height in pixels.
    /// @param zOrder Window Z-order priority.
    /// @param winFlags Window creation flags (such as WindowFlagChromeless).
    /// @param title0 First 8-byte ASCII title chunk.
    /// @param title1 Second 8-byte ASCII title chunk.
    /// @param outWinId Receives the allocated monotonic non-zero WindowId.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func CreateWindow(
        sessionIdx int32,
        isPrivileged bool,
        x uint32,
        y uint32,
        w uint32,
        h uint32,
        zOrder uint32,
        winFlags uint32,
        title0 uint64,
        title1 uint64,
        out outWinId uint32
    ) int32 {
        outWinId = 0U
        let allowSecondary = InteractiveMode && CompositorLayoutEngine.Display1Enabled
        let maxW = if allowSecondary {
            CompositorLayoutEngine.Display1X + CompositorLayoutEngine.Display1W
        } else {
            ActiveWidth
        }
        let maxH = if allowSecondary {
            CompositorLayoutEngine.Display1Y + CompositorLayoutEngine.Display1H
        } else {
            ActiveHeight
        }
        let limX = if maxW > ActiveWidth {
            maxW
        } else {
            ActiveWidth
        }
        let limY = if maxH > ActiveHeight {
            maxH
        } else {
            ActiveHeight
        }
        if w == 0U || h == 0U || w > ActiveWidth || h > ActiveHeight || x >= limX || y >= limY {
            return SipServiceProtocol.RpcErrInvalid
        }
        var slot int32 = -1
        var ownedCount int32 = 0
        var i int32 = 0
        while i < MaxWindows {
            if _winActive[i] == 0U {
                if slot < 0 {
                    slot = i
                }
            } else if _winOwner[i] == sessionIdx {
                ownedCount = ownedCount + 1
            }
            i = i + 1
        }
        if slot < 0 || (!isPrivileged && ownedCount >= MaxWindowsPerClient) {
            return SipServiceProtocol.RpcErrNoSpace
        }

        var assignedId = _nextWindowId
        _nextWindowId = _nextWindowId + 1U
        if _nextWindowId == 0U {
            _nextWindowId = 1U
        }
        if assignedId == 0U {
            assignedId = _nextWindowId
            _nextWindowId = _nextWindowId + 1U
        }

        _winActive[slot] = 1U
        _winId[slot] = assignedId
        _winPrivileged[slot] = if isPrivileged {
            1U
        } else {
            0U
        }
        _winOwner[slot] = sessionIdx
        _winX[slot] = x
        _winY[slot] = y
        _winW[slot] = w
        _winH[slot] = h
        _winZ[slot] = zOrder
        _winFlags[slot] = winFlags
        _winTitle0[slot] = title0
        _winTitle1[slot] = title1
        _winSurfaceVmo[slot] = 0UL
        _winByteLen[slot] = 0UL
        _winStride[slot] = 0U
        _winSurfW[slot] = 0U
        _winSurfH[slot] = 0U
        _winGpuImg[slot] = 0U
        _winMaximized[slot] = 0U
        _winSavedX[slot] = 0U
        _winSavedY[slot] = 0U
        _winSavedW[slot] = 0U
        _winSavedH[slot] = 0U
        _winPingNonce[slot] = 0U
        _winPingSentTsc[slot] = 0UL
        _winLastPongNonce[slot] = 0U
        if (winFlags & VulkanCapsuleProtocol.WindowFlagTrustedOverlay) != 0U {
            let _ = ReleasePointerCapture()
        }
        CompositorWorkspaceManager.InitWindow(slot)
        CompositorLayoutEngine.InitWindow(slot, x, y, w, h)
        RebuildZOrder()
        MarkWindowChromeDirty(slot)
        outWinId = assignedId
        return SipServiceProtocol.RpcOk
    }

    /// Allocates a compositor-owned root swapchain VMO, derives a non-revocable RW client grant, and attaches it to <paramref name="winId"/>.
    /// @param sessionIdx Owning client session index.
    /// @param winId Monotonic window identifier.
    /// @param strideBytes Surface row stride in bytes (4-byte aligned).
    /// @param byteLen Page-aligned surface VMO byte length.
    /// @param newW Optional replacement window width in pixels, or 0 to keep current width.
    /// @param newH Optional replacement window height in pixels, or 0 to keep current height.
    /// @param outClientGrant Receives the attenuated RW+Map+Transfer client VMO grant (without RightsManage).
    /// @returns RpcOk on success, or a negative RPC error code.
    public func AttachServerAllocatedSwapchain(
        sessionIdx int32,
        winId uint32,
        strideBytes uint32,
        byteLen uint64,
        newW uint32,
        newH uint32,
        out outClientGrant uint64
    ) int32 {
        outClientGrant = 0UL
        if winId == 0U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if _winOwner[slot] != sessionIdx {
            return SipServiceProtocol.RpcErrDenied
        }
        let hasNewDims = newW != 0U || newH != 0U
        let targetW = if hasNewDims {
            newW
        } else {
            _winW[slot]
        }
        let targetH = if hasNewDims {
            newH
        } else {
            _winH[slot]
        }
        if targetW == 0U || targetH == 0U || targetW > ActiveWidth || targetH > ActiveHeight {
            return SipServiceProtocol.RpcErrInvalid
        }
        if (strideBytes & 3U) != 0U ||
            uint64(strideBytes) < (uint64(targetW) * 4UL) ||
            (byteLen & 4095UL) != 0UL ||
            byteLen == 0UL ||
            byteLen > 67108864UL {
            return SipServiceProtocol.RpcErrInvalid
        }
        if (uint64(strideBytes) * uint64(targetH)) > byteLen {
            return SipServiceProtocol.RpcErrInvalid
        }

        var rootVmo uint64 = 0UL
        if SipAbi.VmoCreate(byteLen, out rootVmo) != 0L || rootVmo == 0UL {
            return SipServiceProtocol.RpcErrNoSpace
        }
        let clientRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var clientGrant uint64 = 0UL
        if SipAbi.VmoGrant(rootVmo, clientRights, out clientGrant) != 0L || clientGrant == 0UL {
            let _ = SipAbi.CapRevoke(rootVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        let st = AttachSwapchainVmo(sessionIdx, winId, rootVmo, strideBytes, byteLen, newW, newH)
        if st != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(clientGrant, 1UL)
            let _ = SipAbi.CapRevoke(rootVmo, 1UL)
            return st
        }
        outClientGrant = clientGrant
        return SipServiceProtocol.RpcOk
    }

    /// Attaches a client-transferred surface VMO grant to <paramref name="winId"/> and registers it zero-copy with GPU.VK atomically.
    /// @param sessionIdx Owning client session index.
    /// @param winId Monotonic window identifier.
    /// @param surfaceVmo Linearly transferred surface VMO grant carrying RightsGrant.
    /// @param strideBytes Surface row stride in bytes (4-byte aligned).
    /// @param byteLen Page-aligned surface VMO byte length.
    /// @param newW Optional replacement window width in pixels, or 0 to keep current width.
    /// @param newH Optional replacement window height in pixels, or 0 to keep current height.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func AttachSwapchainVmo(
        sessionIdx int32,
        winId uint32,
        surfaceVmo uint64,
        strideBytes uint32,
        byteLen uint64,
        newW uint32,
        newH uint32
    ) int32 {
        if winId == 0U || surfaceVmo == 0UL {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if _winOwner[slot] != sessionIdx {
            return SipServiceProtocol.RpcErrDenied
        }
        let hasNewDims = newW != 0U || newH != 0U
        let targetW = if hasNewDims {
            newW
        } else {
            _winW[slot]
        }
        let targetH = if hasNewDims {
            newH
        } else {
            _winH[slot]
        }
        if targetW == 0U || targetH == 0U || targetW > ActiveWidth || targetH > ActiveHeight {
            return SipServiceProtocol.RpcErrInvalid
        }
        if (strideBytes & 3U) != 0U || uint64(strideBytes) < (uint64(targetW) * 4UL) || (byteLen & 4095UL) != 0UL {
            return SipServiceProtocol.RpcErrInvalid
        }
        if (uint64(strideBytes) * uint64(targetH)) > byteLen {
            return SipServiceProtocol.RpcErrInvalid
        }

        let oldVmo = _winSurfaceVmo[slot]
        let oldStride = _winStride[slot]
        let oldByteLen = _winByteLen[slot]
        let oldSurfW = _winSurfW[slot]
        let oldSurfH = _winSurfH[slot]
        let oldGpuImg = _winGpuImg[slot]

        _winSurfaceVmo[slot] = surfaceVmo
        _winStride[slot] = strideBytes
        _winByteLen[slot] = byteLen
        _winSurfW[slot] = targetW
        _winSurfH[slot] = targetH

        var imgId uint32 = 0U
        var st = RegisterWindowSurfaceOnGpu(slot, out imgId)
        if st == SipServiceProtocol.RpcErrPeerClosed {
            if ConnectAndRegisterGpuResources(true) {
                if _winGpuImg[slot] != 0U {
                    imgId = _winGpuImg[slot]
                    st = SipServiceProtocol.RpcOk
                } else {
                    st = RegisterWindowSurfaceOnGpu(slot, out imgId)
                }
            }
        }
        if st != SipServiceProtocol.RpcOk {
            _winSurfaceVmo[slot] = oldVmo
            _winStride[slot] = oldStride
            _winByteLen[slot] = oldByteLen
            _winSurfW[slot] = oldSurfW
            _winSurfH[slot] = oldSurfH
            _winGpuImg[slot] = oldGpuImg
            return st
        }

        _winGpuImg[slot] = imgId
        if oldGpuImg != 0U && oldGpuImg != imgId {
            UnregisterGpuImageBestEffort(oldGpuImg)
        }
        if oldVmo != 0UL {
            let _ = SipAbi.CapRevoke(oldVmo, 1UL)
        }
        if hasNewDims && (targetW != _winW[slot] || targetH != _winH[slot]) {
            MarkWindowChromeDirty(slot)
            _winW[slot] = targetW
            _winH[slot] = targetH
        }
        MarkWindowChromeDirty(slot)
        return SipServiceProtocol.RpcOk
    }

    /// Composites damaged regions of all active windows in Z-order onto the next double-buffered scanout image and presents it via GPU.VK.
    /// @param sessionIdx Calling client session index.
    /// @param winId Target window identifier triggering presentation.
    /// @param presentFlags Present flags forwarded to VkOpPresentScanout (such as PresentFlagMirrorGop, PresentFlagForceGopOnly, or PresentFlagSkipHash).
    /// @param dirtyXYPacked Optional window-local dirty origin (low 32 bits X, high 32 bits Y).
    /// @param dirtyWHPacked Optional window-local dirty extent (low 32 bits W, high 32 bits H, or 0 for full window chrome damage).
    /// @param outFrameSeq Receives the updated composited desktop frame sequence number.
    /// @param outFrameHash Receives the 64-bit FNV-1a digest of the composited 640x480 desktop frame, or 0 when PresentFlagSkipHash is set.
    /// @param outDmaCmds Receives cumulative hardware VirtIO GPU DMA command count.
    /// @param outTimelineVal Receives the updated compositor timeline semaphore value.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func PresentDesktop(
        sessionIdx int32,
        winId uint32,
        presentFlags uint32,
        dirtyXYPacked uint64,
        dirtyWHPacked uint64,
        out outFrameSeq uint64,
        out outFrameHash uint64,
        out outDmaCmds uint64,
        out outTimelineVal uint64
    ) int32 {
        outFrameSeq = 0UL
        outFrameHash = 0UL
        outDmaCmds = 0UL
        outTimelineVal = 0UL

        if winId == 0U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if _winOwner[slot] != sessionIdx {
            return SipServiceProtocol.RpcErrDenied
        }

        if dirtyWHPacked != 0UL {
            let subX = uint32(dirtyXYPacked & 0xFFFFFFFFUL)
            let subY = uint32(dirtyXYPacked >> 32)
            let subW = uint32(dirtyWHPacked & 0xFFFFFFFFUL)
            let subH = uint32(dirtyWHPacked >> 32)
            if subW > 0U && subH > 0U && subX < _winW[slot] && subY < _winH[slot] {
                var endX = subX + subW
                if endX > _winW[slot] || endX < subX {
                    endX = _winW[slot]
                }
                var endY = subY + subH
                if endY > _winH[slot] || endY < subY {
                    endY = _winH[slot]
                }
                MarkRectDirty(_winX[slot] + subX, _winY[slot] + subY, _winX[slot] + endX, _winY[slot] + endY)
            } else {
                MarkWindowChromeDirty(slot)
            }
        } else {
            MarkWindowChromeDirty(slot)
        }

        var st = ComposeAndPresentOnce(
            presentFlags,
            out outFrameSeq,
            out outFrameHash,
            out outDmaCmds,
            out outTimelineVal
        )
        if st == SipServiceProtocol.RpcErrDenied && PruneRevokedWindowSurfaces() {
            MarkFullScreenDirty()
            st = ComposeAndPresentOnce(
                presentFlags,
                out outFrameSeq,
                out outFrameHash,
                out outDmaCmds,
                out outTimelineVal
            )
        }
        if st == SipServiceProtocol.RpcErrPeerClosed {
            if ConnectAndRegisterGpuResources(true) {
                st = ComposeAndPresentOnce(
                    presentFlags,
                    out outFrameSeq,
                    out outFrameHash,
                    out outDmaCmds,
                    out outTimelineVal
                )
            }
        }
        return st
    }

    /// Destroys a client window and releases its GPU.VK image registration and retained swapchain VMO grant.
    /// @param sessionIdx Calling client session index, or -1 for forced teardown.
    /// @param winId One-based window identifier (1..8).
    /// @returns RpcOk on success, or a negative RPC error code.
    public func DestroyWindow(sessionIdx int32, winId uint32) int32 {
        if winId == 0U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if sessionIdx >= 0 && _winOwner[slot] != sessionIdx {
            return SipServiceProtocol.RpcErrDenied
        }
        if _winGpuImg[slot] != 0U {
            UnregisterGpuImageBestEffort(_winGpuImg[slot])
            _winGpuImg[slot] = 0U
        }
        if _winSurfaceVmo[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_winSurfaceVmo[slot], 1UL)
            _winSurfaceVmo[slot] = 0UL
        }
        MarkWindowChromeDirty(slot)
        if InteractiveMode && !CompositorInlineChrome.IsServerFrameless(_winFlags[slot]) {
            let groupKey = CompositorWorkspaceManager.GetWindowAppGroup(slot)
            let memKey = if groupKey != 0UL {
                groupKey
            } else {
                _winTitle0[slot]
            }
            let isMax = CompositorLayoutEngine.GetWindowState(slot) == VulkanCapsuleProtocol.WindowStateMaximized
            CompositorLayoutEngine.RecordPlacement(memKey, _winX[slot], _winY[slot], _winW[slot], _winH[slot], isMax)
        }
        CompositorWorkspaceManager.ResetWindow(slot)
        CompositorLayoutEngine.ResetWindow(slot)
        _winActive[slot] = 0U
        _winId[slot] = 0U
        _winPrivileged[slot] = 0U
        _winOwner[slot] = -1
        _winX[slot] = 0U
        _winY[slot] = 0U
        _winW[slot] = 0U
        _winH[slot] = 0U
        _winZ[slot] = 0U
        _winFlags[slot] = 0U
        _winTitle0[slot] = 0UL
        _winTitle1[slot] = 0UL
        _winByteLen[slot] = 0UL
        _winStride[slot] = 0U
        _winSurfW[slot] = 0U
        _winSurfH[slot] = 0U
        _winMaximized[slot] = 0U
        _winSavedX[slot] = 0U
        _winSavedY[slot] = 0U
        _winSavedW[slot] = 0U
        _winSavedH[slot] = 0U
        _winPingNonce[slot] = 0U
        _winPingSentTsc[slot] = 0UL
        _winLastPongNonce[slot] = 0U
        if CapturedWinId == winId {
            let _ = ReleasePointerCapture()
        }
        if _dragSlot == slot {
            _dragSlot = -1
        }
        if _hoverWinId == winId {
            _hoverWinId = 0U
        }
        let wasFocused = FocusedWindowId == winId
        if wasFocused {
            FocusedWindowId = 0U
        }
        RebuildZOrder()
        if wasFocused && InteractiveMode {
            RestoreFallbackFocusAfterHide(slot)
        }
        return SipServiceProtocol.RpcOk
    }

    /// Releases every window owned by <paramref name="sessionIdx"/>, or all windows when negative.
    /// @param sessionIdx Target client session index, or -1 for full shutdown.
    public func DestroyAllWindowsForSession(sessionIdx int32) void {
        var i int32 = 0
        while i < MaxWindows {
            if _winActive[i] != 0U {
                if sessionIdx < 0 || _winOwner[i] == sessionIdx {
                    let _ = DestroyWindow(-1, _winId[i])
                }
            }
            i = i + 1
        }
    }

    /// Counts currently active client windows across all sessions.
    /// @returns Active window count in the range 0..8.
    public func CountActiveWindows() uint64 {
        var count uint64 = 0UL
        var i int32 = 0
        while i < MaxWindows {
            if _winActive[i] != 0U {
                count = count + 1UL
            }
            i = i + 1
        }
        return count
    }

    /// Unregisters all GPU.VK resources, disconnects from GPU.VK, and destroys all compositor root VMOs cleanly.
    public func Shutdown() void {
        DestroyAllWindowsForSession(-1)
        if let gpu = _gpuSession {
            if _scanoutImg0 != 0U {
                UnregisterGpuImageBestEffort(_scanoutImg0)
                _scanoutImg0 = 0U
            }
            if _scanoutImg1 != 0U {
                UnregisterGpuImageBestEffort(_scanoutImg1)
                _scanoutImg1 = 0U
            }
            if _cursorGpuImg != 0U {
                UnregisterGpuImageBestEffort(_cursorGpuImg)
                _cursorGpuImg = 0U
            }
            if _fontAtlasGpuImg != 0U {
                UnregisterGpuImageBestEffort(_fontAtlasGpuImg)
                _fontAtlasGpuImg = 0U
            }
            if _gpuTimelineId != 0U {
                let _ = gpu.Call(VulkanCapsuleProtocol.VkOpDestroyTimelineSemaphore, 0U, uint64(_gpuTimelineId))
                _gpuTimelineId = 0U
            }
        }
        CloseGpuSession()

        if _timelineVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _timelineVmo, TimelineBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_timelineVmo, 1UL)
            _timelineVmo = 0UL
        }
        if _cmdVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _cmdVmo, CmdBufBase, 0UL, CmdBufBytes)
            let _ = SipAbi.CapRevoke(_cmdVmo, 1UL)
            _cmdVmo = 0UL
        }
        if _scanoutVmo0 != 0UL {
            let _ = SipAbi.CapRevoke(_scanoutVmo0, 1UL)
            _scanoutVmo0 = 0UL
        }
        if _scanoutVmo1 != 0UL {
            let _ = SipAbi.CapRevoke(_scanoutVmo1, 1UL)
            _scanoutVmo1 = 0UL
        }
        if _cursorVmo != 0UL {
            let _ = SipAbi.CapRevoke(_cursorVmo, 1UL)
            _cursorVmo = 0UL
        }
        if _fontAtlasVmo != 0UL {
            let _ = SipAbi.CapRevoke(_fontAtlasVmo, 1UL)
            _fontAtlasVmo = 0UL
        }
    }

    /// Composites and presents any currently accumulated desktop, cursor, or window damage rectangles.
    /// @param presentFlags Present flags forwarded to VkOpPresentScanout.
    /// @param outFrameSeq Receives the updated desktop frame sequence number.
    /// @param outFrameHash Receives the frame digest, or 0 when PresentFlagSkipHash is set.
    /// @param outDmaCmds Receives cumulative GPU present count.
    /// @param outLastCycles Receives elapsed TSC cycles for this composited frame.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func PresentCurrentDesktop(
        presentFlags uint32,
        out outFrameSeq uint64,
        out outFrameHash uint64,
        out outDmaCmds uint64,
        out outLastCycles uint64
    ) int32 {
        outFrameSeq = CompositedFrames
        outFrameHash = 0UL
        outDmaCmds = 0UL
        outLastCycles = LastFrameCycles
        let backIdx = int32(CompositedFrames & 1UL)
        if _bufDirtyValid[backIdx] == 0U {
            return SipServiceProtocol.RpcOk
        }
        var tlVal uint64 = 0UL
        var st = ComposeAndPresentOnce(presentFlags, out outFrameSeq, out outFrameHash, out outDmaCmds, out tlVal)
        if st == SipServiceProtocol.RpcErrDenied && PruneRevokedWindowSurfaces() {
            MarkFullScreenDirty()
            st = ComposeAndPresentOnce(presentFlags, out outFrameSeq, out outFrameHash, out outDmaCmds, out tlVal)
        }
        if st == SipServiceProtocol.RpcErrPeerClosed {
            if ConnectAndRegisterGpuResources(true) {
                st = ComposeAndPresentOnce(presentFlags, out outFrameSeq, out outFrameHash, out outDmaCmds, out tlVal)
            }
        }
        outLastCycles = LastFrameCycles
        return st
    }

    /// Writes 64-byte active window descriptor records into a caller-transferred 4 KB output VMO grant.
    /// @param outVmoGrant Caller-transferred writable 4 KB VMO grant.
    /// @param outCount Receives the number of 64-byte active window records written.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func ListWindows(outVmoGrant uint64, out outCount uint64) int32 {
        outCount = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmoGrant, ListScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        SipAbi.MemZero(ListScratchBase, 4096UL)
        var count uint64 = 0UL
        var i int32 = 0
        while i < MaxWindows && count < 64UL {
            if _winActive[i] != 0U {
                let dst = ListScratchBase + (count * 64UL)
                let winId = _winId[i]
                SipAbi.WriteU32(dst + 0x00UL, winId)
                SipAbi.WriteU32(dst + 0x04UL, _winX[i])
                SipAbi.WriteU32(dst + 0x08UL, _winY[i])
                SipAbi.WriteU32(dst + 0x0CUL, _winW[i])
                SipAbi.WriteU32(dst + 0x10UL, _winH[i])
                SipAbi.WriteU32(dst + 0x14UL, _winZ[i])
                SipAbi.WriteU32(dst + 0x18UL, _winFlags[i])
                SipAbi.WriteU32(
                    dst + 0x1CUL,
                    if FocusedWindowId == winId {
                        1U
                    } else {
                        0U
                    }
                )
                SipAbi.WriteU64(dst + 0x20UL, _winTitle0[i])
                SipAbi.WriteU64(dst + 0x28UL, _winTitle1[i])
                let st = CompositorLayoutEngine.GetWindowState(i)
                let ws = CompositorWorkspaceManager.GetWindowWorkspace(i)
                let pin = CompositorWorkspaceManager.GetWindowPin(i)
                let parent = CompositorWorkspaceManager.GetWindowParent(i)
                var metaFlags uint32 = 0U
                if CompositorWorkspaceManager.GetWindowAttention(i) {
                    metaFlags = metaFlags | VulkanCapsuleProtocol.WindowMetaFlagAttention
                }
                if (_winFlags[i] & VulkanCapsuleProtocol.WindowFlagAlwaysOnTop) != 0U {
                    metaFlags = metaFlags | VulkanCapsuleProtocol.WindowMetaFlagAlwaysOnTop
                }
                if st == VulkanCapsuleProtocol.WindowStateMinimized {
                    metaFlags = metaFlags | VulkanCapsuleProtocol.WindowMetaFlagMinimized
                }
                if CompositorLayoutEngine.IsWindowDisplaced(i) {
                    metaFlags = metaFlags | VulkanCapsuleProtocol.WindowMetaFlagDisplaced
                }
                SipAbi.WriteU32(dst + 0x30UL, VulkanCapsuleProtocol.PackWindowMeta(st, ws, pin, parent, metaFlags))
                SipAbi.WriteU32(dst + 0x34UL, CompositorWorkspaceManager.GetWindowMruSeq(i))
                SipAbi.WriteU64(dst + 0x38UL, CompositorWorkspaceManager.GetWindowAppGroup(i))
                count = count + 1UL
            }
            i = i + 1
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, ListScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        outCount = count
        return SipServiceProtocol.RpcOk
    }

    /// Focuses and raises <paramref name="winId"/> above all other non-chromeless windows.
    /// @param sessionIdx Calling client session index, or -1 for privileged callers.
    /// @param winId One-based window identifier.
    /// @param outNewZ Receives the updated Z-order value.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func FocusWindow(sessionIdx int32, winId uint32, out outNewZ uint64) int32 {
        outNewZ = 0UL
        if winId == 0U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if sessionIdx >= 0 && _winOwner[slot] != sessionIdx {
            return SipServiceProtocol.RpcErrDenied
        }
        if InteractiveMode && sessionIdx >= 0 && FocusedWindowId != 0U {
            let curFocusSlot = FindWindowSlot(FocusedWindowId)
            if curFocusSlot >= 0 && _winOwner[curFocusSlot] != sessionIdx {
                CompositorWorkspaceManager.SetAttention(slot, true)
                outNewZ = uint64(_winZ[slot])
                return SipServiceProtocol.RpcOk
            }
        }
        var maxNormalZ uint32 = 0U
        var maxCount int32 = 0
        var i int32 = 0
        while i < MaxWindows {
            if _winActive[i] != 0U && (_winFlags[i] & VulkanCapsuleProtocol.WindowFlagChromeless) == 0U {
                if _winZ[i] > maxNormalZ {
                    maxNormalZ = _winZ[i]
                    maxCount = 1
                } else if _winZ[i] == maxNormalZ {
                    maxCount = maxCount + 1
                }
            }
            i = i + 1
        }
        let prevFocused = FocusedWindowId
        FocusedWindowId = winId
        if (_winFlags[slot] & VulkanCapsuleProtocol.WindowFlagChromeless) == 0U {
            let alreadyTop = _winZ[slot] == maxNormalZ && maxCount == 1
            if !alreadyTop {
                if maxNormalZ >= 0xFFFFFFF0U {
                    NormalizeZOrders()
                    maxNormalZ = uint32(_activeWinCount)
                }
                _winZ[slot] = maxNormalZ + 1U
                RebuildZOrder()
            }
        }
        if prevFocused != winId {
            if CapturedWinId == prevFocused {
                let _ = ReleasePointerCapture()
            }
            let prevSlot = FindWindowSlot(prevFocused)
            if prevSlot >= 0 {
                MarkWindowChromeDirty(prevSlot)
                CompositorEventHub.Enqueue(
                    _winOwner[prevSlot],
                    prevFocused,
                    VulkanCapsuleProtocol.CompEventFocusChanged,
                    0U,
                    0U,
                    0U,
                    0U
                )
            }
            CompositorEventHub.Enqueue(
                _winOwner[slot],
                winId,
                VulkanCapsuleProtocol.CompEventFocusChanged,
                1U,
                0U,
                0U,
                0U
            )
        }
        if InteractiveMode {
            CompositorWorkspaceManager.TouchFocus(slot)
        }
        MarkWindowChromeDirty(slot)
        outNewZ = uint64(_winZ[slot])
        return SipServiceProtocol.RpcOk
    }

    /// Moves <paramref name="winId"/> to screen coordinates (<paramref name="newX"/>, <paramref name="newY"/>) clamped to the active desktop.
    /// @param sessionIdx Calling client session index, or -1 for privileged callers.
    /// @param winId One-based window identifier.
    /// @param newX Target left X coordinate.
    /// @param newY Target top Y coordinate.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func MoveWindow(sessionIdx int32, winId uint32, newX uint32, newY uint32) int32 {
        if winId == 0U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if sessionIdx >= 0 && _winOwner[slot] != sessionIdx {
            return SipServiceProtocol.RpcErrDenied
        }
        var clampedX = newX
        var clampedY = newY
        if InteractiveMode {
            CompositorLayoutEngine.ClampWindowPosition(newX, newY, _winW[slot], out clampedX, out clampedY)
        } else {
            if (uint64(clampedX) + 64UL) > uint64(ActiveWidth) {
                clampedX = if ActiveWidth > 64U {
                    ActiveWidth - 64U
                } else {
                    0U
                }
            }
            if (uint64(clampedY) + 32UL) > uint64(ActiveHeight) {
                clampedY = if ActiveHeight > 32U {
                    ActiveHeight - 32U
                } else {
                    0U
                }
            }
        }
        let moved = clampedX != _winX[slot] || clampedY != _winY[slot]
        MarkWindowChromeDirty(slot)
        _winX[slot] = clampedX
        _winY[slot] = clampedY
        if moved {
            _winMaximized[slot] = 0U
            if InteractiveMode {
                CompositorLayoutEngine.ClearDisplaced(slot)
                CompositorLayoutEngine.UpdateFloatingBounds(slot, clampedX, clampedY, _winW[slot], _winH[slot])
            }
        }
        MarkWindowChromeDirty(slot)
        if moved {
            CompositorEventHub.Enqueue(
                _winOwner[slot],
                winId,
                VulkanCapsuleProtocol.CompEventMoved,
                clampedX,
                clampedY,
                0U,
                0U
            )
        }
        return SipServiceProtocol.RpcOk
    }

    /// Updates the visible width and height of <paramref name="winId"/> clamped to the active desktop bounds.
    /// @param sessionIdx Calling client session index, or -1 for privileged callers.
    /// @param winId One-based window identifier.
    /// @param newW Requested visible width in pixels.
    /// @param newH Requested visible height in pixels.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func ResizeWindow(sessionIdx int32, winId uint32, newW uint32, newH uint32) int32 {
        if winId == 0U || newW < 64U || newH < 48U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if sessionIdx >= 0 && _winOwner[slot] != sessionIdx {
            return SipServiceProtocol.RpcErrDenied
        }
        if newW > ActiveWidth || newH > ActiveHeight {
            return SipServiceProtocol.RpcErrInvalid
        }
        let changed = newW != _winW[slot] || newH != _winH[slot]
        MarkWindowChromeDirty(slot)
        _winW[slot] = newW
        _winH[slot] = newH
        if changed && InteractiveMode {
            CompositorLayoutEngine.ClearDisplaced(slot)
            CompositorLayoutEngine.UpdateFloatingBounds(slot, _winX[slot], _winY[slot], newW, newH)
        }
        MarkWindowChromeDirty(slot)
        if changed {
            CompositorEventHub.Enqueue(
                _winOwner[slot],
                winId,
                VulkanCapsuleProtocol.CompEventResized,
                newW,
                newH,
                UiScale,
                0U
            )
        }
        return SipServiceProtocol.RpcOk
    }

    /// Updates the inline 16-byte ASCII title of <paramref name="winId"/> and marks its chrome dirty.
    /// @param sessionIdx Calling client session index, or -1 for privileged callers.
    /// @param winId One-based window identifier.
    /// @param title0 First 8-byte little-endian ASCII title word.
    /// @param title1 Second 8-byte little-endian ASCII title word.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func SetWindowTitle(sessionIdx int32, winId uint32, title0 uint64, title1 uint64) int32 {
        if winId == 0U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if sessionIdx >= 0 && _winOwner[slot] != sessionIdx {
            return SipServiceProtocol.RpcErrDenied
        }
        _winTitle0[slot] = title0
        _winTitle1[slot] = title1
        MarkWindowChromeDirty(slot)
        return SipServiceProtocol.RpcOk
    }

    /// Switches the active interactive desktop chrome theme preset and schedules a full repaint.
    /// @param themeId Built-in theme identifier (CompThemeSlateDark, CompThemeMidnightIndigo, or CompThemeGraphiteLight).
    /// @returns RpcOk on success, or RpcErrInvalid when <paramref name="themeId"/> is unknown.
    public func SetTheme(themeId uint32) int32 {
        if !CompositorTheme.SetTheme(themeId) {
            return SipServiceProtocol.RpcErrInvalid
        }
        MarkFullScreenDirty()
        return SipServiceProtocol.RpcOk
    }

    /// Records the clipped deterministic multi-window desktop scene command stream for the active dirty scissor, submits it to GPU.VK, and presents the scanout rectangle.
    /// @param presentFlags Present flags passed to VkOpPresentScanout.
    /// @param outFrameSeq Receives the updated frame sequence number.
    /// @param outFrameHash Receives the 64-bit FNV-1a desktop frame digest, or 0 when PresentFlagSkipHash is set.
    /// @param outDmaCmds Receives hardware VirtIO GPU DMA command count.
    /// @param outTimelineVal Receives updated timeline semaphore value.
    /// @returns RpcOk on success, or RpcErrPeerClosed / another negative error code.
    private func ComposeAndPresentOnce(
        presentFlags uint32,
        out outFrameSeq uint64,
        out outFrameHash uint64,
        out outDmaCmds uint64,
        out outTimelineVal uint64
    ) int32 {
        outFrameSeq = 0UL
        outFrameHash = 0UL
        outDmaCmds = 0UL
        outTimelineVal = 0UL
        let gpu = _gpuSession
        if gpu == nil || _scanoutImg0 == 0U || _scanoutImg1 == 0U || _gpuTimelineId == 0U {
            return SipServiceProtocol.RpcErrPeerClosed
        }

        let tStart = SipAbi.ReadTsc()
        let backIdx = int32(CompositedFrames & 1UL)
        let targetImgId = if backIdx == 0 {
            _scanoutImg0
        } else {
            _scanoutImg1
        }

        var scX0 uint32 = 0U
        var scY0 uint32 = 0U
        var scX1 uint32 = ActiveWidth
        var scY1 uint32 = ActiveHeight
        if _bufDirtyValid[backIdx] != 0U {
            scX0 = _bufDirtyX0[backIdx]
            scY0 = _bufDirtyY0[backIdx]
            scX1 = _bufDirtyX1[backIdx]
            scY1 = _bufDirtyY1[backIdx]
        }
        let dirtyW = scX1 - scX0
        let dirtyH = scY1 - scY0
        let isFull = scX0 == 0U && scY0 == 0U && dirtyW == ActiveWidth && dirtyH == ActiveHeight

        var cursor uint64 = 0UL
        if InteractiveMode {
            cursor = VulkanCapsuleProtocol.WriteCmdBeginRendering(
                CmdBufBase,
                cursor,
                targetImgId,
                0U,
                CompositorTheme.WallpaperTop()
            )
            if (cursor + 24UL) <= CmdBufWriteLimit {
                cursor = VulkanCapsuleProtocol.WriteCmdSetScissor(CmdBufBase, cursor, scX0, scY0, dirtyW, dirtyH)
            }
            if (cursor + 48UL) <= CmdBufWriteLimit {
                cursor = VulkanCapsuleProtocol.WriteCmdDrawLinearGradientRect(
                    CmdBufBase,
                    cursor,
                    0,
                    0,
                    ActiveWidth,
                    ActiveHeight,
                    CompositorTheme.WallpaperTop(),
                    CompositorTheme.WallpaperBottom(),
                    0U,
                    0U
                )
            }
        } else {
            let bgColor = 0xFF141A24U
            if isFull {
                cursor = VulkanCapsuleProtocol.WriteCmdBeginRendering(CmdBufBase, cursor, targetImgId, 1U, bgColor)
            } else {
                cursor = VulkanCapsuleProtocol.WriteCmdBeginRendering(CmdBufBase, cursor, targetImgId, 0U, bgColor)
                cursor = VulkanCapsuleProtocol.WriteCmdClearColorRect(
                    CmdBufBase,
                    cursor,
                    scX0,
                    scY0,
                    dirtyW,
                    dirtyH,
                    bgColor
                )
            }
            EmitClippedClearRect(ref cursor, 0U, 0U, 640U, 24U, scX0, scY0, scX1, scY1, 0xFF1E293BU)
            EmitClippedClearRect(ref cursor, 0U, 23U, 640U, 1U, scX0, scY0, scX1, scY1, 0xFF38BDF8U)
        }

        let activeWs = CompositorWorkspaceManager.ActiveWorkspace
        let trustedSlot = if InteractiveMode {
            CompositorWorkspaceManager.GetActiveTrustedOverlaySlot()
        } else {
            -1
        }
        let hideOpenEdge = InteractiveMode &&
            (
            CompositorLayoutEngine.HasFullscreenOnWorkspace(activeWs) ||
                (
                CompositorLayoutEngine.HasMaximizedOrFullscreenOnWorkspace(activeWs) &&
                    !CompositorLayoutEngine.OpenEdgeRevealed
            )
        )
        let borderPx = if InteractiveMode {
            CompositorInlineChrome.BorderPx(UiScale)
        } else {
            2U
        }
        let titleBarH = if InteractiveMode {
            CompositorInlineChrome.TitleBarH(UiScale)
        } else {
            18U
        }
        let chromeTop = titleBarH + borderPx

        var idx int32 = 0
        while idx < _activeWinCount {
            let slot = _zSortedSlots[idx]
            idx = idx + 1

            let wx = _winX[slot]
            let wy = _winY[slot]
            let ww = _winW[slot]
            let wh = _winH[slot]
            let winFlags = _winFlags[slot]
            let isChromeless = (winFlags & VulkanCapsuleProtocol.WindowFlagChromeless) != 0U

            if InteractiveMode {
                let isOverlay = (
                    winFlags & (
                        VulkanCapsuleProtocol.WindowFlagTrustedOverlay | VulkanCapsuleProtocol.WindowFlagShellOverlay
                    )
                ) != 0U
                if !isOverlay && CompositorWorkspaceManager.GetWindowWorkspace(slot) != activeWs {
                    continue
                }
                if CompositorLayoutEngine.GetWindowState(slot) == VulkanCapsuleProtocol.WindowStateMinimized {
                    continue
                }
                if (winFlags & VulkanCapsuleProtocol.WindowFlagShellOverlay) != 0U && hideOpenEdge {
                    continue
                }
                if slot == trustedSlot {
                    CompositorInlineChrome.EmitDimScrim(
                        CmdBufBase,
                        ref cursor,
                        CmdBufWriteLimit,
                        0U,
                        0U,
                        ActiveWidth,
                        ActiveHeight,
                        true
                    )
                }
                let isFocused = FocusedWindowId == _winId[slot]
                let winState = CompositorLayoutEngine.GetWindowState(slot)
                CompositorInlineChrome.EmitInlineWindowChrome(
                    CmdBufBase,
                    ref cursor,
                    CmdBufWriteLimit,
                    _fontAtlasGpuImg,
                    wx,
                    wy,
                    ww,
                    wh,
                    winFlags,
                    winState,
                    isFocused,
                    _winTitle0[slot],
                    _winTitle1[slot],
                    scX0,
                    scY0,
                    scX1,
                    scY1,
                    UiScale
                )
            } else if !isChromeless {
                let bx = if wx >= borderPx {
                    wx - borderPx
                } else {
                    0U
                }
                let by = if wy >= chromeTop {
                    wy - chromeTop
                } else {
                    0U
                }
                let bxEnd = wx + ww + borderPx
                let byEnd = wy + wh + borderPx
                if bxEnd <= scX0 || bx >= scX1 || byEnd <= scY0 || by >= scY1 {
                    continue
                }
                let ty = if wy >= titleBarH {
                    wy - titleBarH
                } else {
                    0U
                }
                let th = wy - ty
                EmitClippedClearRect(ref cursor, bx, by, bxEnd - bx, byEnd - by, scX0, scY0, scX1, scY1, 0xFF334155U)
                if th > 0U {
                    EmitClippedClearRect(ref cursor, wx, ty, ww, th, scX0, scY0, scX1, scY1, 0xFF0F172AU)
                }
                if wy >= 13U {
                    EmitClippedClearRect(ref cursor, wx + 4U, wy - 13U, 24U, 8U, scX0, scY0, scX1, scY1, 0xFF38BDF8U)
                }
            } else {
                if (wx + ww) <= scX0 || wx >= scX1 || (wy + wh) <= scY0 || wy >= scY1 {
                    continue
                }
            }
            if _winGpuImg[slot] != 0U {
                let blitW = if _winSurfW[slot] > 0U && _winSurfW[slot] < ww {
                    _winSurfW[slot]
                } else {
                    ww
                }
                let blitH = if _winSurfH[slot] > 0U && _winSurfH[slot] < wh {
                    _winSurfH[slot]
                } else {
                    wh
                }
                let cx0 = if wx > scX0 {
                    wx
                } else {
                    scX0
                }
                let cy0 = if wy > scY0 {
                    wy
                } else {
                    scY0
                }
                let wxEnd = wx + blitW
                let wyEnd = wy + blitH
                let cx1 = if wxEnd < scX1 {
                    wxEnd
                } else {
                    scX1
                }
                let cy1 = if wyEnd < scY1 {
                    wyEnd
                } else {
                    scY1
                }
                if cx0 < cx1 && cy0 < cy1 && (cursor + 40UL) <= CmdBufWriteLimit {
                    let blendMode = if InteractiveMode &&
                        (winFlags & VulkanCapsuleProtocol.WindowFlagTransparent) != 0U {
                        1U
                    } else {
                        0U
                    }
                    cursor = VulkanCapsuleProtocol.WriteCmdBlitImage(
                        CmdBufBase,
                        cursor,
                        _winGpuImg[slot],
                        blendMode,
                        cx0 - wx,
                        cy0 - wy,
                        cx0,
                        cy0,
                        cx1 - cx0,
                        cy1 - cy0
                    )
                }
            }
            if InteractiveMode && CompositorWorkspaceManager.GetBlockingModalSlot(slot) >= 0 {
                let dimY = if !CompositorInlineChrome.IsServerFrameless(winFlags) && wy >= titleBarH {
                    wy - titleBarH
                } else {
                    wy
                }
                CompositorInlineChrome.EmitDimScrim(
                    CmdBufBase,
                    ref cursor,
                    CmdBufWriteLimit,
                    wx,
                    dimY,
                    ww,
                    wh + (wy - dimY),
                    false
                )
            }
        }
        if InteractiveMode && CompositorLayoutEngine.PreviewValid {
            CompositorInlineChrome.EmitSnapPreviewOverlay(
                CmdBufBase,
                ref cursor,
                CmdBufWriteLimit,
                CompositorLayoutEngine.PreviewX,
                CompositorLayoutEngine.PreviewY,
                CompositorLayoutEngine.PreviewW,
                CompositorLayoutEngine.PreviewH,
                UiScale
            )
        }
        if InteractiveMode && CompositorLayoutEngine.HighlightDivider != CompositorLayoutEngine.DividerHitNone {
            CompositorLayoutEngine.EmitActiveDividerHighlight(
                CmdBufBase,
                ref cursor,
                CmdBufWriteLimit,
                scX0,
                scY0,
                scX1,
                scY1
            )
        }
        if InteractiveMode && _cursorGpuImg != 0U && CapturedWinId == 0U {
            let curW = 32U
            let curH = 32U
            let cx0 = if CursorX > scX0 {
                CursorX
            } else {
                scX0
            }
            let cy0 = if CursorY > scY0 {
                CursorY
            } else {
                scY0
            }
            let curEndX = CursorX + curW
            let curEndY = CursorY + curH
            let cx1 = if curEndX < scX1 {
                curEndX
            } else {
                scX1
            }
            let cy1 = if curEndY < scY1 {
                curEndY
            } else {
                scY1
            }
            if cx0 < cx1 && cy0 < cy1 && (cursor + 40UL) <= CmdBufWriteLimit {
                cursor = VulkanCapsuleProtocol.WriteCmdBlitImage(
                    CmdBufBase,
                    cursor,
                    _cursorGpuImg,
                    1U,
                    cx0 - CursorX,
                    cy0 - CursorY,
                    cx0,
                    cy0,
                    cx1 - cx0,
                    cy1 - cy0
                )
            }
        }
        if InteractiveMode && DisplayBrightness < 100U && (cursor + 48UL) <= CmdBufWriteLimit {
            let dimAlpha = ((100U - DisplayBrightness) * 200U) / 90U
            let dimColor = dimAlpha << 24
            cursor = VulkanCapsuleProtocol.WriteCmdDrawLinearGradientRect(
                CmdBufBase,
                cursor,
                int32(scX0),
                int32(scY0),
                dirtyW,
                dirtyH,
                dimColor,
                dimColor,
                0U,
                VulkanCapsuleProtocol.VkGradFlagAlphaBlend
            )
        }
        cursor = VulkanCapsuleProtocol.WriteCmdEndRendering(CmdBufBase, cursor, 0U)

        let waitVal = _timelineSeq
        let renderSigVal = _timelineSeq + 1UL
        let presentSigVal = _timelineSeq + 2UL
        let waitSigPacked = (uint64(_gpuTimelineId) << 32) | uint64(_gpuTimelineId)

        let subReply = gpu.Call(
            VulkanCapsuleProtocol.VkOpSubmitCommandBuffer,
            VulkanCapsuleProtocol.SubmitFlagSkipHash,
            cursor << 32,
            waitSigPacked,
            waitVal,
            renderSigVal
        )
        if subReply.Status != SipServiceProtocol.RpcOk {
            return subReply.Status
        }
        _timelineSeq = renderSigVal

        let imgFlags = (uint64(presentFlags) << 32) | uint64(targetImgId)
        let xyPacked = (uint64(scY0) << 32) | uint64(scX0)
        let whPacked = (uint64(dirtyH) << 32) | uint64(dirtyW)
        let presReply = gpu.Call(
            VulkanCapsuleProtocol.VkOpPresentScanout,
            0U,
            imgFlags,
            xyPacked,
            whPacked,
            presentSigVal,
            uint64(_gpuTimelineId)
        )
        if presReply.Status != SipServiceProtocol.RpcOk {
            return presReply.Status
        }
        let r1 = presReply.Res1
        let r2 = presReply.Res2

        _bufDirtyValid[backIdx] = 0U
        if !isFull {
            PartialDamageFrames = PartialDamageFrames + 1UL
        }
        _timelineSeq = presentSigVal
        CompositedFrames = CompositedFrames + 1UL
        if r1 != 0UL {
            LastFrameHash = r1
        }
        LastPresentTsc = SipAbi.ReadTsc()
        let elapsed = LastPresentTsc - tStart
        LastFrameCycles = elapsed
        if elapsed > MaxFrameCycles {
            MaxFrameCycles = elapsed
        }
        outFrameSeq = CompositedFrames
        outFrameHash = r1
        outDmaCmds = r2
        outTimelineVal = SipAbi.ReadU64(TimelineBase + 0x00UL)
        return SipServiceProtocol.RpcOk
    }

    /// Normalizes all active non-chromeless window Z-order values to 1..N while preserving relative stacking order.
    private func NormalizeZOrders() void {
        var nextZ uint32 = 1U
        var i int32 = 0
        while i < _activeWinCount {
            let s = _zSortedSlots[i]
            if (_winFlags[s] & VulkanCapsuleProtocol.WindowFlagChromeless) == 0U {
                _winZ[s] = nextZ
                nextZ = nextZ + 1U
            }
            i = i + 1
        }
    }

    /// Rebuilds the pre-sorted active window slot list ordered by layer and Z-order in interactive mode, or Z-order in CI mode.
    private func RebuildZOrder() void {
        var count int32 = 0
        var s int32 = 0
        while s < MaxWindows {
            if _winActive[s] != 0U {
                let z = _winZ[s]
                let layer = if InteractiveMode {
                    CompositorWorkspaceManager.ComputeWindowLayer(_winFlags[s], _winPrivileged[s] != 0U)
                } else {
                    0U
                }
                var pos = count
                while pos > 0 {
                    let prevSlot = _zSortedSlots[pos - 1]
                    let prevLayer = if InteractiveMode {
                        CompositorWorkspaceManager.ComputeWindowLayer(
                            _winFlags[prevSlot],
                            _winPrivileged[prevSlot] != 0U
                        )
                    } else {
                        0U
                    }
                    if prevLayer > layer || (prevLayer == layer && _winZ[prevSlot] > z) {
                        _zSortedSlots[pos] = prevSlot
                        pos = pos - 1
                    } else {
                        break
                    }
                }
                _zSortedSlots[pos] = s
                count = count + 1
            }
            s = s + 1
        }
        _activeWinCount = count
    }

    /// Marks the full active desktop dirty on both double-buffered scanout images.
    private func MarkFullScreenDirty() void {
        var b int32 = 0
        while b < 2 {
            _bufDirtyValid[b] = 1U
            _bufDirtyX0[b] = 0U
            _bufDirtyY0[b] = 0U
            _bufDirtyX1[b] = ActiveWidth
            _bufDirtyY1[b] = ActiveHeight
            b = b + 1
        }
    }

    /// Clamps and unions a screen-space dirty rectangle into both double-buffered scanout damage bounding boxes.
    /// @param inX0 Left X coordinate.
    /// @param inY0 Top Y coordinate.
    /// @param inX1 Exclusive right X coordinate.
    /// @param inY1 Exclusive bottom Y coordinate.
    private func MarkRectDirty(inX0 uint32, inY0 uint32, inX1 uint32, inY1 uint32) void {
        let x0 = inX0
        let y0 = inY0
        var x1 = inX1
        var y1 = inY1
        if x1 > ActiveWidth {
            x1 = ActiveWidth
        }
        if y1 > ActiveHeight {
            y1 = ActiveHeight
        }
        if x0 >= x1 || y0 >= y1 {
            return
        }
        var b int32 = 0
        while b < 2 {
            if _bufDirtyValid[b] == 0U {
                _bufDirtyValid[b] = 1U
                _bufDirtyX0[b] = x0
                _bufDirtyY0[b] = y0
                _bufDirtyX1[b] = x1
                _bufDirtyY1[b] = y1
            } else {
                if x0 < _bufDirtyX0[b] {
                    _bufDirtyX0[b] = x0
                }
                if y0 < _bufDirtyY0[b] {
                    _bufDirtyY0[b] = y0
                }
                if x1 > _bufDirtyX1[b] {
                    _bufDirtyX1[b] = x1
                }
                if y1 > _bufDirtyY1[b] {
                    _bufDirtyY1[b] = y1
                }
            }
            b = b + 1
        }
    }

    /// Marks the full outer chrome and client surface rectangle of window <paramref name="slot"/> dirty on both scanout buffers.
    /// @param slot Zero-based compositor window slot index.
    private func MarkWindowChromeDirty(slot int32) void {
        let wx = _winX[slot]
        let wy = _winY[slot]
        if (_winFlags[slot] & VulkanCapsuleProtocol.WindowFlagChromeless) != 0U {
            MarkRectDirty(wx, wy, wx + _winW[slot], wy + _winH[slot])
            return
        }
        let borderPx = if InteractiveMode {
            CompositorInlineChrome.BorderPx(UiScale)
        } else {
            2U
        }
        let chromeTop = if InteractiveMode {
            CompositorInlineChrome.TitleBarH(UiScale) + borderPx
        } else {
            20U
        }
        let shadowBlur = if InteractiveMode {
            10U * UiScale
        } else {
            0U
        }
        let shadowOffY = if InteractiveMode {
            3U * UiScale
        } else {
            0U
        }
        let padL = borderPx + shadowBlur
        let padT = chromeTop + shadowBlur
        let bx0 = if wx >= padL {
            wx - padL
        } else {
            0U
        }
        let by0 = if wy >= padT {
            wy - padT
        } else {
            0U
        }
        MarkRectDirty(
            bx0,
            by0,
            wx + _winW[slot] + borderPx + shadowBlur,
            wy + _winH[slot] + borderPx + shadowBlur + shadowOffY
        )
    }

    /// Intersects a solid fill rectangle against the active scissor rectangle and emits a VkCmdClearColorRect packet when non-empty.
    /// @param cursor Current command buffer write cursor updated when a packet is emitted.
    /// @param rx Rectangle left X coordinate.
    /// @param ry Rectangle top Y coordinate.
    /// @param rw Rectangle width in pixels.
    /// @param rh Rectangle height in pixels.
    /// @param scX0 Scissor left X coordinate.
    /// @param scY0 Scissor top Y coordinate.
    /// @param scX1 Scissor exclusive right X coordinate.
    /// @param scY1 Scissor exclusive bottom Y coordinate.
    /// @param colorBgra 32-bit B8G8R8A8 fill color.
    private func EmitClippedClearRect(
        ref cursor uint64,
        rx uint32,
        ry uint32,
        rw uint32,
        rh uint32,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32,
        colorBgra uint32
    ) void {
        let x0 = if rx > scX0 {
            rx
        } else {
            scX0
        }
        let y0 = if ry > scY0 {
            ry
        } else {
            scY0
        }
        let rxEnd = rx + rw
        let ryEnd = ry + rh
        let x1 = if rxEnd < scX1 {
            rxEnd
        } else {
            scX1
        }
        let y1 = if ryEnd < scY1 {
            ryEnd
        } else {
            scY1
        }
        if x0 < x1 && y0 < y1 && (cursor + 32UL) <= CmdBufWriteLimit {
            cursor = VulkanCapsuleProtocol.WriteCmdClearColorRect(
                CmdBufBase,
                cursor,
                x0,
                y0,
                x1 - x0,
                y1 - y0,
                colorBgra
            )
        }
    }

    /// Connects (or reconnects after a crash) to GPU.VK via SUP.DIR and re-registers all compositor and window VMOs.
    /// @param isReconnect True when recovering from RpcErrPeerClosed after a GPUDRV.EXE crash and respawn.
    /// @returns True when GPU.VK is connected and all scanout and client window resources are registered.
    private func ConnectAndRegisterGpuResources(isReconnect bool) bool {
        var dW uint32 = 0U
        var dH uint32 = 0U
        if !ConnectGpuSessionAndQueryDisplay(out dW, out dH) {
            return false
        }
        return RegisterAllResourcesOnActiveGpuSession(isReconnect)
    }

    /// Connects a fresh GPU.VK <see cref="ServiceSession"/> via SUP.DIR and queries physical display geometry.
    /// @param outDisplayW Receives the physical display width reported by GPU.VK.
    /// @param outDisplayH Receives the physical display height reported by GPU.VK.
    /// @returns True when GPU.VK connected and answered VkOpQueryPhysicalDevice.
    private func ConnectGpuSessionAndQueryDisplay(out outDisplayW uint32, out outDisplayH uint32) bool {
        outDisplayW = 0U
        outDisplayH = 0U
        CloseGpuSession()
        _scanoutImg0 = 0U
        _scanoutImg1 = 0U
        _cursorGpuImg = 0U
        _fontAtlasGpuImg = 0U
        _gpuTimelineId = 0U
        var w int32 = 0
        while w < MaxWindows {
            _winGpuImg[w] = 0U
            w = w + 1
        }

        let dir = _dirSession
        if dir == nil {
            return false
        }

        var connected = false
        var lastConnSt int32 = 0
        var attempt int32 = 0
        while attempt < 128 {
            var sess ServiceSession? = nil
            lastConnSt = ServiceSession.Connect(dir, VulkanCapsuleProtocol.ServiceTagGpuVk, out sess)
            if lastConnSt == SipServiceProtocol.RpcOk && sess != nil {
                _gpuSession = sess
                connected = true
                break
            }
            let _ = SipAbi.ThreadYield()
            attempt = attempt + 1
        }
        if !connected {
            LastInitError = 0xDEAD3C1200000000UL | uint64(uint32(lastConnSt))
            return false
        }

        let gpu = _gpuSession
        if gpu == nil {
            LastInitError = 0xDEAD3C12UL
            return false
        }
        let qReply = gpu.Call(VulkanCapsuleProtocol.VkOpQueryPhysicalDevice)
        if qReply.Status != SipServiceProtocol.RpcOk {
            LastInitError = 0xDEAD3C13UL
            CloseGpuSession()
            return false
        }
        GpuBackendKind = uint32(qReply.Res1 & 0xFFFFFFFFUL)
        outDisplayW = uint32(qReply.Res2 & 0xFFFFFFFFUL)
        outDisplayH = uint32(qReply.Res2 >> 32)
        let dReply = gpu.Call(VulkanCapsuleProtocol.VkOpQueryDisplayInfo)
        if dReply.Status == SipServiceProtocol.RpcOk {
            let dW = uint32(dReply.Res0 & 0xFFFFFFFFUL)
            let dH = uint32(dReply.Res0 >> 32)
            let rate = uint32(dReply.Res1 >> 32)
            let count = uint32((dReply.Res1 >> 16) & 0xFFFFUL)
            if dW > 0U && dH > 0U {
                outDisplayW = dW
                outDisplayH = dH
            }
            if rate > 0U {
                RefreshMilliHz = rate
            }
            DisplayCount = if count > 0U {
                count
            } else {
                1U
            }
            LastPresentTsc = dReply.Res3
        }
        return true
    }

    /// Registers command buffer, timeline semaphore, scanout, cursor, font atlas, and active window VMOs on <see cref="_gpuSession"/>.
    /// @param isReconnect True when recovering from RpcErrPeerClosed after a GPUDRV.EXE crash and respawn.
    /// @returns True when all resources registered cleanly.
    private func RegisterAllResourcesOnActiveGpuSession(isReconnect bool) bool {
        let gpu = _gpuSession
        if gpu == nil {
            return false
        }

        var cmdGrant uint64 = 0UL
        if SipAbi.VmoGrant(_cmdVmo, SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer, out cmdGrant) != 0L {
            LastInitError = 0xDEAD3C15UL
            CloseGpuSession()
            return false
        }
        if !gpu.SendHandle(cmdGrant) {
            LastInitError = 0xDEAD3C15UL
            let _ = SipAbi.CapRevoke(cmdGrant, 1UL)
            CloseGpuSession()
            return false
        }
        if gpu.Call(VulkanCapsuleProtocol.VkOpRegisterCommandVmo, 0U, CmdBufBytes).Status != SipServiceProtocol.RpcOk {
            LastInitError = 0xDEAD3C16UL
            CloseGpuSession()
            return false
        }

        var tlGrant uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(_timelineVmo, rwRights, out tlGrant) != 0L {
            LastInitError = 0xDEAD3C17UL
            CloseGpuSession()
            return false
        }
        if !gpu.SendHandle(tlGrant) {
            LastInitError = 0xDEAD3C17UL
            let _ = SipAbi.CapRevoke(tlGrant, 1UL)
            CloseGpuSession()
            return false
        }
        let tlReply = gpu.Call(VulkanCapsuleProtocol.VkOpCreateTimelineSemaphore, 0U, _timelineSeq)
        if tlReply.Status != SipServiceProtocol.RpcOk {
            LastInitError = 0xDEAD3C18UL
            CloseGpuSession()
            return false
        }
        _gpuTimelineId = uint32(tlReply.Res0 & 0xFFFFFFFFUL)

        if RegisterScanoutVmo(_scanoutVmo0, out _scanoutImg0) != SipServiceProtocol.RpcOk {
            LastInitError = 0xDEAD3C19UL
            CloseGpuSession()
            return false
        }
        if RegisterScanoutVmo(_scanoutVmo1, out _scanoutImg1) != SipServiceProtocol.RpcOk {
            LastInitError = 0xDEAD3C1AUL
            CloseGpuSession()
            return false
        }
        if _cursorVmo != 0UL {
            if RegisterCursorVmo(out _cursorGpuImg) != SipServiceProtocol.RpcOk {
                CloseGpuSession()
                return false
            }
        }
        if _fontAtlasVmo != 0UL {
            if RegisterFontAtlasVmo(out _fontAtlasGpuImg) != SipServiceProtocol.RpcOk {
                CloseGpuSession()
                return false
            }
        }

        var w int32 = 0
        while w < MaxWindows {
            if _winActive[w] != 0U && _winSurfaceVmo[w] != 0UL {
                var winImg uint32 = 0U
                if RegisterWindowSurfaceOnGpu(w, out winImg) != SipServiceProtocol.RpcOk {
                    CloseGpuSession()
                    return false
                }
                _winGpuImg[w] = winImg
            }
            w = w + 1
        }

        if isReconnect {
            GpuReconnectCount = GpuReconnectCount + 1U
        }
        MarkFullScreenDirty()
        return true
    }

    /// Registers one compositor scanout root VMO with GPU.VK via an attenuated RW grant.
    /// @param rootVmo Root scanout VMO handle owned by COMP.EXE.
    /// @param outImageId Receives the allocated GPU.VK image identifier.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func RegisterScanoutVmo(rootVmo uint64, out outImageId uint32) int32 {
        outImageId = 0U
        let gpu = _gpuSession
        if gpu == nil {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var grant uint64 = 0UL
        if SipAbi.VmoGrant(rootVmo, rwRights, out grant) != 0L {
            return SipServiceProtocol.RpcErrDenied
        }
        if !gpu.SendHandle(grant) {
            let _ = SipAbi.CapRevoke(grant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }

        let wh = (uint64(ActiveHeight) << 32) | uint64(ActiveWidth)
        let sf = (uint64(VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm) << 32) | uint64(ActiveStrideBytes)
        let reply = gpu.Call(VulkanCapsuleProtocol.VkOpRegisterImageVmo, 0U, wh, sf, ActiveByteLength)
        if reply.Status == SipServiceProtocol.RpcOk {
            outImageId = uint32(reply.Res0 & 0xFFFFFFFFUL)
        }
        return reply.Status
    }

    /// Allocates and renders a crisp 32x32 alpha-blended arrow cursor sprite into <see cref="_cursorVmo"/>.
    /// @returns True when the 4 KB cursor sprite VMO was created and populated cleanly.
    private func CreateCursorSpriteVmo() bool {
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out _cursorVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _cursorVmo,
            CursorScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if _cursorVmo != 0UL {
                let _ = SipAbi.CapRevoke(_cursorVmo, 1UL)
                _cursorVmo = 0UL
            }
            return false
        }

        SipAbi.MemZero(CursorScratchBase, 4096UL)
        let scale = UiScale
        var row uint32 = 0U
        while row < 16U {
            let maxCol = if row < 11U {
                row + 1U
            } else if row == 11U {
                8U
            } else {
                16U - row
            }
            var col uint32 = 0U
            while col < maxCol {
                let isBorder = col == 0U || col == (maxCol - 1U) || row == 0U || (row == 11U && col >= 5U) || row == 15U
                let pxColor = if isBorder {
                    0xFF0F172AU
                } else {
                    0xFFF8FAFCU
                }
                var sy uint32 = 0U
                while sy < scale {
                    let py = (row * scale) + sy
                    var sx uint32 = 0U
                    while sx < scale {
                        let px = (col * scale) + sx
                        if px < 32U && py < 32U {
                            SipAbi.WriteU32(CursorScratchBase + (uint64(py) * 128UL) + (uint64(px) * 4UL), pxColor)
                        }
                        sx = sx + 1U
                    }
                    sy = sy + 1U
                }
                col = col + 1U
            }
            row = row + 1U
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, _cursorVmo, CursorScratchBase, 0UL, 4096UL)
        return true
    }

    /// Registers the 32x32 read-only cursor sprite VMO with GPU.VK.
    /// @param outImageId Receives the allocated GPU.VK image identifier.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func RegisterCursorVmo(out outImageId uint32) int32 {
        outImageId = 0U
        let gpu = _gpuSession
        if gpu == nil {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var grant uint64 = 0UL
        if SipAbi.VmoGrant(_cursorVmo, roRights, out grant) != 0L {
            return SipServiceProtocol.RpcErrDenied
        }
        if !gpu.SendHandle(grant) {
            let _ = SipAbi.CapRevoke(grant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        let wh = (32UL << 32) | 32UL
        let sf = (uint64(VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm) << 32) | 128UL
        let reply = gpu.Call(VulkanCapsuleProtocol.VkOpRegisterImageVmo, 0U, wh, sf, 4096UL)
        if reply.Status == SipServiceProtocol.RpcOk {
            outImageId = uint32(reply.Res0 & 0xFFFFFFFFUL)
        }
        return reply.Status
    }

    /// Registers the pre-baked R8_UNORM anti-aliased glyph atlas VMO with GPU.VK.
    /// @param outImageId Receives the allocated GPU.VK image identifier.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func RegisterFontAtlasVmo(out outImageId uint32) int32 {
        outImageId = 0U
        let gpu = _gpuSession
        if gpu == nil {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var grant uint64 = 0UL
        if SipAbi.VmoGrant(_fontAtlasVmo, roRights, out grant) != 0L {
            return SipServiceProtocol.RpcErrDenied
        }
        if !gpu.SendHandle(grant) {
            let _ = SipAbi.CapRevoke(grant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        let wh = (uint64(CompositorFontAtlas.AtlasHeight) << 32) | uint64(CompositorFontAtlas.AtlasWidth)
        let sf = (uint64(VulkanCapsuleProtocol.VkFormatR8Unorm) << 32) | uint64(CompositorFontAtlas.AtlasWidth)
        let reply = gpu.Call(
            VulkanCapsuleProtocol.VkOpRegisterImageVmo,
            0U,
            wh,
            sf,
            CompositorFontAtlas.AtlasByteLength
        )
        if reply.Status == SipServiceProtocol.RpcOk {
            outImageId = uint32(reply.Res0 & 0xFFFFFFFFUL)
        }
        return reply.Status
    }

    /// Derives a read-only sub-grant from window <paramref name="slot"/> and registers it zero-copy with GPU.VK.
    /// @param slot Zero-based compositor window slot index.
    /// @param outImageId Receives the allocated GPU.VK image identifier.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func RegisterWindowSurfaceOnGpu(slot int32, out outImageId uint32) int32 {
        outImageId = 0U
        let gpu = _gpuSession
        if gpu == nil {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var subGrant uint64 = 0UL
        if SipAbi.VmoGrant(_winSurfaceVmo[slot], roRights, out subGrant) != 0L {
            return SipServiceProtocol.RpcErrDenied
        }
        if !gpu.SendHandle(subGrant) {
            let _ = SipAbi.CapRevoke(subGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }

        let regW = if _winSurfW[slot] > 0U {
            _winSurfW[slot]
        } else {
            _winW[slot]
        }
        let regH = if _winSurfH[slot] > 0U {
            _winSurfH[slot]
        } else {
            _winH[slot]
        }
        let wh = (uint64(regH) << 32) | uint64(regW)
        let sf = (uint64(VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm) << 32) | uint64(_winStride[slot])
        let reply = gpu.Call(VulkanCapsuleProtocol.VkOpRegisterImageVmo, 0U, wh, sf, _winByteLen[slot])
        if reply.Status == SipServiceProtocol.RpcOk {
            outImageId = uint32(reply.Res0 & 0xFFFFFFFFUL)
        }
        return reply.Status
    }

    /// Scans active windows for client-revocable surface VMOs that were revoked and detaches them cleanly.
    /// @returns True when at least one revoked window surface was detached.
    private func PruneRevokedWindowSurfaces() bool {
        var pruned = false
        var w int32 = 0
        while w < MaxWindows {
            if _winActive[w] != 0U && _winSurfaceVmo[w] != 0UL {
                var probe uint64 = 0UL
                let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
                if SipAbi.VmoGrant(_winSurfaceVmo[w], roRights, out probe) != 0L {
                    if _winGpuImg[w] != 0U {
                        UnregisterGpuImageBestEffort(_winGpuImg[w])
                        _winGpuImg[w] = 0U
                    }
                    let _ = SipAbi.CapRevoke(_winSurfaceVmo[w], 1UL)
                    _winSurfaceVmo[w] = 0UL
                    _winByteLen[w] = 0UL
                    _winStride[w] = 0U
                    _winSurfW[w] = 0U
                    _winSurfH[w] = 0U
                    pruned = true
                } else {
                    let _ = SipAbi.CapRevoke(probe, 1UL)
                }
            }
            w = w + 1
        }
        return pruned
    }

    /// Sends VkOpUnregisterImageVmo to GPU.VK when the GPU session is alive.
    /// @param gpuImgId One-based GPU.VK image identifier.
    private func UnregisterGpuImageBestEffort(gpuImgId uint32) void {
        if let gpu = _gpuSession {
            if gpuImgId != 0U {
                let _ = gpu.Call(VulkanCapsuleProtocol.VkOpUnregisterImageVmo, 0U, uint64(gpuImgId))
            }
        }
    }

    /// Closes the active GPU.VK <see cref="ServiceSession"/> and releases its client session ring.
    private func CloseGpuSession() void {
        if let gpu = _gpuSession {
            gpu.Dispose()
            _gpuSession = nil
        }
    }

    /// Updates pointer coordinates, hit-tests active windows from highest Z-order down, supports interactive title-bar drag and close buttons, and focuses plus raises clicked windows.
    /// @param x Pointer X coordinate in pixels.
    /// @param y Pointer Y coordinate in pixels.
    /// @param buttons Button bitmask (bit 0 = primary left button).
    /// @param outFocusedWinId Receives the one-based focused window identifier, or 0 when no window was hit.
    /// @param outTopZ Receives the updated Z-order of the focused window, or 0.
    /// @param outHitWinId Receives the one-based window identifier currently under the pointer, or 0.
    /// @param outClosedWinId Receives the one-based window identifier whose close box was clicked, or 0.
    /// @returns RpcOk after applying pointer hit-testing, drag, close, and focus updates.
    public func HandlePointerInput(
        x uint32,
        y uint32,
        buttons uint32,
        out outFocusedWinId uint32,
        out outTopZ uint32,
        out outHitWinId uint32,
        out outClosedWinId uint32
    ) int32 {
        outHitWinId = 0U
        outClosedWinId = 0U
        outTopZ = 0U
        let prevX = CursorX
        let prevY = CursorY
        CursorX = if x >= ActiveWidth {
            ActiveWidth - 1U
        } else {
            x
        }
        CursorY = if y >= ActiveHeight {
            ActiveHeight - 1U
        } else {
            y
        }

        if InteractiveMode && (CursorX != prevX || CursorY != prevY) {
            MarkRectDirty(prevX, prevY, prevX + 32U, prevY + 32U)
            MarkRectDirty(CursorX, CursorY, CursorX + 32U, CursorY + 32U)
        }

        let prevButtons = _prevPointerButtons
        let leftNow = (buttons & 1U) != 0U
        let leftPrev = (prevButtons & 1U) != 0U
        _prevPointerButtons = buttons

        if InteractiveMode && CapturedWinId != 0U {
            let capSlot = FindWindowSlot(CapturedWinId)
            if capSlot >= 0 {
                let capOwner = _winOwner[capSlot]
                let dx = int32(CursorX) - int32(prevX)
                let dy = int32(CursorY) - int32(prevY)
                if dx != 0 || dy != 0 {
                    CompositorEventHub.Enqueue(
                        capOwner,
                        CapturedWinId,
                        VulkanCapsuleProtocol.CompEventPointerRelative,
                        uint32(dx),
                        uint32(dy),
                        buttons,
                        0U
                    )
                }
                let changedCapBtns = buttons ^ prevButtons
                if changedCapBtns != 0U {
                    var cBit uint32 = 0U
                    while cBit < 3U {
                        let mask = 1U << int32(cBit)
                        if (changedCapBtns & mask) != 0U {
                            let evKind = if (buttons & mask) != 0U {
                                VulkanCapsuleProtocol.CompEventPointerDown
                            } else {
                                VulkanCapsuleProtocol.CompEventPointerUp
                            }
                            CompositorEventHub.Enqueue(capOwner, CapturedWinId, evKind, 0U, 0U, cBit, buttons)
                        }
                        cBit = cBit + 1U
                    }
                }
                outFocusedWinId = FocusedWindowId
                outTopZ = _winZ[capSlot]
                outHitWinId = CapturedWinId
                return SipServiceProtocol.RpcOk
            }
            CapturedWinId = 0U
        }

        if InteractiveMode && !leftNow && CompositorLayoutEngine.DragMode != CompositorLayoutEngine.DragNone {
            CompositorLayoutEngine.FinishActiveDrag()
            _dragSlot = -1
            MarkFullScreenDirty()
        } else if InteractiveMode && !leftNow {
            _dragSlot = -1
        }
        if InteractiveMode && leftNow && CompositorLayoutEngine.DragMode != CompositorLayoutEngine.DragNone {
            CompositorLayoutEngine.UpdateActiveDrag(CursorX, CursorY)
            MarkFullScreenDirty()
            outFocusedWinId = FocusedWindowId
            outTopZ = 0U
            outHitWinId = if CompositorLayoutEngine.DragSlot >= 0 {
                _winId[CompositorLayoutEngine.DragSlot]
            } else {
                0U
            }
            return SipServiceProtocol.RpcOk
        }

        if InteractiveMode {
            let activeWs = CompositorWorkspaceManager.ActiveWorkspace
            if CursorX <= 8U &&
                CursorY >= (
                if ActiveHeight > 8U {
                    ActiveHeight - 8U
                } else {
                    0U
                }
            ) &&
                CompositorLayoutEngine.HasMaximizedOrFullscreenOnWorkspace(activeWs) &&
                !CompositorLayoutEngine.HasFullscreenOnWorkspace(activeWs) && !CompositorLayoutEngine.OpenEdgeRevealed {
                CompositorLayoutEngine.OpenEdgeRevealed = true
                CompositorWorkspaceManager.EmitShellAction(VulkanCapsuleProtocol.ShellActionRevealOpenEdge, 1U, 0U)
                MarkFullScreenDirty()
            }
            let divHover = CompositorLayoutEngine.HitTestFlushDivider(activeWs, CursorX, CursorY)
            if divHover != CompositorLayoutEngine.HighlightDivider {
                CompositorLayoutEngine.HighlightDivider = divHover
                MarkFullScreenDirty()
            }
            if leftNow && !leftPrev && divHover != CompositorLayoutEngine.DividerHitNone {
                let isDbl = CompositorInputRouter.CheckDoubleClick(CursorX, CursorY, 0x100U + divHover, 0U)
                if isDbl {
                    let axis = if divHover == CompositorLayoutEngine.DividerHitIntersection {
                        VulkanCapsuleProtocol.FlushAxisCenterAll
                    } else if divHover == CompositorLayoutEngine.DividerHitVertical {
                        VulkanCapsuleProtocol.FlushAxisCenterVertical
                    } else {
                        VulkanCapsuleProtocol.FlushAxisCenterHorizontal
                    }
                    let _ = CompositorLayoutEngine.AdjustDivider(activeWs, axis, 0, false)
                } else {
                    CompositorLayoutEngine.BeginDividerDrag(activeWs, divHover, CursorX, CursorY)
                }
                MarkFullScreenDirty()
                outFocusedWinId = FocusedWindowId
                return SipServiceProtocol.RpcOk
            }
        }

        let borderPx = if InteractiveMode {
            CompositorInlineChrome.BorderPx(UiScale)
        } else {
            2U
        }
        let titleBarH = if InteractiveMode {
            CompositorInlineChrome.TitleBarH(UiScale)
        } else {
            18U
        }
        let chromeTop = titleBarH + borderPx

        var hitIdx int32 = -1
        var hitKind uint32 = CompositorInlineChrome.HitNone
        var hitZ uint32 = 0U
        var maxZ uint32 = 0U
        let activeWsHit = CompositorWorkspaceManager.ActiveWorkspace
        let trustedSlotHit = if InteractiveMode {
            CompositorWorkspaceManager.GetActiveTrustedOverlaySlot()
        } else {
            -1
        }
        if InteractiveMode {
            var zIdx = _activeWinCount - 1
            while zIdx >= 0 {
                let i = _zSortedSlots[zIdx]
                zIdx = zIdx - 1
                let wf = _winFlags[i]
                let isOverlay = (
                    wf & (VulkanCapsuleProtocol.WindowFlagTrustedOverlay | VulkanCapsuleProtocol.WindowFlagShellOverlay)
                ) != 0U
                if !isOverlay && CompositorWorkspaceManager.GetWindowWorkspace(i) != activeWsHit {
                    continue
                }
                if CompositorLayoutEngine.GetWindowState(i) == VulkanCapsuleProtocol.WindowStateMinimized {
                    continue
                }
                if (wf & VulkanCapsuleProtocol.WindowFlagChromeless) == 0U && _winZ[i] > maxZ {
                    maxZ = _winZ[i]
                }
                CompositorWorkspaceManager.GetSharedTitleRect(i, out var sx, out var sy, out var sw, out var sh)
                let hk = CompositorInlineChrome.HitTestWindow(
                    CursorX,
                    CursorY,
                    _winX[i],
                    _winY[i],
                    _winW[i],
                    _winH[i],
                    wf,
                    CompositorLayoutEngine.GetWindowState(i),
                    sx,
                    sy,
                    sw,
                    sh,
                    UiScale
                )
                if hk != CompositorInlineChrome.HitNone {
                    hitIdx = i
                    hitKind = hk
                    hitZ = _winZ[i]
                    break
                }
            }
            if trustedSlotHit >= 0 && hitIdx != trustedSlotHit {
                outFocusedWinId = FocusedWindowId
                return SipServiceProtocol.RpcOk
            }
            if hitIdx >= 0 {
                let modalSlot = CompositorWorkspaceManager.GetBlockingModalSlot(hitIdx)
                if modalSlot >= 0 {
                    let modalId = _winId[modalSlot]
                    if leftNow && !leftPrev {
                        let _ = FocusWindow(-1, modalId, out var mz)
                        outTopZ = uint32(mz)
                        outHitWinId = modalId
                    }
                    outFocusedWinId = FocusedWindowId
                    return SipServiceProtocol.RpcOk
                }
            }
        } else {
            var i int32 = 0
            while i < MaxWindows {
                if _winActive[i] != 0U {
                    let isChromeless = (_winFlags[i] & VulkanCapsuleProtocol.WindowFlagChromeless) != 0U
                    if !isChromeless && _winZ[i] > maxZ {
                        maxZ = _winZ[i]
                    }
                    let x0 = if isChromeless {
                        _winX[i]
                    } else if _winX[i] >= borderPx {
                        _winX[i] - borderPx
                    } else {
                        0U
                    }
                    let y0 = if isChromeless {
                        _winY[i]
                    } else if _winY[i] >= chromeTop {
                        _winY[i] - chromeTop
                    } else {
                        0U
                    }
                    let x1 = _winX[i] +
                        _winW[i] +
                        (
                        if isChromeless {
                            0U
                        } else {
                            borderPx
                        }
                    )
                    let y1 = _winY[i] +
                        _winH[i] +
                        (
                        if isChromeless {
                            0U
                        } else {
                            borderPx
                        }
                    )
                    if CursorX >= x0 && CursorX < x1 && CursorY >= y0 && CursorY < y1 {
                        if hitIdx < 0 || _winZ[i] >= hitZ {
                            hitIdx = i
                            hitZ = _winZ[i]
                            hitKind = CompositorInlineChrome.HitClient
                        }
                    }
                }
                i = i + 1
            }
        }

        if hitIdx >= 0 {
            outHitWinId = _winId[hitIdx]
        }

        if _hoverWinId != outHitWinId {
            let prevHoverSlot = FindWindowSlot(_hoverWinId)
            if prevHoverSlot >= 0 {
                CompositorEventHub.Enqueue(
                    _winOwner[prevHoverSlot],
                    _hoverWinId,
                    VulkanCapsuleProtocol.CompEventPointerLeave,
                    buttons,
                    0U,
                    0U,
                    0U
                )
            }
            _hoverWinId = outHitWinId
        }

        if hitIdx >= 0 && leftNow && !leftPrev {
            let isChromeless = (_winFlags[hitIdx] & VulkanCapsuleProtocol.WindowFlagChromeless) != 0U
            if !isChromeless {
                let winId = _winId[hitIdx]
                let prevFocused = FocusedWindowId
                FocusedWindowId = winId
                if _winZ[hitIdx] < maxZ {
                    if maxZ >= 0xFFFFFFF0U {
                        NormalizeZOrders()
                        maxZ = uint32(_activeWinCount)
                    }
                    _winZ[hitIdx] = maxZ + 1U
                    RebuildZOrder()
                    MarkWindowChromeDirty(hitIdx)
                }
                if prevFocused != winId {
                    if CapturedWinId == prevFocused {
                        let _ = ReleasePointerCapture()
                    }
                    let prevSlot = FindWindowSlot(prevFocused)
                    if prevSlot >= 0 {
                        MarkWindowChromeDirty(prevSlot)
                        CompositorEventHub.Enqueue(
                            _winOwner[prevSlot],
                            prevFocused,
                            VulkanCapsuleProtocol.CompEventFocusChanged,
                            0U,
                            0U,
                            0U,
                            0U
                        )
                    }
                    MarkWindowChromeDirty(hitIdx)
                    CompositorEventHub.Enqueue(
                        _winOwner[hitIdx],
                        winId,
                        VulkanCapsuleProtocol.CompEventFocusChanged,
                        1U,
                        0U,
                        0U,
                        0U
                    )
                }
                if InteractiveMode {
                    CompositorWorkspaceManager.TouchFocus(hitIdx)
                }

                if InteractiveMode && hitKind != CompositorInlineChrome.HitClient {
                    var handledChrome = true
                    if hitKind == CompositorInlineChrome.HitClose {
                        outClosedWinId = winId
                        RequestCloseWindow(hitIdx)
                    } else if hitKind == CompositorInlineChrome.HitMax {
                        let stNow = CompositorLayoutEngine.GetWindowState(hitIdx)
                        let act = if stNow == VulkanCapsuleProtocol.WindowStateMaximized {
                            VulkanCapsuleProtocol.WindowActionRestoreStep
                        } else {
                            VulkanCapsuleProtocol.WindowActionMaximize
                        }
                        let _ = CompositorLayoutEngine.ApplyWindowAction(hitIdx, act)
                    } else if hitKind == CompositorInlineChrome.HitMin {
                        let _ = CompositorLayoutEngine.ApplyWindowAction(
                            hitIdx,
                            VulkanCapsuleProtocol.WindowActionMinimize
                        )
                        RestoreFallbackFocusAfterHide(hitIdx)
                    } else if hitKind == CompositorInlineChrome.HitAlwaysOnTop {
                        let _ = CompositorLayoutEngine.ApplyWindowAction(
                            hitIdx,
                            VulkanCapsuleProtocol.WindowActionToggleAlwaysOnTop
                        )
                    } else if hitKind == CompositorInlineChrome.HitSymbol {
                        RequestWindowMenu(hitIdx)
                    } else if hitKind == CompositorInlineChrome.HitDragTitle {
                        if CompositorInputRouter.CheckDoubleClick(CursorX, CursorY, hitKind, winId) {
                            let stNow = CompositorLayoutEngine.GetWindowState(hitIdx)
                            let act = if stNow == VulkanCapsuleProtocol.WindowStateMaximized {
                                VulkanCapsuleProtocol.WindowActionRestoreStep
                            } else {
                                VulkanCapsuleProtocol.WindowActionMaximize
                            }
                            let _ = CompositorLayoutEngine.ApplyWindowAction(hitIdx, act)
                        } else {
                            CompositorLayoutEngine.BeginMoveDrag(hitIdx, CursorX, CursorY)
                            _dragSlot = hitIdx
                        }
                    } else if hitKind >= CompositorInlineChrome.HitResizeL &&
                        hitKind <= CompositorInlineChrome
                        .HitResizeBR {
                        CompositorLayoutEngine.BeginResizeDrag(hitIdx, hitKind, CursorX, CursorY)
                        _dragSlot = hitIdx
                    } else {
                        handledChrome = false
                    }
                    if handledChrome {
                        outFocusedWinId = FocusedWindowId
                        outTopZ = _winZ[hitIdx]
                        return SipServiceProtocol.RpcOk
                    }
                }
            }
        }

        if hitIdx >= 0 && outClosedWinId == 0U && _dragSlot < 0 {
            let wx = _winX[hitIdx]
            let wy = _winY[hitIdx]
            let ww = _winW[hitIdx]
            let wh = _winH[hitIdx]
            if CursorX >= wx && CursorX < (wx + ww) && CursorY >= wy && CursorY < (wy + wh) {
                let localX = CursorX - wx
                let localY = CursorY - wy
                let hitOwner = _winOwner[hitIdx]
                let hitWin = _winId[hitIdx]
                if CursorX != prevX || CursorY != prevY {
                    CompositorEventHub.Enqueue(
                        hitOwner,
                        hitWin,
                        VulkanCapsuleProtocol.CompEventPointerMove,
                        localX,
                        localY,
                        buttons,
                        0U
                    )
                }
                let changedButtons = buttons ^ prevButtons
                if changedButtons != 0U {
                    var bit uint32 = 0U
                    while bit < 3U {
                        let mask = 1U << int32(bit)
                        if (changedButtons & mask) != 0U {
                            let evKind = if (buttons & mask) != 0U {
                                VulkanCapsuleProtocol.CompEventPointerDown
                            } else {
                                VulkanCapsuleProtocol.CompEventPointerUp
                            }
                            CompositorEventHub.Enqueue(hitOwner, hitWin, evKind, localX, localY, bit, buttons)
                        }
                        bit = bit + 1U
                    }
                }
            }
        }

        outFocusedWinId = FocusedWindowId
        outTopZ = if hitIdx >= 0 {
            _winZ[hitIdx]
        } else {
            0U
        }
        return SipServiceProtocol.RpcOk
    }

    /// Routes a keyboard press or release event through global shortcuts first, then to the currently focused window.
    /// @param packedKey Packed key event (low 16 bits key code, high 16 bits modifiers).
    /// @param unicodeChar Optional decoded Unicode code point.
    /// @param isRelease True for key release, false for key press.
    /// @returns RpcOk when routed or dropped cleanly when no window is focused.
    public func HandleKeyInput(packedKey uint32, unicodeChar uint32, isRelease bool) int32 {
        let keyCode = packedKey & 0xFFFFU
        let mods = packedKey >> 16
        if InteractiveMode && CompositorInputRouter.HandleInteractiveKey(keyCode, mods, unicodeChar, isRelease) {
            return SipServiceProtocol.RpcOk
        }
        let slot = FindWindowSlot(FocusedWindowId)
        if slot < 0 {
            return SipServiceProtocol.RpcOk
        }
        let evKind = if isRelease {
            VulkanCapsuleProtocol.CompEventKeyUp
        } else {
            VulkanCapsuleProtocol.CompEventKeyDown
        }
        CompositorEventHub.Enqueue(_winOwner[slot], FocusedWindowId, evKind, keyCode, mods, unicodeChar, 0U)
        return SipServiceProtocol.RpcOk
    }

    /// Routes pointer scroll wheel deltas to the visible window under (<paramref name="x"/>, <paramref name="y"/>) without altering focus or stacking.
    /// @param x Desktop pointer X coordinate.
    /// @param y Desktop pointer Y coordinate.
    /// @param deltaX Signed horizontal wheel delta.
    /// @param deltaY Signed vertical wheel delta.
    /// @param mods Keyboard modifier bitmask.
    /// @returns RpcOk after routing or safely ignoring when no window lies underneath.
    public func HandlePointerWheel(x uint32, y uint32, deltaX uint32, deltaY uint32, mods uint32) int32 {
        let activeWs = CompositorWorkspaceManager.ActiveWorkspace
        let trustedSlot = if InteractiveMode {
            CompositorWorkspaceManager.GetActiveTrustedOverlaySlot()
        } else {
            -1
        }
        var zIdx = _activeWinCount - 1
        while zIdx >= 0 {
            let s = _zSortedSlots[zIdx]
            zIdx = zIdx - 1
            let wf = _winFlags[s]
            let isOverlay = (
                wf & (VulkanCapsuleProtocol.WindowFlagTrustedOverlay | VulkanCapsuleProtocol.WindowFlagShellOverlay)
            ) != 0U
            if InteractiveMode && !isOverlay && CompositorWorkspaceManager.GetWindowWorkspace(s) != activeWs {
                continue
            }
            if InteractiveMode && CompositorLayoutEngine.GetWindowState(
                s
            ) == VulkanCapsuleProtocol.WindowStateMinimized {
                continue
            }
            if x >= _winX[s] && x < (_winX[s] + _winW[s]) && y >= _winY[s] && y < (_winY[s] + _winH[s]) {
                if trustedSlot >= 0 && s != trustedSlot {
                    return SipServiceProtocol.RpcOk
                }
                if InteractiveMode && CompositorWorkspaceManager.GetBlockingModalSlot(s) >= 0 {
                    return SipServiceProtocol.RpcOk
                }
                CompositorEventHub.Enqueue(
                    _winOwner[s],
                    _winId[s],
                    VulkanCapsuleProtocol.CompEventPointerWheel,
                    deltaX,
                    deltaY,
                    mods,
                    0U
                )
                return SipServiceProtocol.RpcOk
            }
        }
        return SipServiceProtocol.RpcOk
    }

    /// Returns true when window <paramref name="slot"/> is active.
    /// @param slot Zero-based window slot index.
    /// @returns True when active.
    public func IsWindowActive(slot int32) bool -> slot >= 0 && slot < MaxWindows && _winActive[slot] != 0U

    /// Returns the monotonic non-zero window identifier bound to <paramref name="slot"/>, or 0 when inactive.
    /// @param slot Zero-based window slot index.
    /// @returns Window identifier or 0.
    public func GetWindowId(slot int32) uint32 -> if slot >= 0 && slot < MaxWindows && _winActive[slot] != 0U {
        _winId[slot]
    } else {
        0U
    }

    /// Resolves a monotonic window identifier to its active zero-based slot index, or -1 if not found.
    /// @param winId Monotonic window identifier.
    /// @returns Zero-based slot index (0..63), or -1.
    public func FindWindowSlot(winId uint32) int32 {
        if winId == 0U {
            return -1
        }
        var s int32 = 0
        while s < MaxWindows {
            if _winActive[s] != 0U && _winId[s] == winId {
                return s
            }
            s = s + 1
        }
        return -1
    }

    /// Returns true when window <paramref name="slot"/> was created by a privileged Base OS or `sys.shell` caller.
    /// @param slot Zero-based window slot index.
    /// @returns True when privileged.
    public func IsWindowPrivileged(slot int32) bool -> slot >= 0 && slot < MaxWindows && _winPrivileged[slot] != 0U

    /// Returns the client left X coordinate of window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns Client X coordinate.
    public func GetWindowX(slot int32) uint32 -> _winX[slot]

    /// Returns the client top Y coordinate of window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns Client Y coordinate.
    public func GetWindowY(slot int32) uint32 -> _winY[slot]

    /// Returns the client width of window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns Client width.
    public func GetWindowW(slot int32) uint32 -> _winW[slot]

    /// Returns the client height of window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns Client height.
    public func GetWindowH(slot int32) uint32 -> _winH[slot]

    /// Returns the Z-order priority of window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns Z-order value.
    public func GetWindowZ(slot int32) uint32 -> _winZ[slot]

    /// Returns the flag bitmask of window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns Window flags.
    public func GetWindowFlags(slot int32) uint32 -> _winFlags[slot]

    /// Returns the owning client session slot index for window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns Owning session slot index.
    public func GetWindowOwner(slot int32) int32 -> _winOwner[slot]

    /// Exposes Z-order sorting to sibling layout and workspace modules.
    public func RebuildZOrderPublic() void {
        RebuildZOrder()
    }

    /// Exposes chrome damage marking to sibling layout and workspace modules.
    /// @param slot Zero-based window slot index.
    public func MarkWindowDirtyPublic(slot int32) void {
        MarkWindowChromeDirty(slot)
    }

    /// Updates window geometry directly from the layout engine without clearing displacement metadata.
    /// @param slot Zero-based window slot index.
    /// @param x Target client X coordinate.
    /// @param y Target client Y coordinate.
    /// @param w Target client width.
    /// @param h Target client height.
    /// @param emitEvents True to notify the owning client of move and resize events.
    public func SetWindowGeometryInternal(slot int32, x uint32, y uint32, w uint32, h uint32, emitEvents bool) void {
        let winId = _winId[slot]
        let moved = x != _winX[slot] || y != _winY[slot]
        let resized = w != _winW[slot] || h != _winH[slot]
        MarkWindowChromeDirty(slot)
        _winX[slot] = x
        _winY[slot] = y
        _winW[slot] = w
        _winH[slot] = h
        MarkWindowChromeDirty(slot)
        if emitEvents && moved {
            CompositorEventHub.Enqueue(_winOwner[slot], winId, VulkanCapsuleProtocol.CompEventMoved, x, y, 0U, 0U)
        }
        if emitEvents && resized {
            CompositorEventHub.Enqueue(
                _winOwner[slot],
                winId,
                VulkanCapsuleProtocol.CompEventResized,
                w,
                h,
                UiScale,
                0U
            )
        }
    }

    /// Sets or clears a window flag bit from sibling layout and workspace modules.
    /// @param slot Zero-based window slot index.
    /// @param mask Flag bitmask to update.
    /// @param enabled True to set bits, false to clear bits.
    public func SetWindowFlagBitInternal(slot int32, mask uint32, enabled bool) void {
        if enabled {
            _winFlags[slot] = _winFlags[slot] | mask
        } else {
            _winFlags[slot] = _winFlags[slot] & (~mask)
        }
    }

    /// Emits `CompEventStateChanged` to the owning client session.
    /// @param slot Zero-based window slot index.
    /// @param newState Updated `WindowState*` constant.
    public func NotifyStateChanged(slot int32, newState uint32) void {
        let winId = _winId[slot]
        CompositorEventHub.Enqueue(
            _winOwner[slot],
            winId,
            VulkanCapsuleProtocol.CompEventStateChanged,
            newState,
            _winFlags[slot],
            0U,
            0U
        )
        CompositorWorkspaceManager.EmitShellAction(VulkanCapsuleProtocol.ShellActionWindowListChanged, winId, newState)
    }

    /// Sends `CompEventCloseRequested` to the owner of window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    public func RequestCloseWindow(slot int32) void {
        CompositorEventHub.Enqueue(
            _winOwner[slot],
            _winId[slot],
            VulkanCapsuleProtocol.CompEventCloseRequested,
            0U,
            0U,
            0U,
            0U
        )
    }

    /// Sends `CompEventWindowMenuRequested` to both the window owner and any subscribed shell.
    /// @param slot Zero-based window slot index.
    public func RequestWindowMenu(slot int32) void {
        let winId = _winId[slot]
        CompositorEventHub.Enqueue(
            _winOwner[slot],
            winId,
            VulkanCapsuleProtocol.CompEventWindowMenuRequested,
            _winX[slot],
            _winY[slot],
            0U,
            0U
        )
        if CompositorWorkspaceManager.ShellSubscriberSlot >= 0 &&
            CompositorWorkspaceManager.ShellSubscriberSlot != _winOwner[slot] {
            CompositorEventHub.Enqueue(
                CompositorWorkspaceManager.ShellSubscriberSlot,
                winId,
                VulkanCapsuleProtocol.CompEventWindowMenuRequested,
                _winX[slot],
                _winY[slot],
                0U,
                0U
            )
        }
    }

    /// Jumps to <paramref name="winId"/> across workspaces, unminimizes if needed, and focuses it.
    /// @param winId One-based target window identifier.
    public func FocusAndJumpToWindow(winId uint32) void {
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return
        }
        let targetWs = CompositorWorkspaceManager.GetWindowWorkspace(slot)
        if targetWs != CompositorWorkspaceManager.ActiveWorkspace {
            let _ = CompositorWorkspaceManager.SwitchWorkspace(targetWs, out var prevWin)
            let _ = prevWin
            MarkFullScreenDirty()
        }
        if CompositorLayoutEngine.GetWindowState(slot) == VulkanCapsuleProtocol.WindowStateMinimized {
            let _ = CompositorLayoutEngine.ApplyWindowAction(slot, VulkanCapsuleProtocol.WindowActionRestoreStep)
        }
        let _ = FocusWindow(-1, winId, out var newZ)
        let _ = newZ
        MarkFullScreenDirty()
    }

    /// Switches linked workspaces by a signed delta and restores the destination workspace's last focused window.
    /// @param delta Signed workspace step.
    public func SwitchWorkspaceDeltaInternal(delta int32) void {
        let _ = CompositorWorkspaceManager.SwitchWorkspaceDelta(delta, out var restoreId)
        FocusedWindowId = restoreId
        if restoreId != 0U {
            let _ = FocusWindow(-1, restoreId, out var newZ)
            let _ = newZ
        }
        MarkFullScreenDirty()
    }

    /// Restores keyboard focus to the highest-MRU visible window in the active workspace after closing or minimizing.
    /// @param hiddenSlot Zero-based slot that was closed or minimized.
    public func RestoreFallbackFocusAfterHide(hiddenSlot int32) void {
        if CapturedWinId != 0U && CapturedWinId == _winId[hiddenSlot] {
            let _ = ReleasePointerCapture()
        }
        let fb = CompositorWorkspaceManager.FindFallbackFocusSlot(
            CompositorWorkspaceManager.ActiveWorkspace,
            hiddenSlot
        )
        if fb >= 0 {
            let _ = FocusWindow(-1, _winId[fb], out var newZ)
            let _ = newZ
        } else {
            let _ = ReleasePointerCapture()
            FocusedWindowId = 0U
        }
    }

    /// Enables or releases relative pointer capture on <paramref name="winId"/>.
    /// @param ownerScope Calling client session index, or -1 for privileged callers.
    /// @param winId One-based target window identifier.
    /// @param enable True to enable capture, false to release it.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func SetPointerCapture(ownerScope int32, winId uint32, enable bool) int32 {
        if !enable {
            if CapturedWinId == winId || ownerScope < 0 {
                let _ = ReleasePointerCapture()
            }
            return SipServiceProtocol.RpcOk
        }
        if winId == 0U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if ownerScope >= 0 && _winOwner[slot] != ownerScope {
            return SipServiceProtocol.RpcErrDenied
        }
        if FocusedWindowId != winId || CompositorWorkspaceManager.GetActiveTrustedOverlaySlot() >= 0 {
            return SipServiceProtocol.RpcErrDenied
        }
        if CapturedWinId != 0U && CapturedWinId != winId {
            let _ = ReleasePointerCapture()
        }
        CapturedWinId = winId
        CompositorEventHub.Enqueue(
            _winOwner[slot],
            winId,
            VulkanCapsuleProtocol.CompEventCaptureChanged,
            1U,
            0U,
            0U,
            0U
        )
        MarkRectDirty(CursorX, CursorY, CursorX + 32U, CursorY + 32U)
        return SipServiceProtocol.RpcOk
    }

    /// Unconditionally releases active relative pointer capture and notifies the owning window.
    /// @returns True when capture had been active prior to this call.
    public func ReleasePointerCapture() bool {
        let prev = CapturedWinId
        if prev == 0U {
            return false
        }
        CapturedWinId = 0U
        let slot = FindWindowSlot(prev)
        if slot >= 0 {
            CompositorEventHub.Enqueue(
                _winOwner[slot],
                prev,
                VulkanCapsuleProtocol.CompEventCaptureChanged,
                0U,
                0U,
                0U,
                0U
            )
        }
        MarkRectDirty(CursorX, CursorY, CursorX + 32U, CursorY + 32U)
        return true
    }

    /// Sends a liveness ping event to window <paramref name="winId"/>.
    /// @param winId One-based target window identifier.
    /// @param nonce Non-zero correlation nonce (auto-assigned when 0).
    /// @returns RpcOk when queued, or a negative RPC error code.
    public func PingWindow(winId uint32, nonce uint32) int32 {
        if winId == 0U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        var effNonce = nonce
        if effNonce == 0U {
            effNonce = _nextPingNonce
            _nextPingNonce = _nextPingNonce + 1U
            if _nextPingNonce == 0U {
                _nextPingNonce = 1U
            }
        }
        _winPingNonce[slot] = effNonce
        _winPingSentTsc[slot] = SipAbi.ReadTsc()
        CompositorEventHub.Enqueue(_winOwner[slot], winId, VulkanCapsuleProtocol.CompEventPing, effNonce, 0U, 0U, 0U)
        return SipServiceProtocol.RpcOk
    }

    /// Records a liveness pong echo from the owner of <paramref name="winId"/>.
    /// @param ownerScope Calling client session index, or -1 for privileged callers.
    /// @param winId One-based target window identifier.
    /// @param nonce Echoed ping nonce.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func PongWindow(ownerScope int32, winId uint32, nonce uint32) int32 {
        if winId == 0U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if ownerScope >= 0 && _winOwner[slot] != ownerScope {
            return SipServiceProtocol.RpcErrDenied
        }
        _winLastPongNonce[slot] = nonce
        return SipServiceProtocol.RpcOk
    }

    /// Queries whether window <paramref name="winId"/> has answered its latest liveness ping.
    /// @param winId One-based target window identifier.
    /// @param outIsResponsive Receives true when no ping is unanswered.
    /// @param outPendingNonce Receives the latest pending ping nonce (0 when responsive).
    /// @param outElapsedCycles Receives TSC cycles elapsed since the pending ping was sent.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func QueryWindowResponsive(
        winId uint32,
        out outIsResponsive bool,
        out outPendingNonce uint32,
        out outElapsedCycles uint64
    ) int32 {
        outIsResponsive = true
        outPendingNonce = 0U
        outElapsedCycles = 0UL
        if winId == 0U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = FindWindowSlot(winId)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        let pending = _winPingNonce[slot]
        if pending != 0U && _winLastPongNonce[slot] != pending {
            outIsResponsive = false
            outPendingNonce = pending
            let now = SipAbi.ReadTsc()
            outElapsedCycles = if now >= _winPingSentTsc[slot] {
                now - _winPingSentTsc[slot]
            } else {
                0UL
            }
        }
        return SipServiceProtocol.RpcOk
    }

    /// Returns true when window slot <paramref name="slot"/> has an unanswered pending liveness ping.
    /// @param slot Zero-based window slot index.
    /// @returns True when a pending ping has not yet been echoed.
    public func IsWindowStalled(slot int32) bool {
        if slot < 0 || slot >= MaxWindows || _winActive[slot] == 0U {
            return false
        }
        let pending = _winPingNonce[slot]
        return pending != 0U && _winLastPongNonce[slot] != pending
    }

    /// Returns true when window slot <paramref name="slot"/> has a pending unanswered ping nonce.
    /// @param slot Zero-based window slot index.
    /// @returns Pending nonce or 0 when idle.
    public func GetPendingPingNonce(slot int32) uint32 -> if slot >= 0 && slot < MaxWindows {
        _winPingNonce[slot]
    } else {
        0U
    }

    /// Updates software display dimming brightness percentage clamped to `10..100`.
    /// @param percent Target brightness percentage (`10..100`).
    /// @returns RpcOk on success.
    public func SetBrightness(percent uint32) int32 {
        DisplayBrightness = if percent < 10U {
            10U
        } else if percent > 100U {
            100U
        } else {
            percent
        }
        MarkFullScreenDirty()
        return SipServiceProtocol.RpcOk
    }
}
