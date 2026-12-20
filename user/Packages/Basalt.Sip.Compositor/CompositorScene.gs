package Basalt.Sip.Compositor

import Basalt.Sip.Common

/// Manages compositor desktop swapchains, client window Z-ordering, double-buffered scissor damage tracking, Vulkan command recording, and transparent GPU.VK reconnects.
public shared class CompositorScene {
    /// Maximum concurrently tracked compositor client windows.
    public const MaxWindows int32 = 64

    /// Virtual mapping base for the client-owned 4 KB GPU.VK session ring.
    private const GpuRingBase uint64 = 0x0000008002000000UL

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

    /// Number of transparent GPU.VK reconnects completed after driver respawns.
    public var GpuReconnectCount uint32 = 0U

    /// Current desktop cursor X coordinate updated by CompOpPointerInput.
    public var CursorX uint32 = 0U

    /// Current desktop cursor Y coordinate updated by CompOpPointerInput.
    public var CursorY uint32 = 0U

    /// One-based identifier of the currently focused compositor window, or 0 if none.
    public var FocusedWindowId uint32 = 0U

    /// Directory channel endpoint connected to Supervisor SUP.DIR.
    private var _dirEp uint64 = 0UL

    /// Mapped virtual base address of the Supervisor directory ring.
    private var _dirRingVaddr uint64 = 0UL

    /// Active GPU.VK client session endpoint handle.
    private var _gpuEp uint64 = 0UL

    /// Client-owned 4 KB GPU.VK session ring VMO handle.
    private var _gpuRingVmo uint64 = 0UL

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

    /// Horizontal offset from window left edge to pointer X captured at drag start.
    private var _dragOffX int32 = 0

    /// Vertical offset from window top edge to pointer Y captured at drag start.
    private var _dragOffY int32 = 0

    /// Root 16 KB compositor Vulkan command buffer VMO handle.
    private var _cmdVmo uint64 = 0UL

    /// Root 4 KB compositor Vulkan timeline semaphore VMO handle.
    private var _timelineVmo uint64 = 0UL

    /// Registered GPU.VK timeline semaphore identifier.
    private var _gpuTimelineId uint32 = 0U

    /// Monotonic compositor timeline semaphore counter.
    private var _timelineSeq uint64 = 0UL

    /// Monotonic RPC request correlation identifier.
    private var _nextReqId uint64 = 1UL

    /// Per-window active flags.
    private var _winActive[]uint32 = [64]uint32{}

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

    /// Initializes compositor root VMOs and connects to GPU.VK through SUP.DIR.
    /// @param dirEp Supervisor SUP.DIR channel endpoint handle.
    /// @param dirRingVaddr Mapped virtual base address of the directory ring.
    /// @param reqWidth Requested interactive desktop width in pixels, or 0 for default 640.
    /// @param reqHeight Requested interactive desktop height in pixels, or 0 for default 480.
    /// @param interactive True to enable full-resolution HiDPI desktop chrome and cursor overlay.
    /// @returns True when scanout swapchains and GPU.VK registration succeeded.
    public func Initialize(
        dirEp uint64,
        dirRingVaddr uint64,
        reqWidth uint32,
        reqHeight uint32,
        interactive bool
    ) bool {
        _dirEp = dirEp
        _dirRingVaddr = dirRingVaddr
        CompositedFrames = 0UL
        PartialDamageFrames = 0UL
        LastFrameCycles = 0UL
        MaxFrameCycles = 0UL
        LastFrameHash = 0UL
        GpuBackendKind = 0U
        GpuReconnectCount = 0U
        _timelineSeq = 0UL
        _nextReqId = 1UL
        _activeWinCount = 0
        _prevPointerButtons = 0U
        _hoverWinId = 0U
        _dragSlot = -1
        InteractiveMode = interactive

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
            Shutdown()
            return false
        }

        SipAbi.WriteU64(TimelineBase + 0x00UL, 0UL)
        SipAbi.MemoryFence()

        if !ConnectAndRegisterGpuResources(false) {
            Shutdown()
            return false
        }
        return true
    }

    /// Creates a positioned Z-ordered compositor client window and returns its one-based WindowId.
    /// @param sessionIdx Owning client session index.
    /// @param x Screen left X coordinate.
    /// @param y Screen top Y coordinate.
    /// @param w Window width in pixels.
    /// @param h Window height in pixels.
    /// @param zOrder Window Z-order priority.
    /// @param winFlags Window creation flags (such as WindowFlagChromeless).
    /// @param title0 First 8-byte ASCII title chunk.
    /// @param title1 Second 8-byte ASCII title chunk.
    /// @param outWinId Receives the allocated one-based WindowId.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func CreateWindow(
        sessionIdx int32,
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
        if w == 0U || h == 0U || w > ActiveWidth || h > ActiveHeight || x >= ActiveWidth || y >= ActiveHeight {
            return SipServiceProtocol.RpcErrInvalid
        }
        var slot int32 = -1
        var i int32 = 0
        while i < MaxWindows {
            if _winActive[i] == 0U {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            return SipServiceProtocol.RpcErrNoSpace
        }

        _winActive[slot] = 1U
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
        RebuildZOrder()
        MarkWindowChromeDirty(slot)
        outWinId = uint32(slot + 1)
        return SipServiceProtocol.RpcOk
    }

    /// Attaches a client-transferred surface VMO grant to <paramref name="winId"/> and registers it zero-copy with GPU.VK atomically.
    /// @param sessionIdx Owning client session index.
    /// @param winId One-based window identifier (1..64).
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
        if winId == 0U || winId > uint32(MaxWindows) || surfaceVmo == 0UL {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = int32(winId - 1U)
        if _winActive[slot] == 0U {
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

        if winId == 0U || winId > uint32(MaxWindows) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = int32(winId - 1U)
        if _winActive[slot] == 0U {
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
        if winId == 0U || winId > uint32(MaxWindows) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = int32(winId - 1U)
        if _winActive[slot] == 0U {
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
        _winActive[slot] = 0U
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
        if _dragSlot == slot {
            _dragSlot = -1
        }
        if _hoverWinId == winId {
            _hoverWinId = 0U
        }
        if FocusedWindowId == winId {
            FocusedWindowId = 0U
        }
        RebuildZOrder()
        return SipServiceProtocol.RpcOk
    }

    /// Releases every window owned by <paramref name="sessionIdx"/>, or all windows when negative.
    /// @param sessionIdx Target client session index, or -1 for full shutdown.
    public func DestroyAllWindowsForSession(sessionIdx int32) void {
        var i int32 = 0
        while i < MaxWindows {
            if _winActive[i] != 0U {
                if sessionIdx < 0 || _winOwner[i] == sessionIdx {
                    let _ = DestroyWindow(-1, uint32(i + 1))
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
        if _gpuEp != 0UL {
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
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let _ = SipServiceProtocol.CallSessionBlocking(
                    _gpuEp,
                    GpuRingBase,
                    VulkanCapsuleProtocol.VkOpDestroyTimelineSemaphore,
                    0U,
                    AllocReqId(),
                    uint64(_gpuTimelineId),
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
                let winId = uint32(i + 1)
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
    /// @param winId One-based window identifier.
    /// @param outNewZ Receives the updated Z-order value.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func FocusWindow(winId uint32, out outNewZ uint64) int32 {
        outNewZ = 0UL
        if winId == 0U || winId > uint32(MaxWindows) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = int32(winId - 1U)
        if _winActive[slot] == 0U {
            return SipServiceProtocol.RpcErrNotFound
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
            if prevFocused != 0U && prevFocused <= uint32(MaxWindows) && _winActive[int32(prevFocused - 1U)] != 0U {
                let prevSlot = int32(prevFocused - 1U)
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
        MarkWindowChromeDirty(slot)
        outNewZ = uint64(_winZ[slot])
        return SipServiceProtocol.RpcOk
    }

    /// Moves <paramref name="winId"/> to screen coordinates (<paramref name="newX"/>, <paramref name="newY"/>) clamped to the active desktop.
    /// @param winId One-based window identifier.
    /// @param newX Target left X coordinate.
    /// @param newY Target top Y coordinate.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func MoveWindow(winId uint32, newX uint32, newY uint32) int32 {
        if winId == 0U || winId > uint32(MaxWindows) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = int32(winId - 1U)
        if _winActive[slot] == 0U {
            return SipServiceProtocol.RpcErrNotFound
        }
        let minY = if InteractiveMode && (_winFlags[slot] & VulkanCapsuleProtocol.WindowFlagChromeless) == 0U {
            (36U * UiScale) + (26U * UiScale)
        } else {
            0U
        }
        var clampedX = newX
        var clampedY = if newY < minY {
            minY
        } else {
            newY
        }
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
        let moved = clampedX != _winX[slot] || clampedY != _winY[slot]
        MarkWindowChromeDirty(slot)
        _winX[slot] = clampedX
        _winY[slot] = clampedY
        if moved {
            _winMaximized[slot] = 0U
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
    /// @param winId One-based window identifier.
    /// @param newW Requested visible width in pixels.
    /// @param newH Requested visible height in pixels.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func ResizeWindow(winId uint32, newW uint32, newH uint32) int32 {
        if winId == 0U || winId > uint32(MaxWindows) || newW < 64U || newH < 48U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = int32(winId - 1U)
        if _winActive[slot] == 0U {
            return SipServiceProtocol.RpcErrNotFound
        }
        if newW > ActiveWidth || newH > ActiveHeight {
            return SipServiceProtocol.RpcErrInvalid
        }
        let changed = newW != _winW[slot] || newH != _winH[slot]
        MarkWindowChromeDirty(slot)
        _winW[slot] = newW
        _winH[slot] = newH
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
        if winId == 0U || winId > uint32(MaxWindows) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = int32(winId - 1U)
        if _winActive[slot] == 0U {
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

    /// Toggles maximized geometry for non-chromeless window <paramref name="slot"/> and notifies its owner.
    /// @param slot Zero-based window slot index.
    private func ToggleMaximizeWindow(slot int32) void {
        if slot < 0 || slot >= MaxWindows || _winActive[slot] == 0U {
            return
        }
        if (_winFlags[slot] & VulkanCapsuleProtocol.WindowFlagChromeless) != 0U {
            return
        }
        let winId = uint32(slot + 1)
        let borderPx = 2U * UiScale
        let chromeTop = (26U * UiScale) + borderPx
        let topBarH = 36U * UiScale

        MarkWindowChromeDirty(slot)
        if _winMaximized[slot] == 0U {
            _winSavedX[slot] = _winX[slot]
            _winSavedY[slot] = _winY[slot]
            _winSavedW[slot] = _winW[slot]
            _winSavedH[slot] = _winH[slot]
            _winMaximized[slot] = 1U

            let maxX = borderPx
            let maxY = topBarH + chromeTop
            let maxW = if ActiveWidth > (borderPx * 2U + 64U) {
                ActiveWidth - (borderPx * 2U)
            } else {
                64U
            }
            let maxH = if ActiveHeight > (maxY + borderPx + 48U) {
                ActiveHeight - maxY - borderPx
            } else {
                48U
            }
            _winX[slot] = maxX
            _winY[slot] = maxY
            _winW[slot] = maxW
            _winH[slot] = maxH
        } else {
            _winMaximized[slot] = 0U
            if _winSavedW[slot] >= 64U && _winSavedH[slot] >= 48U {
                _winX[slot] = _winSavedX[slot]
                _winY[slot] = _winSavedY[slot]
                _winW[slot] = _winSavedW[slot]
                _winH[slot] = _winSavedH[slot]
            }
        }
        MarkWindowChromeDirty(slot)
        CompositorEventHub.Enqueue(
            _winOwner[slot],
            winId,
            VulkanCapsuleProtocol.CompEventMoved,
            _winX[slot],
            _winY[slot],
            0U,
            0U
        )
        CompositorEventHub.Enqueue(
            _winOwner[slot],
            winId,
            VulkanCapsuleProtocol.CompEventResized,
            _winW[slot],
            _winH[slot],
            UiScale,
            0U
        )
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
        if _gpuEp == 0UL || _scanoutImg0 == 0U || _scanoutImg1 == 0U || _gpuTimelineId == 0U {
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

        let borderPx = if InteractiveMode {
            2U * UiScale
        } else {
            2U
        }
        let titleBarH = if InteractiveMode {
            26U * UiScale
        } else {
            18U
        }
        let chromeTop = titleBarH + borderPx
        let shadowBlur = if InteractiveMode {
            12U * UiScale
        } else {
            0U
        }
        let shadowOffY = if InteractiveMode {
            4U * UiScale
        } else {
            0U
        }

        var idx int32 = 0
        while idx < _activeWinCount {
            let slot = _zSortedSlots[idx]
            idx = idx + 1

            let wx = _winX[slot]
            let wy = _winY[slot]
            let ww = _winW[slot]
            let wh = _winH[slot]
            let isChromeless = (_winFlags[slot] & VulkanCapsuleProtocol.WindowFlagChromeless) != 0U

            if !isChromeless {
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
                let cullX0 = if bx >= shadowBlur {
                    bx - shadowBlur
                } else {
                    0U
                }
                let cullY0 = if by >= shadowBlur {
                    by - shadowBlur
                } else {
                    0U
                }
                let cullX1 = bxEnd + shadowBlur
                let cullY1 = byEnd + shadowBlur + shadowOffY
                if cullX1 <= scX0 || cullX0 >= scX1 || cullY1 <= scY0 || cullY0 >= scY1 {
                    continue
                }

                let ty = if wy >= titleBarH {
                    wy - titleBarH
                } else {
                    0U
                }
                let th = wy - ty
                if InteractiveMode {
                    let isFocused = FocusedWindowId == uint32(slot + 1)
                    let cornerRadius = 8U * UiScale
                    if (cursor + 48UL) <= CmdBufWriteLimit {
                        cursor = VulkanCapsuleProtocol.WriteCmdDrawBoxShadow(
                            CmdBufBase,
                            cursor,
                            int32(bx),
                            int32(by),
                            bxEnd - bx,
                            byEnd - by,
                            cornerRadius,
                            shadowBlur,
                            0,
                            CompositorTheme.ShadowColor(isFocused),
                            0,
                            int32(shadowOffY)
                        )
                    }
                    if (cursor + 48UL) <= CmdBufWriteLimit {
                        cursor = VulkanCapsuleProtocol.WriteCmdDrawRoundedRect(
                            CmdBufBase,
                            cursor,
                            int32(bx),
                            int32(by),
                            bxEnd - bx,
                            byEnd - by,
                            cornerRadius,
                            borderPx,
                            CompositorTheme.FrameFill(isFocused),
                            CompositorTheme.FrameBorder(isFocused),
                            0U
                        )
                    }
                    if th > 0U && (cursor + 48UL) <= CmdBufWriteLimit {
                        let innerRadius = if cornerRadius > borderPx {
                            cornerRadius - borderPx
                        } else {
                            0U
                        }
                        cursor = VulkanCapsuleProtocol.WriteCmdDrawLinearGradientRect(
                            CmdBufBase,
                            cursor,
                            int32(wx),
                            int32(ty),
                            ww,
                            th,
                            CompositorTheme.TitleBarTop(isFocused),
                            CompositorTheme.TitleBarBottom(isFocused),
                            innerRadius,
                            0U
                        )
                    }
                    if wy >= titleBarH {
                        let closeSz = 16U * UiScale
                        let btnGap = 5U * UiScale
                        let btnRadius = 4U * UiScale
                        let hasClose = ww > (closeSz + (8U * UiScale))
                        let hasMax = ww > ((closeSz * 2U) + (20U * UiScale))
                        let reservedRight = if hasMax {
                            (closeSz * 2U) + (btnGap * 3U)
                        } else if hasClose {
                            closeSz + (btnGap * 2U)
                        } else {
                            8U * UiScale
                        }
                        let titleLeftPad = 10U * UiScale
                        if _fontAtlasGpuImg != 0U && ww > (titleLeftPad + reservedRight) {
                            let textY = int32(ty) +
                                int32(
                                if th > CompositorFontAtlas.CellHeight {
                                    (th - CompositorFontAtlas.CellHeight) / 2U
                                } else {
                                    0U
                                }
                            )
                            CompositorFontAtlas.EmitInlineTitle(
                                CmdBufBase,
                                ref cursor,
                                CmdBufWriteLimit,
                                _fontAtlasGpuImg,
                                int32(wx + titleLeftPad),
                                textY,
                                ww - titleLeftPad - reservedRight,
                                _winTitle0[slot],
                                _winTitle1[slot],
                                CompositorTheme.TitleText(isFocused)
                            )
                        }
                        if hasClose {
                            let closeX = wx + ww - closeSz - btnGap
                            let closeY = ty + btnGap
                            if (cursor + 48UL) <= CmdBufWriteLimit {
                                cursor = VulkanCapsuleProtocol.WriteCmdDrawRoundedRect(
                                    CmdBufBase,
                                    cursor,
                                    int32(closeX),
                                    int32(closeY),
                                    closeSz,
                                    closeSz,
                                    btnRadius,
                                    0U,
                                    CompositorTheme.CloseButtonFill(),
                                    0U,
                                    0U
                                )
                            }
                            EmitClippedClearRect(
                                ref cursor,
                                closeX + (4U * UiScale),
                                closeY + (7U * UiScale),
                                8U * UiScale,
                                2U * UiScale,
                                scX0,
                                scY0,
                                scX1,
                                scY1,
                                CompositorTheme.CloseButtonGlyph()
                            )
                            if hasMax {
                                let maxX = closeX - closeSz - btnGap
                                if (cursor + 48UL) <= CmdBufWriteLimit {
                                    cursor = VulkanCapsuleProtocol.WriteCmdDrawRoundedRect(
                                        CmdBufBase,
                                        cursor,
                                        int32(maxX),
                                        int32(closeY),
                                        closeSz,
                                        closeSz,
                                        btnRadius,
                                        0U,
                                        CompositorTheme.MaxButtonFill(),
                                        0U,
                                        0U
                                    )
                                }
                                if (cursor + 48UL) <= CmdBufWriteLimit {
                                    cursor = VulkanCapsuleProtocol.WriteCmdDrawRoundedRect(
                                        CmdBufBase,
                                        cursor,
                                        int32(maxX + (4U * UiScale)),
                                        int32(closeY + (4U * UiScale)),
                                        8U * UiScale,
                                        8U * UiScale,
                                        1U * UiScale,
                                        1U * UiScale,
                                        0U,
                                        CompositorTheme.MaxButtonGlyph(),
                                        0U
                                    )
                                }
                            }
                        }
                    }
                } else {
                    EmitClippedClearRect(
                        ref cursor,
                        bx,
                        by,
                        bxEnd - bx,
                        byEnd - by,
                        scX0,
                        scY0,
                        scX1,
                        scY1,
                        0xFF334155U
                    )
                    if th > 0U {
                        EmitClippedClearRect(ref cursor, wx, ty, ww, th, scX0, scY0, scX1, scY1, 0xFF0F172AU)
                    }
                    if wy >= 13U {
                        EmitClippedClearRect(
                            ref cursor,
                            wx + 4U,
                            wy - 13U,
                            24U,
                            8U,
                            scX0,
                            scY0,
                            scX1,
                            scY1,
                            0xFF38BDF8U
                        )
                    }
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
                    cursor = VulkanCapsuleProtocol.WriteCmdBlitImage(
                        CmdBufBase,
                        cursor,
                        _winGpuImg[slot],
                        0U,
                        cx0 - wx,
                        cy0 - wy,
                        cx0,
                        cy0,
                        cx1 - cx0,
                        cy1 - cy0
                    )
                }
            }
        }
        if InteractiveMode && _cursorGpuImg != 0U {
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
        cursor = VulkanCapsuleProtocol.WriteCmdEndRendering(CmdBufBase, cursor, 0U)

        let waitVal = _timelineSeq
        let renderSigVal = _timelineSeq + 1UL
        let presentSigVal = _timelineSeq + 2UL
        let waitSigPacked = (uint64(_gpuTimelineId) << 32) | uint64(_gpuTimelineId)

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let subSt = SipServiceProtocol.CallSessionBlocking(
            _gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpSubmitCommandBuffer,
            VulkanCapsuleProtocol.SubmitFlagSkipHash,
            AllocReqId(),
            cursor << 32,
            waitSigPacked,
            waitVal,
            renderSigVal,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if subSt != SipServiceProtocol.RpcOk {
            return subSt
        }
        _timelineSeq = renderSigVal

        let imgFlags = (uint64(presentFlags) << 32) | uint64(targetImgId)
        let xyPacked = (uint64(scY0) << 32) | uint64(scX0)
        let whPacked = (uint64(dirtyH) << 32) | uint64(dirtyW)
        let presSt = SipServiceProtocol.CallSessionBlocking(
            _gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpPresentScanout,
            0U,
            AllocReqId(),
            imgFlags,
            xyPacked,
            whPacked,
            presentSigVal,
            uint64(_gpuTimelineId),
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if presSt != SipServiceProtocol.RpcOk {
            return presSt
        }

        _bufDirtyValid[backIdx] = 0U
        if !isFull {
            PartialDamageFrames = PartialDamageFrames + 1UL
        }
        _timelineSeq = presentSigVal
        CompositedFrames = CompositedFrames + 1UL
        if r1 != 0UL {
            LastFrameHash = r1
        }
        let elapsed = SipAbi.ReadTsc() - tStart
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

    /// Rebuilds the pre-sorted active window slot list ordered ascending by Z-order with stable slot-index tie breaking.
    private func RebuildZOrder() void {
        var count int32 = 0
        var s int32 = 0
        while s < MaxWindows {
            if _winActive[s] != 0U {
                let z = _winZ[s]
                var pos = count
                while pos > 0 && _winZ[_zSortedSlots[pos - 1]] > z {
                    _zSortedSlots[pos] = _zSortedSlots[pos - 1]
                    pos = pos - 1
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
            2U * UiScale
        } else {
            2U
        }
        let chromeTop = if InteractiveMode {
            28U * UiScale
        } else {
            20U
        }
        let shadowBlur = if InteractiveMode {
            12U * UiScale
        } else {
            0U
        }
        let shadowOffY = if InteractiveMode {
            4U * UiScale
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

        var connected = false
        var attempt int32 = 0
        while attempt < 128 {
            if TryConnectGpuSessionOnce() {
                connected = true
                break
            }
            let _ = SipAbi.ThreadYield()
            attempt = attempt + 1
        }
        if !connected {
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            _gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpQueryPhysicalDevice,
            0U,
            AllocReqId(),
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
            CloseGpuSession()
            return false
        }
        GpuBackendKind = uint32(r1 & 0xFFFFFFFFUL)

        var cmdGrant uint64 = 0UL
        if SipAbi.VmoGrant(_cmdVmo, SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer, out cmdGrant) != 0L {
            CloseGpuSession()
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(_gpuEp, cmdGrant) {
            let _ = SipAbi.CapRevoke(cmdGrant, 1UL)
            CloseGpuSession()
            return false
        }
        if SipServiceProtocol.CallSessionBlocking(
            _gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpRegisterCommandVmo,
            0U,
            AllocReqId(),
            CmdBufBytes,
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
            CloseGpuSession()
            return false
        }

        var tlGrant uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(_timelineVmo, rwRights, out tlGrant) != 0L {
            CloseGpuSession()
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(_gpuEp, tlGrant) {
            let _ = SipAbi.CapRevoke(tlGrant, 1UL)
            CloseGpuSession()
            return false
        }
        if SipServiceProtocol.CallSessionBlocking(
            _gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpCreateTimelineSemaphore,
            0U,
            AllocReqId(),
            _timelineSeq,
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
            CloseGpuSession()
            return false
        }
        _gpuTimelineId = uint32(r0 & 0xFFFFFFFFUL)

        if RegisterScanoutVmo(_scanoutVmo0, out _scanoutImg0) != SipServiceProtocol.RpcOk {
            CloseGpuSession()
            return false
        }
        if RegisterScanoutVmo(_scanoutVmo1, out _scanoutImg1) != SipServiceProtocol.RpcOk {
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

        w = 0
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

    /// Performs one Supervisor SUP.DIR DirOpConnect attempt to establish a fresh GPU.VK session channel.
    /// @returns True when GPU.VK accepted the new session ring.
    private func TryConnectGpuSessionOnce() bool {
        var ringVmo uint64 = 0UL
        var mapped uint64 = 0UL
        var cliEp uint64 = 0UL
        var srvEp uint64 = 0UL
        var cliRingGrant uint64 = 0UL
        let cliRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap

        var ok bool = SipAbi.VmoCreate(4096UL, out ringVmo) == 0L
        if ok {
            ok = SipAbi.VmoGrant(ringVmo, cliRights, out cliRingGrant) == 0L
        }
        if ok {
            ok = SipAbi.VmoMap(0UL, cliRingGrant, GpuRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if ok {
            SipServiceProtocol.InitSessionRing(GpuRingBase, 1U)
            ok = SipAbi.ChannelCreate(ringVmo, 16UL, out cliEp, out srvEp) == 0L
        }
        if !ok {
            if cliEp != 0UL {
                let _ = SipAbi.CapRevoke(cliEp, 0UL)
            }
            if srvEp != 0UL {
                let _ = SipAbi.CapRevoke(srvEp, 0UL)
            }
            if cliRingGrant != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, cliRingGrant, GpuRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(cliRingGrant, 1UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return false
        }

        if !SipServiceProtocol.SendHandleBlocking(_dirEp, srvEp) {
            let _ = SipAbi.CapRevoke(srvEp, 0UL)
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cliRingGrant, GpuRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cliRingGrant, 1UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(_dirEp, ringVmo) {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cliRingGrant, GpuRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cliRingGrant, 1UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _dirEp,
            _dirRingVaddr,
            SipServiceProtocol.DirOpConnect,
            0U,
            AllocReqId(),
            VulkanCapsuleProtocol.ServiceTagGpuVk,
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
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cliRingGrant, GpuRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cliRingGrant, 1UL)
            return false
        }

        _gpuEp = cliEp
        _gpuRingVmo = cliRingGrant
        return true
    }

    /// Registers one 640x480 compositor scanout root VMO with GPU.VK via an attenuated RW grant.
    /// @param rootVmo Root scanout VMO handle owned by COMP.EXE.
    /// @param outImageId Receives the allocated GPU.VK image identifier.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func RegisterScanoutVmo(rootVmo uint64, out outImageId uint32) int32 {
        outImageId = 0U
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var grant uint64 = 0UL
        if SipAbi.VmoGrant(rootVmo, rwRights, out grant) != 0L {
            return SipServiceProtocol.RpcErrDenied
        }
        if !SipServiceProtocol.SendHandleBlocking(_gpuEp, grant) {
            let _ = SipAbi.CapRevoke(grant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }

        let wh = (uint64(ActiveHeight) << 32) | uint64(ActiveWidth)
        let sf = (uint64(VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm) << 32) | uint64(ActiveStrideBytes)
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpRegisterImageVmo,
            0U,
            AllocReqId(),
            wh,
            sf,
            ActiveByteLength,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st == SipServiceProtocol.RpcOk {
            outImageId = uint32(r0 & 0xFFFFFFFFUL)
        }
        return st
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
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var grant uint64 = 0UL
        if SipAbi.VmoGrant(_cursorVmo, roRights, out grant) != 0L {
            return SipServiceProtocol.RpcErrDenied
        }
        if !SipServiceProtocol.SendHandleBlocking(_gpuEp, grant) {
            let _ = SipAbi.CapRevoke(grant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        let wh = (32UL << 32) | 32UL
        let sf = (uint64(VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm) << 32) | 128UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpRegisterImageVmo,
            0U,
            AllocReqId(),
            wh,
            sf,
            4096UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st == SipServiceProtocol.RpcOk {
            outImageId = uint32(r0 & 0xFFFFFFFFUL)
        }
        return st
    }

    /// Registers the pre-baked R8_UNORM anti-aliased glyph atlas VMO with GPU.VK.
    /// @param outImageId Receives the allocated GPU.VK image identifier.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func RegisterFontAtlasVmo(out outImageId uint32) int32 {
        outImageId = 0U
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var grant uint64 = 0UL
        if SipAbi.VmoGrant(_fontAtlasVmo, roRights, out grant) != 0L {
            return SipServiceProtocol.RpcErrDenied
        }
        if !SipServiceProtocol.SendHandleBlocking(_gpuEp, grant) {
            let _ = SipAbi.CapRevoke(grant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        let wh = (uint64(CompositorFontAtlas.AtlasHeight) << 32) | uint64(CompositorFontAtlas.AtlasWidth)
        let sf = (uint64(VulkanCapsuleProtocol.VkFormatR8Unorm) << 32) | uint64(CompositorFontAtlas.AtlasWidth)
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpRegisterImageVmo,
            0U,
            AllocReqId(),
            wh,
            sf,
            CompositorFontAtlas.AtlasByteLength,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st == SipServiceProtocol.RpcOk {
            outImageId = uint32(r0 & 0xFFFFFFFFUL)
        }
        return st
    }

    /// Derives a read-only sub-grant from window <paramref name="slot"/> and registers it zero-copy with GPU.VK.
    /// @param slot Zero-based compositor window slot index.
    /// @param outImageId Receives the allocated GPU.VK image identifier.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func RegisterWindowSurfaceOnGpu(slot int32, out outImageId uint32) int32 {
        outImageId = 0U
        if _gpuEp == 0UL {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var subGrant uint64 = 0UL
        if SipAbi.VmoGrant(_winSurfaceVmo[slot], roRights, out subGrant) != 0L {
            return SipServiceProtocol.RpcErrDenied
        }
        if !SipServiceProtocol.SendHandleBlocking(_gpuEp, subGrant) {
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
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpRegisterImageVmo,
            0U,
            AllocReqId(),
            wh,
            sf,
            _winByteLen[slot],
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st == SipServiceProtocol.RpcOk {
            outImageId = uint32(r0 & 0xFFFFFFFFUL)
        }
        return st
    }

    /// Sends VkOpUnregisterImageVmo to GPU.VK when the GPU session is alive.
    /// @param gpuImgId One-based GPU.VK image identifier.
    private func UnregisterGpuImageBestEffort(gpuImgId uint32) void {
        if _gpuEp == 0UL || gpuImgId == 0U {
            return
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            _gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpUnregisterImageVmo,
            0U,
            AllocReqId(),
            uint64(gpuImgId),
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

    /// Closes the active GPU.VK session endpoint and unmaps/closes its client-owned 4 KB session ring VMO.
    private func CloseGpuSession() void {
        if _gpuEp != 0UL {
            let _ = SipAbi.CapRevoke(_gpuEp, 0UL)
            _gpuEp = 0UL
        }
        if _gpuRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _gpuRingVmo, GpuRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_gpuRingVmo, 1UL)
            _gpuRingVmo = 0UL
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

        if InteractiveMode && !leftNow {
            _dragSlot = -1
        }
        if InteractiveMode && leftNow && _dragSlot >= 0 && _winActive[_dragSlot] != 0U {
            let rawX = int32(CursorX) - _dragOffX
            let rawY = int32(CursorY) - _dragOffY
            let targetX = if rawX < 0 {
                0U
            } else {
                uint32(rawX)
            }
            let targetY = if rawY < 0 {
                0U
            } else {
                uint32(rawY)
            }
            let _ = MoveWindow(uint32(_dragSlot + 1), targetX, targetY)
            outFocusedWinId = FocusedWindowId
            outTopZ = _winZ[_dragSlot]
            outHitWinId = uint32(_dragSlot + 1)
            return SipServiceProtocol.RpcOk
        }

        let borderPx = if InteractiveMode {
            2U * UiScale
        } else {
            2U
        }
        let titleBarH = if InteractiveMode {
            26U * UiScale
        } else {
            18U
        }
        let chromeTop = titleBarH + borderPx

        var hitIdx int32 = -1
        var hitZ uint32 = 0U
        var maxZ uint32 = 0U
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
                    }
                }
            }
            i = i + 1
        }

        if hitIdx >= 0 {
            outHitWinId = uint32(hitIdx + 1)
        }

        if _hoverWinId != outHitWinId {
            if _hoverWinId != 0U && _hoverWinId <= uint32(MaxWindows) && _winActive[int32(_hoverWinId - 1U)] != 0U {
                let prevHoverSlot = int32(_hoverWinId - 1U)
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
                let winId = uint32(hitIdx + 1)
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
                    if prevFocused != 0U &&
                        prevFocused <= uint32(MaxWindows) &&
                        _winActive[int32(prevFocused - 1U)] != 0U {
                        let prevSlot = int32(prevFocused - 1U)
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

                if InteractiveMode &&
                    _winY[hitIdx] >= titleBarH &&
                    CursorY < _winY[hitIdx] &&
                    CursorY >= (_winY[hitIdx] - titleBarH) {
                    let closeSz = 16U * UiScale
                    let btnGap = 5U * UiScale
                    let closeY = (_winY[hitIdx] - titleBarH) + btnGap
                    var handledTitleBtn = false
                    if _winW[hitIdx] > (closeSz + (8U * UiScale)) && CursorY >= closeY && CursorY < (closeY + closeSz) {
                        let closeX = _winX[hitIdx] + _winW[hitIdx] - closeSz - btnGap
                        if CursorX >= closeX && CursorX < (closeX + closeSz) {
                            outClosedWinId = winId
                            handledTitleBtn = true
                            CompositorEventHub.Enqueue(
                                _winOwner[hitIdx],
                                winId,
                                VulkanCapsuleProtocol.CompEventCloseRequested,
                                0U,
                                0U,
                                0U,
                                0U
                            )
                        } else if _winW[hitIdx] > ((closeSz * 2U) + (20U * UiScale)) {
                            let maxX = closeX - closeSz - btnGap
                            if CursorX >= maxX && CursorX < (maxX + closeSz) {
                                handledTitleBtn = true
                                ToggleMaximizeWindow(hitIdx)
                            }
                        }
                    }
                    if !handledTitleBtn {
                        _dragSlot = hitIdx
                        _dragOffX = int32(CursorX) - int32(_winX[hitIdx])
                        _dragOffY = int32(CursorY) - int32(_winY[hitIdx])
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
                let hitWin = uint32(hitIdx + 1)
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

    /// Routes a keyboard press or release event to the currently focused compositor window's client event queue.
    /// @param packedKey Packed key event (low 16 bits key code, high 16 bits modifiers).
    /// @param unicodeChar Optional decoded Unicode code point.
    /// @param isRelease True for key release, false for key press.
    /// @returns RpcOk when routed or dropped cleanly when no window is focused.
    public func HandleKeyInput(packedKey uint32, unicodeChar uint32, isRelease bool) int32 {
        if FocusedWindowId == 0U || FocusedWindowId > uint32(MaxWindows) {
            return SipServiceProtocol.RpcOk
        }
        let slot = int32(FocusedWindowId - 1U)
        if _winActive[slot] == 0U {
            return SipServiceProtocol.RpcOk
        }
        let keyCode = packedKey & 0xFFFFU
        let mods = packedKey >> 16
        let evKind = if isRelease {
            VulkanCapsuleProtocol.CompEventKeyUp
        } else {
            VulkanCapsuleProtocol.CompEventKeyDown
        }
        CompositorEventHub.Enqueue(_winOwner[slot], FocusedWindowId, evKind, keyCode, mods, unicodeChar, 0U)
        return SipServiceProtocol.RpcOk
    }

    /// Allocates the next monotonic 64-bit RPC correlation identifier.
    /// @returns Unique non-zero request identifier.
    private func AllocReqId() uint64 {
        let id = _nextReqId
        _nextReqId = _nextReqId + 1UL
        return id
    }
}
