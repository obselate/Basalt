using System;
using Basalt.Sdk;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Desktop.Sdk
{
    /// <summary>Compositor telemetry snapshot returned by <see cref="BasaltDesktopSession.QueryStats"/>.</summary>
    public readonly struct BasaltDesktopStats
    {
        /// <summary>Number of currently active compositor windows.</summary>
        public readonly uint ActiveWindows;

        /// <summary>Cumulative composited desktop frames.</summary>
        public readonly ulong CompositedFrames;

        /// <summary>Last composited desktop framebuffer 64-bit FNV-1a digest.</summary>
        public readonly ulong LastFrameHash;

        /// <summary>Cumulative GPU driver reconnect events observed by `UI.COMP`.</summary>
        public readonly ulong GpuReconnects;

        /// <summary>Active GPU backend kind identifier reported by `UI.COMP` (`GpuBackend*`).</summary>
        public readonly uint GpuBackendKind;

        /// <summary>Initializes a new desktop compositor telemetry snapshot.</summary>
        /// <param name="activeWindows">Active window count.</param>
        /// <param name="compositedFrames">Composited frame count.</param>
        /// <param name="lastFrameHash">Last frame digest.</param>
        /// <param name="gpuReconnects">GPU reconnect count.</param>
        public BasaltDesktopStats(uint activeWindows, ulong compositedFrames, ulong lastFrameHash, ulong gpuReconnects)
            : this(activeWindows, compositedFrames, lastFrameHash, gpuReconnects, 0U)
        {
        }

        /// <summary>Initializes a new desktop compositor telemetry snapshot including the active GPU backend kind.</summary>
        /// <param name="activeWindows">Active window count.</param>
        /// <param name="compositedFrames">Composited frame count.</param>
        /// <param name="lastFrameHash">Last frame digest.</param>
        /// <param name="gpuReconnects">GPU reconnect count.</param>
        /// <param name="gpuBackendKind">Active `VulkanCapsuleProtocol.GpuBackend*` identifier.</param>
        public BasaltDesktopStats(
            uint activeWindows,
            ulong compositedFrames,
            ulong lastFrameHash,
            ulong gpuReconnects,
            uint gpuBackendKind)
        {
            ActiveWindows = activeWindows;
            CompositedFrames = compositedFrames;
            LastFrameHash = lastFrameHash;
            GpuReconnects = gpuReconnects;
            GpuBackendKind = gpuBackendKind;
        }

        /// <summary>Unpacks a <see cref="BasaltDesktopStats"/> value from a `CompOpQueryStats` <see cref="RpcReply"/>.</summary>
        /// <param name="reply">Reply returned by `CompOpQueryStats`.</param>
        /// <returns>Decoded telemetry snapshot.</returns>
        public static BasaltDesktopStats FromRpcReply(RpcReply reply)
            => new BasaltDesktopStats(
                (uint)reply.Res0,
                reply.Res1,
                reply.Res2,
                reply.Res3 >> 32,
                VulkanCapsuleProtocol.UnpackLowU32(reply.Res3));
    }

    /// <summary>Active desktop display geometry, DPI scaling factor, cursor position, and focus state returned by `CompOpQueryDesktopGeometry`.</summary>
    public readonly struct BasaltDesktopGeometry
    {
        /// <summary>Active desktop scanout width in pixels.</summary>
        public readonly uint Width;

        /// <summary>Active desktop scanout height in pixels.</summary>
        public readonly uint Height;

        /// <summary>Active integer HiDPI UI scale factor (1 or 2).</summary>
        public readonly uint UiScale;

        /// <summary>Current desktop cursor X coordinate in pixels.</summary>
        public readonly uint CursorX;

        /// <summary>Current desktop cursor Y coordinate in pixels.</summary>
        public readonly uint CursorY;

        /// <summary>One-based identifier of the currently focused window, or 0 when unfocused.</summary>
        public readonly uint FocusedWindowId;

        /// <summary>Initializes a new desktop geometry snapshot.</summary>
        /// <param name="width">Desktop width in pixels.</param>
        /// <param name="height">Desktop height in pixels.</param>
        /// <param name="uiScale">Integer HiDPI scale factor.</param>
        /// <param name="cursorX">Cursor X coordinate.</param>
        /// <param name="cursorY">Cursor Y coordinate.</param>
        /// <param name="focusedWindowId">Focused window identifier, or 0.</param>
        public BasaltDesktopGeometry(
            uint width,
            uint height,
            uint uiScale,
            uint cursorX,
            uint cursorY,
            uint focusedWindowId)
        {
            Width = width;
            Height = height;
            UiScale = uiScale;
            CursorX = cursorX;
            CursorY = cursorY;
            FocusedWindowId = focusedWindowId;
        }

        /// <summary>Unpacks a <see cref="BasaltDesktopGeometry"/> value from a `CompOpQueryDesktopGeometry` <see cref="RpcReply"/>.</summary>
        /// <param name="reply">Reply returned by `CompOpQueryDesktopGeometry`.</param>
        /// <returns>Decoded desktop geometry snapshot.</returns>
        public static BasaltDesktopGeometry FromRpcReply(RpcReply reply)
            => new BasaltDesktopGeometry(
                VulkanCapsuleProtocol.UnpackLowU32(reply.Res0),
                VulkanCapsuleProtocol.UnpackHighU32(reply.Res0),
                reply.Res1 >= 1UL ? (uint)reply.Res1 : 1U,
                VulkanCapsuleProtocol.UnpackLowU32(reply.Res2),
                VulkanCapsuleProtocol.UnpackHighU32(reply.Res2),
                (uint)reply.Res3);
    }

    /// <summary>Input or window lifecycle event delivered by `UI.COMP` via the SPSC event ring or `CompOpPollEvent`.</summary>
    public readonly struct BasaltWindowEvent
    {
        /// <summary>One-based target window identifier, or 0 for desktop-level events.</summary>
        public readonly uint WindowId;

        /// <summary>Event kind constant (`VulkanCapsuleProtocol.CompEvent*`).</summary>
        public readonly uint Kind;

        /// <summary>First 32-bit event payload word.</summary>
        public readonly uint Param0;

        /// <summary>Second 32-bit event payload word.</summary>
        public readonly uint Param1;

        /// <summary>Third 32-bit event payload word.</summary>
        public readonly uint Param2;

        /// <summary>Fourth 32-bit event payload word.</summary>
        public readonly uint Param3;

        /// <summary>Monotonic TSC timestamp recorded by `UI.COMP` when the event was generated.</summary>
        public readonly ulong TimestampTsc;

        /// <summary>Initializes a new compositor window event.</summary>
        /// <param name="windowId">Target one-based window identifier.</param>
        /// <param name="kind">Event kind constant.</param>
        /// <param name="param0">First payload word.</param>
        /// <param name="param1">Second payload word.</param>
        /// <param name="param2">Third payload word.</param>
        /// <param name="param3">Fourth payload word.</param>
        /// <param name="timestampTsc">Monotonic TSC timestamp.</param>
        public BasaltWindowEvent(
            uint windowId,
            uint kind,
            uint param0,
            uint param1,
            uint param2,
            uint param3,
            ulong timestampTsc)
        {
            WindowId = windowId;
            Kind = kind;
            Param0 = param0;
            Param1 = param1;
            Param2 = param2;
            Param3 = param3;
            TimestampTsc = timestampTsc;
        }

        /// <summary>Gets a value indicating whether this event holds a non-empty event kind.</summary>
        public bool HasEvent => Kind != VulkanCapsuleProtocol.CompEventNone;

        /// <summary>Gets the window-local pointer X coordinate or moved X coordinate (<see cref="Param0"/>).</summary>
        public uint X => Param0;

        /// <summary>Gets the window-local pointer Y coordinate or moved Y coordinate (<see cref="Param1"/>).</summary>
        public uint Y => Param1;

        /// <summary>Gets the resized window width (<see cref="Param0"/>).</summary>
        public uint Width => Param0;

        /// <summary>Gets the resized window height (<see cref="Param1"/>).</summary>
        public uint Height => Param1;

        /// <summary>Gets the HiDPI UI scale factor on resize events (<see cref="Param2"/>).</summary>
        public uint UiScale => Param2;

        /// <summary>Gets the keyboard key code on key events (<see cref="Param0"/>).</summary>
        public uint KeyCode => Param0;

        /// <summary>Gets the keyboard modifier bitmask on key events (<see cref="Param1"/>).</summary>
        public uint KeyModifiers => Param1;

        /// <summary>Gets the Unicode code point on key events (<see cref="Param2"/>).</summary>
        public uint UnicodeChar => Param2;

        /// <summary>Gets a value indicating whether the window gained focus on `CompEventFocusChanged`.</summary>
        public bool IsFocused => Param0 != 0U;

        /// <summary>Gets the signed horizontal relative pointer delta on `CompEventPointerRelative`.</summary>
        public int DeltaX => (int)Param0;

        /// <summary>Gets the signed vertical relative pointer delta on `CompEventPointerRelative`.</summary>
        public int DeltaY => (int)Param1;

        /// <summary>Gets a value indicating whether pointer capture is active on `CompEventCaptureChanged`.</summary>
        public bool IsCaptured => Param0 != 0U;

        /// <summary>Gets the liveness ping correlation nonce on `CompEventPing`.</summary>
        public uint PingNonce => Param0;

        /// <summary>Unpacks a <see cref="BasaltWindowEvent"/> from a `CompOpPollEvent` <see cref="RpcReply"/>.</summary>
        /// <param name="reply">Reply returned by `CompOpPollEvent`.</param>
        /// <returns>Decoded event value.</returns>
        public static BasaltWindowEvent FromRpcReply(RpcReply reply)
            => new BasaltWindowEvent(
                VulkanCapsuleProtocol.UnpackHighU32(reply.Res0),
                VulkanCapsuleProtocol.UnpackLowU32(reply.Res0),
                VulkanCapsuleProtocol.UnpackLowU32(reply.Res1),
                VulkanCapsuleProtocol.UnpackHighU32(reply.Res1),
                VulkanCapsuleProtocol.UnpackLowU32(reply.Res2),
                VulkanCapsuleProtocol.UnpackHighU32(reply.Res2),
                reply.Res3);
    }

    /// <summary>Read-only metadata record describing one active `UI.COMP` window returned by <see cref="BasaltDesktopSession.ListWindows"/>.</summary>
    public readonly struct BasaltWindowInfo
    {
        /// <summary>Byte stride of each serialized window descriptor record written by `CompOpListWindows`.</summary>
        public const ulong WireRecordBytes = 64UL;

        /// <summary>One-based compositor window identifier.</summary>
        public readonly uint WindowId;

        /// <summary>Current desktop X coordinate in pixels.</summary>
        public readonly uint X;

        /// <summary>Current desktop Y coordinate in pixels.</summary>
        public readonly uint Y;

        /// <summary>Current client width in pixels.</summary>
        public readonly uint Width;

        /// <summary>Current client height in pixels.</summary>
        public readonly uint Height;

        /// <summary>Current Z-order layer priority.</summary>
        public readonly uint ZOrder;

        /// <summary>Window creation flags (such as `VulkanCapsuleProtocol.WindowFlagChromeless`).</summary>
        public readonly uint Flags;

        /// <summary>True when this window currently holds compositor keyboard focus.</summary>
        public readonly bool IsFocused;

        /// <summary>First 8 bytes of the inline ASCII window title packed little-endian.</summary>
        public readonly ulong Title0;

        /// <summary>Second 8 bytes of the inline ASCII window title packed little-endian.</summary>
        public readonly ulong Title1;

        /// <summary>Packed Desktop GUI v1 state, workspace, pin, parent, and metadata flags word from record offset `0x30`.</summary>
        public readonly uint PackedMeta;

        /// <summary>Monotonic MRU focus sequence number from record offset `0x34`.</summary>
        public readonly uint MruSeq;

        /// <summary>Application grouping tag from record offset `0x38`.</summary>
        public readonly ulong AppGroupTag;

        /// <summary>Initializes a new decoded compositor window metadata record with default v1 metadata fields.</summary>
        /// <param name="windowId">One-based window identifier.</param>
        /// <param name="x">Desktop X coordinate.</param>
        /// <param name="y">Desktop Y coordinate.</param>
        /// <param name="width">Window width in pixels.</param>
        /// <param name="height">Window height in pixels.</param>
        /// <param name="zOrder">Z-order priority.</param>
        /// <param name="flags">Window flags.</param>
        /// <param name="isFocused">True when focused.</param>
        /// <param name="title0">Inline ASCII title word 0.</param>
        /// <param name="title1">Inline ASCII title word 1.</param>
        public BasaltWindowInfo(
            uint windowId,
            uint x,
            uint y,
            uint width,
            uint height,
            uint zOrder,
            uint flags,
            bool isFocused,
            ulong title0,
            ulong title1)
            : this(windowId, x, y, width, height, zOrder, flags, isFocused, title0, title1, 0U, 0U, 0UL)
        {
        }

        /// <summary>Initializes a new decoded compositor window metadata record including Desktop GUI v1 state fields.</summary>
        /// <param name="windowId">One-based window identifier.</param>
        /// <param name="x">Desktop X coordinate.</param>
        /// <param name="y">Desktop Y coordinate.</param>
        /// <param name="width">Window width in pixels.</param>
        /// <param name="height">Window height in pixels.</param>
        /// <param name="zOrder">Z-order priority.</param>
        /// <param name="flags">Window flags.</param>
        /// <param name="isFocused">True when focused.</param>
        /// <param name="title0">Inline ASCII title word 0.</param>
        /// <param name="title1">Inline ASCII title word 1.</param>
        /// <param name="packedMeta">Packed state, workspace, pin, parent, and metadata flags.</param>
        /// <param name="mruSeq">Monotonic MRU focus sequence number.</param>
        /// <param name="appGroupTag">Application grouping tag.</param>
        public BasaltWindowInfo(
            uint windowId,
            uint x,
            uint y,
            uint width,
            uint height,
            uint zOrder,
            uint flags,
            bool isFocused,
            ulong title0,
            ulong title1,
            uint packedMeta,
            uint mruSeq,
            ulong appGroupTag)
        {
            WindowId = windowId;
            X = x;
            Y = y;
            Width = width;
            Height = height;
            ZOrder = zOrder;
            Flags = flags;
            IsFocused = isFocused;
            Title0 = title0;
            Title1 = title1;
            PackedMeta = packedMeta;
            MruSeq = mruSeq;
            AppGroupTag = appGroupTag;
        }

        /// <summary>Gets a value indicating whether this window was created with `WindowFlagChromeless`.</summary>
        public bool IsChromeless => (Flags & VulkanCapsuleProtocol.WindowFlagChromeless) != 0U;

        /// <summary>Gets the decoded `VulkanCapsuleProtocol.WindowState*` placement state.</summary>
        public uint WindowState => VulkanCapsuleProtocol.UnpackWindowState(PackedMeta);

        /// <summary>Gets the zero-based linked workspace identifier owning this window.</summary>
        public uint WorkspaceId => VulkanCapsuleProtocol.UnpackWindowWorkspace(PackedMeta);

        /// <summary>Gets the numbered switcher pin (`1..9`), or 0 when unpinned.</summary>
        public uint PinNumber => VulkanCapsuleProtocol.UnpackWindowPin(PackedMeta);

        /// <summary>Gets the owning parent window identifier, or 0 when unowned.</summary>
        public uint ParentWindowId => VulkanCapsuleProtocol.UnpackWindowParent(PackedMeta);

        /// <summary>Gets a value indicating whether the window has an active background attention request.</summary>
        public bool NeedsAttention => (VulkanCapsuleProtocol.UnpackWindowMetaFlags(PackedMeta) & VulkanCapsuleProtocol.WindowMetaFlagAttention) != 0U;

        /// <summary>Gets a value indicating whether the window sits in the Always on top layer.</summary>
        public bool IsAlwaysOnTop => (VulkanCapsuleProtocol.UnpackWindowMetaFlags(PackedMeta) & VulkanCapsuleProtocol.WindowMetaFlagAlwaysOnTop) != 0U;

        /// <summary>Gets a value indicating whether the window is currently minimized.</summary>
        public bool IsMinimized => (VulkanCapsuleProtocol.UnpackWindowMetaFlags(PackedMeta) & VulkanCapsuleProtocol.WindowMetaFlagMinimized) != 0U;

        /// <summary>Gets a value indicating whether the window is temporarily displaced by a disconnected display.</summary>
        public bool IsDisplaced => (VulkanCapsuleProtocol.UnpackWindowMetaFlags(PackedMeta) & VulkanCapsuleProtocol.WindowMetaFlagDisplaced) != 0U;

        /// <summary>Decodes one 64-byte `CompOpListWindows` record from Ring-3 virtual memory at <paramref name="recordAddr"/>.</summary>
        /// <param name="recordAddr">Readable Ring-3 virtual address of the 64-byte descriptor record.</param>
        /// <returns>Decoded <see cref="BasaltWindowInfo"/> value.</returns>
        public static BasaltWindowInfo ReadFromMemory(ulong recordAddr)
            => new BasaltWindowInfo(
                BasaltAbi.ReadU32(recordAddr + 0x00UL),
                BasaltAbi.ReadU32(recordAddr + 0x04UL),
                BasaltAbi.ReadU32(recordAddr + 0x08UL),
                BasaltAbi.ReadU32(recordAddr + 0x0CUL),
                BasaltAbi.ReadU32(recordAddr + 0x10UL),
                BasaltAbi.ReadU32(recordAddr + 0x14UL),
                BasaltAbi.ReadU32(recordAddr + 0x18UL),
                BasaltAbi.ReadU32(recordAddr + 0x1CUL) != 0U,
                BasaltAbi.ReadU64(recordAddr + 0x20UL),
                BasaltAbi.ReadU64(recordAddr + 0x28UL),
                BasaltAbi.ReadU32(recordAddr + 0x30UL),
                BasaltAbi.ReadU32(recordAddr + 0x34UL),
                BasaltAbi.ReadU64(recordAddr + 0x38UL));

        /// <summary>Copies the decoded inline ASCII title (up to 16 printable bytes) into <paramref name="destination"/>.</summary>
        /// <param name="destination">Target byte buffer.</param>
        /// <param name="offset">Starting write index in <paramref name="destination"/>.</param>
        /// <param name="maxLength">Maximum bytes to write.</param>
        /// <returns>Exact number of ASCII title bytes written.</returns>
        public int CopyTitleAscii(byte[] destination, int offset, int maxLength)
        {
            if (destination == null || offset < 0 || maxLength <= 0 || offset >= destination.Length)
            {
                return 0;
            }
            int avail = destination.Length - offset;
            int cap = maxLength < avail ? maxLength : avail;
            if (cap > 16)
            {
                cap = 16;
            }
            int written = 0;
            for (int i = 0; i < cap; i++)
            {
                byte ch = i < 8
                    ? (byte)((Title0 >> (i * 8)) & 0xFFUL)
                    : (byte)((Title1 >> ((i - 8) * 8)) & 0xFFUL);
                if (ch == 0)
                {
                    break;
                }
                destination[offset + written] = (ch >= 32 && ch <= 126) ? ch : (byte)'?';
                written++;
            }
            return written;
        }
    }

    /// <summary>Pure wire-encoding and geometry clamping helpers shared by <see cref="BasaltDesktopSession"/>, <see cref="BasaltWindow"/>, and host tests.</summary>
    public static class BasaltDesktopWire
    {
        /// <summary>Maximum supported window width in pixels matching `COMP.EXE` 4K scanout bounds.</summary>
        public const uint MaxWindowWidth = 4096U;

        /// <summary>Maximum supported window height in pixels matching `COMP.EXE` 4K scanout bounds.</summary>
        public const uint MaxWindowHeight = 2160U;

        /// <summary>Maximum supported swapchain VMO byte size (64 MB).</summary>
        public const ulong MaxSwapchainBytes = 67108864UL;

        /// <summary>Required VMO grant rights for attaching a client swapchain surface to `UI.COMP` (`Read | Map | Grant | Transfer`).</summary>
        public const CapRights SwapchainGrantRights = CapRights.Read | CapRights.Map | CapRights.Grant | CapRights.Transfer;

        /// <summary>Computes the tight BGRA8888 stride and 4 KB page-aligned VMO byte length for a window extent.</summary>
        /// <param name="width">Window width in pixels.</param>
        /// <param name="height">Window height in pixels.</param>
        /// <param name="strideBytes">Receives the tight row stride in bytes (`width * 4`).</param>
        /// <param name="vmoBytes">Receives the 4 KB page-aligned VMO byte size.</param>
        /// <returns>True when the dimensions are valid and fit within <see cref="MaxSwapchainBytes"/>.</returns>
        public static bool TryComputeSwapchainLayout(uint width, uint height, out uint strideBytes, out ulong vmoBytes)
        {
            strideBytes = 0U;
            vmoBytes = 0UL;
            if (width == 0U || height == 0U || width > MaxWindowWidth || height > MaxWindowHeight)
            {
                return false;
            }
            ulong stride64 = (ulong)width * 4UL;
            ulong rawBytes = stride64 * (ulong)height;
            ulong aligned = BasaltVaAllocator.AlignUp(rawBytes, 4096UL);
            if (aligned == 0UL || aligned > MaxSwapchainBytes)
            {
                return false;
            }
            strideBytes = (uint)stride64;
            vmoBytes = aligned;
            return true;
        }

        /// <summary>Packs an ASCII window title (up to 16 bytes) into two little-endian 64-bit inline wire words.</summary>
        /// <param name="title">Optional window title string.</param>
        /// <param name="title0">Receives bytes 0..7 packed little-endian.</param>
        /// <param name="title1">Receives bytes 8..15 packed little-endian.</param>
        public static void PackTitleAscii(string title, out ulong title0, out ulong title1)
        {
            title0 = 0UL;
            title1 = 0UL;
            if (title == null || title.Length == 0)
            {
                return;
            }
            int limit = title.Length < 16 ? title.Length : 16;
            for (int i = 0; i < limit; i++)
            {
                char ch = title[i];
                ulong b = (ch >= ' ' && ch <= '~') ? (ulong)(byte)ch : (ulong)(byte)'?';
                if (i < 8)
                {
                    title0 |= b << (i * 8);
                }
                else
                {
                    title1 |= b << ((i - 8) * 8);
                }
            }
        }

        /// <summary>Clamps a rectangle (<paramref name="x"/>, <paramref name="y"/>, <paramref name="w"/>, <paramref name="h"/>) against surface bounds without 32-bit unsigned overflow.</summary>
        /// <param name="surfaceWidth">Surface width in pixels.</param>
        /// <param name="surfaceHeight">Surface height in pixels.</param>
        /// <param name="x">Rectangle left X coordinate.</param>
        /// <param name="y">Rectangle top Y coordinate.</param>
        /// <param name="w">Rectangle width in pixels.</param>
        /// <param name="h">Rectangle height in pixels.</param>
        /// <param name="endX">Receives the clamped exclusive right X coordinate.</param>
        /// <param name="endY">Receives the clamped exclusive bottom Y coordinate.</param>
        /// <returns>True when the clamped rectangle is non-empty.</returns>
        public static bool TryClampRect(
            uint surfaceWidth,
            uint surfaceHeight,
            uint x,
            uint y,
            uint w,
            uint h,
            out uint endX,
            out uint endY)
        {
            endX = 0U;
            endY = 0U;
            if (w == 0U || h == 0U || x >= surfaceWidth || y >= surfaceHeight)
            {
                return false;
            }
            ulong ex = (ulong)x + (ulong)w;
            ulong ey = (ulong)y + (ulong)h;
            endX = ex > (ulong)surfaceWidth ? surfaceWidth : (uint)ex;
            endY = ey > (ulong)surfaceHeight ? surfaceHeight : (uint)ey;
            return endX > x && endY > y;
        }
    }

    /// <summary>Represents one BGRA8888 client window backed by a zero-copy swapchain VMO attached to `UI.COMP`.</summary>
    public sealed class BasaltWindow : IDisposable
    {
        /// <summary>Underlying `UI.COMP` service session.</summary>
        private readonly ServiceSession _compSession;

        /// <summary>Compositor-assigned window handle identifier.</summary>
        private uint _windowId;

        /// <summary>Owned swapchain pixel VMO mapped read-write in the client task, or null when externally backed.</summary>
        private VmoBuffer _surfaceVmo;

        /// <summary>Mapped virtual address allocated from <see cref="BasaltVaAllocator"/> when owned.</summary>
        private ulong _surfaceVa;

        /// <summary>Active window client width in pixels.</summary>
        private uint _width;

        /// <summary>Active window client height in pixels.</summary>
        private uint _height;

        /// <summary>Active swapchain row stride in bytes.</summary>
        private uint _strideBytes;

        /// <summary>Initializes a created compositor window.</summary>
        /// <param name="compSession">Connected `UI.COMP` session.</param>
        /// <param name="windowId">Assigned window identifier.</param>
        /// <param name="width">Window client width in pixels.</param>
        /// <param name="height">Window client height in pixels.</param>
        /// <param name="strideBytes">Row stride in bytes.</param>
        /// <param name="surfaceVmo">Owned BGRA8888 swapchain VMO, or null for an externally managed swapchain.</param>
        /// <param name="surfaceVa">Allocated virtual base address when owned, or 0.</param>
        internal BasaltWindow(
            ServiceSession compSession,
            uint windowId,
            uint width,
            uint height,
            uint strideBytes,
            VmoBuffer surfaceVmo,
            ulong surfaceVa)
        {
            _compSession = compSession;
            _windowId = windowId;
            _width = width;
            _height = height;
            _strideBytes = strideBytes;
            _surfaceVmo = surfaceVmo;
            _surfaceVa = surfaceVa;
        }

        /// <summary>Gets the compositor-assigned window identifier, or 0 when destroyed.</summary>
        public uint WindowId => _windowId;

        /// <summary>Gets the window pixel width.</summary>
        public uint Width => _width;

        /// <summary>Gets the window pixel height.</summary>
        public uint Height => _height;

        /// <summary>Gets the swapchain row stride in bytes.</summary>
        public uint StrideBytes => _strideBytes;

        /// <summary>Gets the mapped Ring-3 virtual base address of the owned BGRA8888 pixel buffer, or 0 if external or destroyed.</summary>
        public ulong PixelBufferAddress => _surfaceVmo != null ? _surfaceVmo.MappedAddress : 0UL;

        /// <summary>Fills the entire owned BGRA8888 surface with solid <paramref name="bgraColor"/>.</summary>
        /// <param name="bgraColor">Packed `0xAARRGGBB` pixel color.</param>
        public void FillSolid(uint bgraColor)
        {
            ulong addr = PixelBufferAddress;
            if (addr == 0UL || _width == 0U || _height == 0U)
            {
                return;
            }
            if (_strideBytes == (_width * 4U))
            {
                BasaltAbi.FillU32(addr, bgraColor, (ulong)_width * (ulong)_height);
            }
            else
            {
                for (uint row = 0U; row < _height; row++)
                {
                    BasaltAbi.FillU32(addr + ((ulong)row * (ulong)_strideBytes), bgraColor, (ulong)_width);
                }
            }
            BasaltAbi.MemoryFence();
        }

        /// <summary>Fills a clamped rectangle inside the owned BGRA8888 surface with <paramref name="bgraColor"/>.</summary>
        /// <param name="x">Left pixel X coordinate.</param>
        /// <param name="y">Top pixel Y coordinate.</param>
        /// <param name="w">Rectangle width in pixels.</param>
        /// <param name="h">Rectangle height in pixels.</param>
        /// <param name="bgraColor">Packed `0xAARRGGBB` pixel color.</param>
        public void FillRect(uint x, uint y, uint w, uint h, uint bgraColor)
        {
            ulong addr = PixelBufferAddress;
            if (addr == 0UL || !BasaltDesktopWire.TryClampRect(_width, _height, x, y, w, h, out uint endX, out uint endY))
            {
                return;
            }
            ulong fillPixels = (ulong)(endX - x);
            ulong xOff = (ulong)x * 4UL;
            for (uint row = y; row < endY; row++)
            {
                ulong rowBase = addr + ((ulong)row * (ulong)_strideBytes) + xOff;
                BasaltAbi.FillU32(rowBase, bgraColor, fillPixels);
            }
            BasaltAbi.MemoryFence();
        }

        /// <summary>Presents the full swapchain surface to `UI.COMP` for compositing and scanout.</summary>
        /// <param name="presentFlags">Optional `VulkanCapsuleProtocol.PresentFlag*` flags (defaults to `PresentFlagSkipHash`).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Present(uint presentFlags = VulkanCapsuleProtocol.PresentFlagSkipHash)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            BasaltAbi.MemoryFence();
            return _compSession.Call(VulkanCapsuleProtocol.CompOpPresentWindow, presentFlags, _windowId, 0UL, 0UL).Status;
        }

        /// <summary>Presents a partial dirty rectangle of the swapchain surface to `UI.COMP` for damage-tracked compositing.</summary>
        /// <param name="x">Window-local dirty left X coordinate.</param>
        /// <param name="y">Window-local dirty top Y coordinate.</param>
        /// <param name="w">Dirty width in pixels.</param>
        /// <param name="h">Dirty height in pixels.</param>
        /// <param name="presentFlags">Optional `VulkanCapsuleProtocol.PresentFlag*` flags (defaults to `PresentFlagSkipHash`).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Present(uint x, uint y, uint w, uint h, uint presentFlags = VulkanCapsuleProtocol.PresentFlagSkipHash)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (!BasaltDesktopWire.TryClampRect(_width, _height, x, y, w, h, out uint endX, out uint endY))
            {
                return SipServiceProtocol.RpcOk;
            }
            BasaltAbi.MemoryFence();
            ulong dirtyXy = VulkanCapsuleProtocol.PackU32Pair(x, y);
            ulong dirtyWh = VulkanCapsuleProtocol.PackU32Pair(endX - x, endY - y);
            return _compSession.Call(VulkanCapsuleProtocol.CompOpPresentWindow, presentFlags, _windowId, dirtyXy, dirtyWh).Status;
        }

        /// <summary>Moves the window to desktop coordinates (<paramref name="x"/>, <paramref name="y"/>).</summary>
        /// <param name="x">Non-negative target desktop X coordinate.</param>
        /// <param name="y">Non-negative target desktop Y coordinate.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Move(int x, int y)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected || x < 0 || y < 0)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong packedXy = VulkanCapsuleProtocol.PackU32Pair((uint)x, (uint)y);
            return _compSession.Call(VulkanCapsuleProtocol.CompOpMoveWindow, 0U, _windowId, packedXy).Status;
        }

        /// <summary>Reallocates the owned swapchain surface for (<paramref name="width"/>, <paramref name="height"/>) and atomically updates `UI.COMP`.</summary>
        /// <param name="width">New window client width in pixels.</param>
        /// <param name="height">New window client height in pixels.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Resize(uint width, uint height)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (!BasaltDesktopWire.TryComputeSwapchainLayout(width, height, out uint strideBytes, out ulong vmoBytes))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong newVa = BasaltVaAllocator.Allocate(vmoBytes, 65536UL);
            if (newVa == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }

            RpcReply attachReply = _compSession.Call(
                VulkanCapsuleProtocol.CompOpAttachSwapchainVmo,
                VulkanCapsuleProtocol.AttachFlagServerAlloc,
                _windowId,
                strideBytes,
                vmoBytes,
                VulkanCapsuleProtocol.PackU32Pair(width, height));
            if (!attachReply.IsOk)
            {
                BasaltVaAllocator.Release(newVa, vmoBytes);
                return attachReply.Status;
            }
            if (!SipServiceProtocol.RecvHandleBlocking(_compSession.Endpoint, out ulong clientGrant))
            {
                BasaltVaAllocator.Release(newVa, vmoBytes);
                return SipServiceProtocol.RpcErrPeerClosed;
            }
            VmoBuffer newVmo = VmoBuffer.FromHandle(clientGrant, vmoBytes, ownsHandle: true);
            if (newVmo.Map(newVa, MapProt.ReadWrite) != BasaltStatus.Ok)
            {
                newVmo.Dispose();
                BasaltVaAllocator.Release(newVa, vmoBytes);
                return SipServiceProtocol.RpcErrNoSpace;
            }

            ReleaseOwnedSurface();
            _surfaceVmo = newVmo;
            _surfaceVa = newVa;
            _width = width;
            _height = height;
            _strideBytes = strideBytes;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Attaches an externally managed swapchain <see cref="VmoBuffer"/> (such as a `GPU.VK` render target) zero-copy to this window.</summary>
        /// <param name="surfaceVmo">Caller-owned VMO containing BGRA8888 pixels.</param>
        /// <param name="width">Surface width in pixels.</param>
        /// <param name="height">Surface height in pixels.</param>
        /// <param name="strideBytes">Row stride in bytes (4-byte aligned, at least `width * 4`).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int AttachExternalSwapchain(VmoBuffer surfaceVmo, uint width, uint height, uint strideBytes)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected || surfaceVmo == null)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (width == 0U || height == 0U || width > BasaltDesktopWire.MaxWindowWidth || height > BasaltDesktopWire.MaxWindowHeight)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if ((strideBytes & 3U) != 0U || strideBytes < (width * 4U) || ((ulong)strideBytes * (ulong)height) > surfaceVmo.ByteLength)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            int st = AttachSurfaceInternal(surfaceVmo, width, height, strideBytes);
            if (st == SipServiceProtocol.RpcOk)
            {
                ReleaseOwnedSurface();
                _width = width;
                _height = height;
                _strideBytes = strideBytes;
            }
            return st;
        }

        /// <summary>Requests compositor keyboard and Z-order focus for this window.</summary>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Focus()
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _compSession.Call(VulkanCapsuleProtocol.CompOpFocusWindow, 0U, _windowId).Status;
        }

        /// <summary>Updates the inline ASCII title displayed in this window's compositor title bar.</summary>
        /// <param name="title">ASCII title string (up to 16 characters).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SetTitle(string title)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            BasaltDesktopWire.PackTitleAscii(title, out ulong title0, out ulong title1);
            return _compSession.Call(VulkanCapsuleProtocol.CompOpSetWindowTitle, 0U, _windowId, title0, title1).Status;
        }

        /// <summary>Applies a Desktop GUI v1 window state transition action to this window.</summary>
        /// <param name="action">Action constant (`VulkanCapsuleProtocol.WindowAction*`).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SetWindowState(uint action)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _compSession.Call(VulkanCapsuleProtocol.CompOpSetWindowState, 0U, _windowId, action).Status;
        }

        /// <summary>Maximizes this window to fill its active display.</summary>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Maximize() => SetWindowState(VulkanCapsuleProtocol.WindowActionMaximize);

        /// <summary>Minimizes this window while preserving its Always on top flag and switcher pin.</summary>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Minimize() => SetWindowState(VulkanCapsuleProtocol.WindowActionMinimize);

        /// <summary>Restores this window one placement step backward.</summary>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int RestoreStep() => SetWindowState(VulkanCapsuleProtocol.WindowActionRestoreStep);

        /// <summary>Snaps this window to a Flush split half or quadrant without moving other windows.</summary>
        /// <param name="snapAction">Snap action constant (`VulkanCapsuleProtocol.WindowActionSnap*`).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Snap(uint snapAction) => SetWindowState(snapAction);

        /// <summary>Toggles the Always on top layer flag for this window.</summary>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int ToggleAlwaysOnTop() => SetWindowState(VulkanCapsuleProtocol.WindowActionToggleAlwaysOnTop);

        /// <summary>Enters or exits borderless fullscreen presentation for this window.</summary>
        /// <param name="enabled">True to enter fullscreen, false to exit back to the previous state.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SetFullscreen(bool enabled)
            => SetWindowState(enabled ? VulkanCapsuleProtocol.WindowActionFullscreen : VulkanCapsuleProtocol.WindowActionExitFullscreen);

        /// <summary>Enables or releases relative pointer capture on this window while focused.</summary>
        /// <param name="enabled">True to capture relative pointer motion, false to release.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SetPointerCapture(bool enabled)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _compSession.Call(VulkanCapsuleProtocol.CompOpSetPointerCapture, 0U, _windowId, enabled ? 1UL : 0UL).Status;
        }

        /// <summary>Associates this window with an optional parent window, application grouping tag, and modal blocking behavior.</summary>
        /// <param name="parentWindowId">Owning parent window identifier, or 0 to clear.</param>
        /// <param name="appGroupTag">Application grouping tag.</param>
        /// <param name="isModal">True when this window blocks and dims its owning parent window.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SetRelation(uint parentWindowId, ulong appGroupTag, bool isModal = false)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong packedParent = (ulong)parentWindowId | (isModal ? (1UL << 32) : 0UL);
            return _compSession.Call(
                VulkanCapsuleProtocol.CompOpSetWindowRelation,
                VulkanCapsuleProtocol.WindowRelationOpSet,
                _windowId,
                packedParent,
                appGroupTag).Status;
        }

        /// <summary>Declares the interactive application control rectangle inside a shared title bar.</summary>
        /// <param name="x">Window-relative left X offset inside the title bar.</param>
        /// <param name="y">Window-relative top Y offset inside the title bar.</param>
        /// <param name="width">Interactive control width in pixels.</param>
        /// <param name="height">Interactive control height in pixels.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SetSharedTitleBarRegion(ushort x, ushort y, ushort width, ushort height)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong packedRect = (ulong)x | ((ulong)y << 16) | ((ulong)width << 32) | ((ulong)height << 48);
            return _compSession.Call(
                VulkanCapsuleProtocol.CompOpSetWindowRelation,
                VulkanCapsuleProtocol.WindowRelationOpSharedRect,
                _windowId,
                packedRect).Status;
        }

        /// <summary>Signals or clears a background attention request without stealing keyboard focus.</summary>
        /// <param name="active">True to mark attention active, false to clear.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int RequestAttention(bool active = true)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _compSession.Call(
                VulkanCapsuleProtocol.CompOpSetWindowRelation,
                VulkanCapsuleProtocol.WindowRelationOpAttention,
                _windowId,
                active ? 1UL : 0UL).Status;
        }

        /// <summary>Destroys the window on `UI.COMP`, unmaps any owned swapchain VMO, and releases virtual address space.</summary>
        public void Dispose()
        {
            if (_windowId != 0U && _compSession != null && _compSession.IsConnected)
            {
                _ = _compSession.Call(VulkanCapsuleProtocol.CompOpDestroyWindow, 0U, _windowId);
            }
            _windowId = 0U;
            ReleaseOwnedSurface();
        }

        /// <summary>Grants a read-only re-grantable handle from <paramref name="surfaceVmo"/> and attaches it to `UI.COMP`.</summary>
        /// <param name="surfaceVmo">Swapchain VMO buffer to grant.</param>
        /// <param name="width">Window width in pixels.</param>
        /// <param name="height">Window height in pixels.</param>
        /// <param name="strideBytes">Row stride in bytes.</param>
        /// <returns>Signed RPC status code.</returns>
        private int AttachSurfaceInternal(VmoBuffer surfaceVmo, uint width, uint height, uint strideBytes)
        {
            if (surfaceVmo.Grant(BasaltDesktopWire.SwapchainGrantRights, out ulong grant) != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrDenied;
            }
            if (!_compSession.SendHandle(grant))
            {
                _ = BasaltAbi.CapRevoke(grant, 1UL);
                return SipServiceProtocol.RpcErrPeerClosed;
            }
            return _compSession.Call(
                VulkanCapsuleProtocol.CompOpAttachSwapchainVmo,
                0U,
                _windowId,
                strideBytes,
                surfaceVmo.ByteLength,
                VulkanCapsuleProtocol.PackU32Pair(width, height)).Status;
        }

        /// <summary>Disposes any locally owned swapchain VMO and returns its virtual address window to <see cref="BasaltVaAllocator"/>.</summary>
        private void ReleaseOwnedSurface()
        {
            if (_surfaceVmo != null)
            {
                ulong len = _surfaceVmo.ByteLength;
                _surfaceVmo.Dispose();
                _surfaceVmo = null;
                if (_surfaceVa != 0UL)
                {
                    BasaltVaAllocator.Release(_surfaceVa, len);
                    _surfaceVa = 0UL;
                }
            }
        }
    }

    /// <summary>High-level `UI.COMP` desktop session client for C#, F#, and G# graphical applications.</summary>
    public sealed class BasaltDesktopSession : IDisposable
    {
        /// <summary>Underlying `UI.COMP` service session.</summary>
        private ServiceSession _session;

        /// <summary>True when disposing also disposes <see cref="_session"/>.</summary>
        private readonly bool _ownsSession;

        /// <summary>Optional client-owned 4 KB SPSC event ring VMO subscribed with `UI.COMP`.</summary>
        private VmoBuffer _eventRingVmo;

        /// <summary>Allocated virtual address for <see cref="_eventRingVmo"/>.</summary>
        private ulong _eventRingVa;

        /// <summary>Optional client-side channel endpoint signaled by `UI.COMP` when events arrive.</summary>
        private ulong _eventWakeEp;

        /// <summary>Initializes a new desktop session wrapper.</summary>
        /// <param name="session">Connected `UI.COMP` session.</param>
        /// <param name="ownsSession">True to dispose <paramref name="session"/> on teardown.</param>
        private BasaltDesktopSession(ServiceSession session, bool ownsSession)
        {
            _session = session;
            _ownsSession = ownsSession;
        }

        /// <summary>Gets the underlying `UI.COMP` <see cref="ServiceSession"/>.</summary>
        public ServiceSession Session => _session;

        /// <summary>Gets the waitable event-ring notification endpoint handle after <see cref="SubscribeEvents"/> succeeds, or 0.</summary>
        public ulong EventWaitHandle => _eventWakeEp;

        /// <summary>Connects to `UI.COMP` via <paramref name="directory"/> (requires `ui.window` capability).</summary>
        /// <param name="directory">Connected `SUP.DIR` service session.</param>
        /// <param name="desktop">Receives the connected <see cref="BasaltDesktopSession"/> on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int Connect(ServiceSession directory, out BasaltDesktopSession desktop)
        {
            desktop = null;
            int st = ServiceSession.Connect(directory, ServiceTags.UiComp, out ServiceSession session);
            if (st != SipServiceProtocol.RpcOk)
            {
                return st;
            }
            desktop = new BasaltDesktopSession(session, ownsSession: true);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Creates a positioned BGRA8888 client window and attaches a zero-copy swapchain VMO.</summary>
        /// <param name="x">Initial desktop X coordinate.</param>
        /// <param name="y">Initial desktop Y coordinate.</param>
        /// <param name="width">Window width in pixels.</param>
        /// <param name="height">Window height in pixels.</param>
        /// <param name="zOrder">Initial Z-order layer.</param>
        /// <param name="window">Receives the created <see cref="BasaltWindow"/> on success, or null.</param>
        /// <param name="flags">Optional window flags (such as `VulkanCapsuleProtocol.WindowFlagChromeless`).</param>
        /// <param name="title">Optional ASCII window title (up to 16 characters).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int CreateWindow(
            uint x,
            uint y,
            uint width,
            uint height,
            uint zOrder,
            out BasaltWindow window,
            uint flags = 0U,
            string title = null)
        {
            window = null;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (!BasaltDesktopWire.TryComputeSwapchainLayout(width, height, out uint strideBytes, out ulong vmoBytes))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong va = BasaltVaAllocator.Allocate(vmoBytes, 65536UL);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }

            BasaltDesktopWire.PackTitleAscii(title, out ulong title0, out ulong title1);
            RpcReply createReply = _session.Call(
                VulkanCapsuleProtocol.CompOpCreateWindow,
                flags,
                VulkanCapsuleProtocol.PackU32Pair(x, y),
                VulkanCapsuleProtocol.PackU32Pair(width, height),
                zOrder,
                0UL,
                title0,
                title1);
            if (!createReply.IsOk)
            {
                BasaltVaAllocator.Release(va, vmoBytes);
                return createReply.Status;
            }
            uint winId = (uint)createReply.Res0;

            RpcReply attachReply = _session.Call(
                VulkanCapsuleProtocol.CompOpAttachSwapchainVmo,
                VulkanCapsuleProtocol.AttachFlagServerAlloc,
                winId,
                strideBytes,
                vmoBytes,
                VulkanCapsuleProtocol.PackU32Pair(width, height));
            if (!attachReply.IsOk)
            {
                _ = _session.Call(VulkanCapsuleProtocol.CompOpDestroyWindow, 0U, winId);
                BasaltVaAllocator.Release(va, vmoBytes);
                return attachReply.Status;
            }
            if (!SipServiceProtocol.RecvHandleBlocking(_session.Endpoint, out ulong clientGrant))
            {
                _ = _session.Call(VulkanCapsuleProtocol.CompOpDestroyWindow, 0U, winId);
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrPeerClosed;
            }
            VmoBuffer vmo = VmoBuffer.FromHandle(clientGrant, vmoBytes, ownsHandle: true);
            if (vmo.Map(va, MapProt.ReadWrite) != BasaltStatus.Ok)
            {
                _ = _session.Call(VulkanCapsuleProtocol.CompOpDestroyWindow, 0U, winId);
                vmo.Dispose();
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrNoSpace;
            }

            window = new BasaltWindow(_session, winId, width, height, strideBytes, vmo, va);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Creates a positioned window backed by an externally managed <see cref="VmoBuffer"/> (for example, a `GPU.VK` render target).</summary>
        /// <param name="x">Initial desktop X coordinate.</param>
        /// <param name="y">Initial desktop Y coordinate.</param>
        /// <param name="width">Window width in pixels.</param>
        /// <param name="height">Window height in pixels.</param>
        /// <param name="strideBytes">Row stride in bytes.</param>
        /// <param name="zOrder">Initial Z-order layer.</param>
        /// <param name="surfaceVmo">Caller-owned BGRA8888 swapchain VMO.</param>
        /// <param name="window">Receives the created <see cref="BasaltWindow"/> on success, or null.</param>
        /// <param name="flags">Optional window flags.</param>
        /// <param name="title">Optional ASCII window title (up to 16 characters).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int CreateExternalWindow(
            uint x,
            uint y,
            uint width,
            uint height,
            uint strideBytes,
            uint zOrder,
            VmoBuffer surfaceVmo,
            out BasaltWindow window,
            uint flags = 0U,
            string title = null)
        {
            window = null;
            if (_session == null || !_session.IsConnected || surfaceVmo == null)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (width == 0U || height == 0U || width > BasaltDesktopWire.MaxWindowWidth || height > BasaltDesktopWire.MaxWindowHeight)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if ((strideBytes & 3U) != 0U || strideBytes < (width * 4U) || ((ulong)strideBytes * (ulong)height) > surfaceVmo.ByteLength)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }

            BasaltDesktopWire.PackTitleAscii(title, out ulong title0, out ulong title1);
            RpcReply createReply = _session.Call(
                VulkanCapsuleProtocol.CompOpCreateWindow,
                flags,
                VulkanCapsuleProtocol.PackU32Pair(x, y),
                VulkanCapsuleProtocol.PackU32Pair(width, height),
                zOrder,
                0UL,
                title0,
                title1);
            if (!createReply.IsOk)
            {
                return createReply.Status;
            }
            uint winId = (uint)createReply.Res0;

            var created = new BasaltWindow(_session, winId, width, height, strideBytes, surfaceVmo: null, surfaceVa: 0UL);
            int attachSt = created.AttachExternalSwapchain(surfaceVmo, width, height, strideBytes);
            if (attachSt != SipServiceProtocol.RpcOk)
            {
                created.Dispose();
                return attachSt;
            }
            window = created;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Subscribes a 4 KB SPSC client event ring and wake channel with `UI.COMP` for tickless <see cref="WaitEvent"/> delivery.</summary>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SubscribeEvents()
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (_eventRingVmo != null && _eventWakeEp != 0UL)
            {
                return SipServiceProtocol.RpcOk;
            }

            ulong va = BasaltVaAllocator.Allocate(4096UL);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (BasaltAbi.VmoCreate(4096UL, out ulong rootRingVmo) != BasaltStatus.Ok)
            {
                BasaltVaAllocator.Release(va, 4096UL);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (BasaltAbi.CapGrant(rootRingVmo, CapRights.Read | CapRights.Write | CapRights.Map, out ulong clientRingGrant) != BasaltStatus.Ok)
            {
                _ = BasaltAbi.CapRevoke(rootRingVmo, 1UL);
                BasaltVaAllocator.Release(va, 4096UL);
                return SipServiceProtocol.RpcErrDenied;
            }
            VmoBuffer ringVmo = VmoBuffer.FromHandle(clientRingGrant, 4096UL, ownsHandle: true);
            if (ringVmo.Map(va, MapProt.ReadWrite) != BasaltStatus.Ok)
            {
                ringVmo.Dispose();
                _ = BasaltAbi.CapRevoke(rootRingVmo, 1UL);
                BasaltVaAllocator.Release(va, 4096UL);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            VulkanCapsuleProtocol.InitEventRing(ringVmo.MappedAddress);

            if (BasaltAbi.ChannelCreate(rootRingVmo, 16UL, out ulong cliEp, out ulong srvEp) != BasaltStatus.Ok)
            {
                ringVmo.Dispose();
                _ = BasaltAbi.CapRevoke(rootRingVmo, 1UL);
                BasaltVaAllocator.Release(va, 4096UL);
                return SipServiceProtocol.RpcErrNoSpace;
            }

            if (!_session.SendHandle(rootRingVmo))
            {
                _ = BasaltAbi.CapRevoke(rootRingVmo, 1UL);
                _ = BasaltAbi.CapRevoke(srvEp, 0UL);
                _ = BasaltAbi.CapRevoke(cliEp, 0UL);
                ringVmo.Dispose();
                BasaltVaAllocator.Release(va, 4096UL);
                return SipServiceProtocol.RpcErrPeerClosed;
            }
            if (!_session.SendHandle(srvEp))
            {
                _ = BasaltAbi.CapRevoke(srvEp, 0UL);
                _ = BasaltAbi.CapRevoke(cliEp, 0UL);
                ringVmo.Dispose();
                BasaltVaAllocator.Release(va, 4096UL);
                return SipServiceProtocol.RpcErrPeerClosed;
            }

            RpcReply reply = _session.Call(VulkanCapsuleProtocol.CompOpSubscribeEvents);
            if (!reply.IsOk)
            {
                _ = BasaltAbi.CapRevoke(cliEp, 0UL);
                ringVmo.Dispose();
                BasaltVaAllocator.Release(va, 4096UL);
                return reply.Status;
            }

            _eventRingVmo = ringVmo;
            _eventRingVa = va;
            _eventWakeEp = cliEp;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Pops the next pending window or input event without blocking.</summary>
        /// <param name="ev">Receives the next event, or a default empty event when none is queued.</param>
        /// <returns>True when an event was dequeued.</returns>
        public bool PollEvent(out BasaltWindowEvent ev)
        {
            ev = default;
            if (_eventRingVmo != null && _eventRingVmo.IsMapped)
            {
                if (VulkanCapsuleProtocol.TryPopEvent(
                    _eventRingVmo.MappedAddress,
                    out uint winId,
                    out uint kind,
                    out uint p0,
                    out uint p1,
                    out uint p2,
                    out uint p3,
                    out ulong ts))
                {
                    ev = new BasaltWindowEvent(winId, kind, p0, p1, p2, p3, ts);
                    if (ev.Kind == VulkanCapsuleProtocol.CompEventPing)
                    {
                        _ = SendPong(ev.WindowId, ev.PingNonce);
                    }
                    return true;
                }
                return false;
            }
            if (_session == null || !_session.IsConnected)
            {
                return false;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.CompOpPollEvent);
            if (!reply.IsOk)
            {
                return false;
            }
            ev = BasaltWindowEvent.FromRpcReply(reply);
            if (ev.HasEvent && ev.Kind == VulkanCapsuleProtocol.CompEventPing)
            {
                _ = SendPong(ev.WindowId, ev.PingNonce);
            }
            return ev.HasEvent;
        }

        /// <summary>Blocks ticklessly via `WaitSetWait` until a compositor event arrives or <paramref name="deadlineTicks"/> expires.</summary>
        /// <param name="ev">Receives the next event on success.</param>
        /// <param name="deadlineTicks">Relative TSC timeout in cycles (`0` polls once without blocking), or <see cref="BasaltAbi.NoDeadline"/> to wait indefinitely.</param>
        /// <returns>Signed status code (`RpcOk` with event, `BasaltStatus.TimedOut` on timeout, or negative error code).</returns>
        public int WaitEvent(out BasaltWindowEvent ev, ulong deadlineTicks = BasaltAbi.NoDeadline)
        {
            ev = default;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrPeerClosed;
            }
            if (_eventWakeEp == 0UL)
            {
                int subSt = SubscribeEvents();
                if (subSt != SipServiceProtocol.RpcOk)
                {
                    return subSt;
                }
            }
            while (true)
            {
                if (PollEvent(out ev))
                {
                    return SipServiceProtocol.RpcOk;
                }
                BasaltStatus wSt = BasaltAbi.WaitSetWait(0UL, _eventWakeEp, 1UL, WaitMode.Any, deadlineTicks, out _);
                if (PollEvent(out ev))
                {
                    return SipServiceProtocol.RpcOk;
                }
                if (wSt == BasaltStatus.TimedOut)
                {
                    return (int)BasaltStatus.TimedOut;
                }
                if (wSt == BasaltStatus.PeerClosed)
                {
                    return SipServiceProtocol.RpcErrPeerClosed;
                }
                if (wSt != BasaltStatus.Ok)
                {
                    return (int)wSt;
                }
            }
        }

        /// <summary>Queries active desktop width, height, HiDPI scale factor, cursor coordinates, and focused window identifier.</summary>
        /// <param name="geometry">Receives the decoded desktop geometry snapshot.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int QueryDesktopGeometry(out BasaltDesktopGeometry geometry)
        {
            geometry = default;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.CompOpQueryDesktopGeometry);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            geometry = BasaltDesktopGeometry.FromRpcReply(reply);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Queries active display dimensions, refresh rate, enabled display count, UI scale, and present timing from `UI.COMP`.</summary>
        /// <param name="info">Receives the decoded display descriptor.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int QueryDisplayInfo(out BasaltDisplayInfo info)
        {
            info = default;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.CompOpQueryDisplayInfo);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            info = BasaltDisplayInfo.FromRpcReply(reply);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Queries compositor window count, composited frame count, last frame digest, GPU reconnects, and backend kind.</summary>
        /// <param name="stats">Receives the compositor telemetry snapshot.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int QueryStats(out BasaltDesktopStats stats)
        {
            stats = default;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.CompOpQueryStats);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            stats = BasaltDesktopStats.FromRpcReply(reply);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Presents any pending desktop or chrome damage accumulated in `UI.COMP`.</summary>
        /// <param name="presentFlags">Optional `VulkanCapsuleProtocol.PresentFlag*` flags.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int PresentDesktop(uint presentFlags = 0U)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpPresentDesktop, presentFlags).Status;
        }

        /// <summary>Switches the active interactive desktop chrome theme preset on `UI.COMP`.</summary>
        /// <param name="themeId">Theme preset identifier (`VulkanCapsuleProtocol.CompTheme*`).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SetTheme(uint themeId)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpSetTheme, 0U, themeId).Status;
        }

        /// <summary>Queries active desktop window metadata via `CompOpListWindows` into <paramref name="destination"/> (requires privileged or shell capability).</summary>
        /// <param name="destination">Caller-allocated array receiving decoded <see cref="BasaltWindowInfo"/> records.</param>
        /// <param name="count">Receives the number of records written into <paramref name="destination"/>.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int ListWindows(BasaltWindowInfo[] destination, out int count)
        {
            count = 0;
            if (_session == null || !_session.IsConnected || destination == null || destination.Length == 0)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong va = BasaltVaAllocator.Allocate(4096UL);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (VmoBuffer.CreateAndMap(4096UL, va, MapProt.ReadWrite, out VmoBuffer listVmo) != BasaltStatus.Ok)
            {
                BasaltVaAllocator.Release(va, 4096UL);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            int status;
            try
            {
                if (listVmo.Grant(CapRights.Read | CapRights.Write | CapRights.Map | CapRights.Transfer, out ulong grant) != BasaltStatus.Ok)
                {
                    return SipServiceProtocol.RpcErrDenied;
                }
                if (!_session.SendHandle(grant))
                {
                    _ = BasaltAbi.CapRevoke(grant, 1UL);
                    return SipServiceProtocol.RpcErrPeerClosed;
                }
                RpcReply reply = _session.Call(VulkanCapsuleProtocol.CompOpListWindows);
                status = reply.Status;
                if (reply.IsOk)
                {
                    BasaltAbi.MemoryFence();
                    ulong total = reply.Res0 > 64UL ? 64UL : reply.Res0;
                    int limit = (int)total < destination.Length ? (int)total : destination.Length;
                    for (int i = 0; i < limit; i++)
                    {
                        destination[i] = BasaltWindowInfo.ReadFromMemory(listVmo.MappedAddress + ((ulong)i * BasaltWindowInfo.WireRecordBytes));
                    }
                    count = limit;
                }
            }
            finally
            {
                listVmo.Dispose();
                BasaltVaAllocator.Release(va, 4096UL);
            }
            return status;
        }

        /// <summary>Focuses and raises <paramref name="windowId"/> in `UI.COMP`.</summary>
        /// <param name="windowId">One-based window identifier.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int FocusWindow(uint windowId)
        {
            if (_session == null || !_session.IsConnected || windowId == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpFocusWindow, 0U, windowId).Status;
        }

        /// <summary>Closes <paramref name="windowId"/> in `UI.COMP` (shell or owning client only).</summary>
        /// <param name="windowId">One-based window identifier.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int CloseWindow(uint windowId)
        {
            if (_session == null || !_session.IsConnected || windowId == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpCloseWindow, 0U, windowId).Status;
        }

        /// <summary>Moves <paramref name="windowId"/> to desktop coordinates (<paramref name="x"/>, <paramref name="y"/>) (shell or owning client only).</summary>
        /// <param name="windowId">One-based window identifier.</param>
        /// <param name="x">Target desktop X coordinate.</param>
        /// <param name="y">Target desktop Y coordinate.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int MoveWindow(uint windowId, uint x, uint y)
        {
            if (_session == null || !_session.IsConnected || windowId == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong packedXy = VulkanCapsuleProtocol.PackU32Pair(x, y);
            return _session.Call(VulkanCapsuleProtocol.CompOpMoveWindow, 0U, windowId, packedXy).Status;
        }

        /// <summary>Resizes <paramref name="windowId"/> logical bounds to (<paramref name="width"/>, <paramref name="height"/>) (shell or owning client only).</summary>
        /// <param name="windowId">One-based window identifier.</param>
        /// <param name="width">Target width in pixels.</param>
        /// <param name="height">Target height in pixels.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int ResizeWindow(uint windowId, uint width, uint height)
        {
            if (_session == null || !_session.IsConnected || windowId == 0U || width == 0U || height == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong packedWh = VulkanCapsuleProtocol.PackU32Pair(width, height);
            return _session.Call(VulkanCapsuleProtocol.CompOpResizeWindow, 0U, windowId, packedWh).Status;
        }

        /// <summary>Delivers a pointer position and button state update to `UI.COMP` for hit-testing, focus, and client event routing.</summary>
        /// <param name="x">Cursor X coordinate.</param>
        /// <param name="y">Cursor Y coordinate.</param>
        /// <param name="buttonMask">Pointer button bitmask.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SendPointerInput(uint x, uint y, uint buttonMask)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong packedXy = VulkanCapsuleProtocol.PackU32Pair(x, y);
            return _session.Call(VulkanCapsuleProtocol.CompOpPointerInput, 0U, packedXy, buttonMask).Status;
        }

        /// <summary>Delivers a keyboard press or release event to `UI.COMP` for routing to the currently focused client window.</summary>
        /// <param name="keyCode">ASCII character or `InputNetworkProtocol.Key*` special key code.</param>
        /// <param name="modifiers">Modifier bitmask (`InputNetworkProtocol.Mod*`).</param>
        /// <param name="isRelease">True for key release, false for key press.</param>
        /// <param name="unicodeChar">Optional decoded Unicode code point.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SendKeyInput(uint keyCode, uint modifiers, bool isRelease = false, uint unicodeChar = 0U)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            uint flags = isRelease ? VulkanCapsuleProtocol.CompKeyFlagRelease : 0U;
            ulong packedKey = ((ulong)(modifiers & 0xFFFFU) << 16) | (keyCode & 0xFFFFU);
            return _session.Call(VulkanCapsuleProtocol.CompOpKeyInput, flags, packedKey, unicodeChar).Status;
        }

        /// <summary>Applies a window state transition action to <paramref name="windowId"/>.</summary>
        /// <param name="windowId">One-based window identifier.</param>
        /// <param name="action">Action constant (`VulkanCapsuleProtocol.WindowAction*`).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SetWindowState(uint windowId, uint action)
        {
            if (_session == null || !_session.IsConnected || windowId == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpSetWindowState, 0U, windowId, action).Status;
        }

        /// <summary>Assigns or clears a lifetime-bound numbered switcher pin (`1..9`, or `0` to clear) on <paramref name="windowId"/>.</summary>
        /// <param name="windowId">One-based window identifier.</param>
        /// <param name="pinNumber">Pin slot (`0` to clear or `1..9`).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SetWindowPin(uint windowId, uint pinNumber)
        {
            if (_session == null || !_session.IsConnected || windowId == 0U || pinNumber > 9U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpSetWindowPin, 0U, windowId, pinNumber).Status;
        }

        /// <summary>Moves <paramref name="windowId"/> to <paramref name="workspaceId"/> without switching the active workspace.</summary>
        /// <param name="windowId">One-based window identifier.</param>
        /// <param name="workspaceId">Zero-based destination workspace index.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int MoveWindowToWorkspace(uint windowId, uint workspaceId)
        {
            if (_session == null || !_session.IsConnected || windowId == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpSetWindowWorkspace, 0U, windowId, workspaceId).Status;
        }

        /// <summary>Queries the active linked workspace identifier, count, focused window, and inline ASCII name.</summary>
        /// <param name="activeWorkspace">Receives the zero-based active workspace index.</param>
        /// <param name="workspaceCount">Receives the total count of active workspaces.</param>
        /// <param name="focusedWinId">Receives the focused window identifier on the active workspace.</param>
        /// <param name="name0">Receives bytes 0..7 of the active workspace ASCII name.</param>
        /// <param name="name1">Receives bytes 8..15 of the active workspace ASCII name.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int QueryWorkspace(out uint activeWorkspace, out uint workspaceCount, out uint focusedWinId, out ulong name0, out ulong name1)
        {
            activeWorkspace = 0U;
            workspaceCount = 0U;
            focusedWinId = 0U;
            name0 = 0UL;
            name1 = 0UL;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.CompOpManageWorkspace, VulkanCapsuleProtocol.WorkspaceOpQuery);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            activeWorkspace = VulkanCapsuleProtocol.UnpackLowU32(reply.Res0);
            workspaceCount = VulkanCapsuleProtocol.UnpackHighU32(reply.Res0);
            focusedWinId = (uint)reply.Res1;
            name0 = reply.Res2;
            name1 = reply.Res3;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Switches all linked displays to <paramref name="workspaceId"/>.</summary>
        /// <param name="workspaceId">Zero-based destination workspace index.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SwitchWorkspace(uint workspaceId)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpManageWorkspace, VulkanCapsuleProtocol.WorkspaceOpSwitchTo, workspaceId).Status;
        }

        /// <summary>Switches all linked displays relative to the current workspace by <paramref name="delta"/>.</summary>
        /// <param name="delta">Signed workspace index step.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SwitchWorkspaceDelta(int delta)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpManageWorkspace, VulkanCapsuleProtocol.WorkspaceOpSwitchDelta, (ulong)(uint)delta).Status;
        }

        /// <summary>Creates a new linked workspace named <paramref name="name"/>.</summary>
        /// <param name="name">Optional ASCII workspace name (up to 16 bytes).</param>
        /// <param name="workspaceId">Receives the zero-based created workspace index.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int CreateWorkspace(string name, out uint workspaceId)
        {
            workspaceId = 0U;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            BasaltDesktopWire.PackTitleAscii(name, out ulong name0, out ulong name1);
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.CompOpManageWorkspace, VulkanCapsuleProtocol.WorkspaceOpCreate, 0UL, name0, name1);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            workspaceId = VulkanCapsuleProtocol.UnpackLowU32(reply.Res0);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Renames an existing linked workspace.</summary>
        /// <param name="workspaceId">Zero-based target workspace index.</param>
        /// <param name="name">New ASCII workspace name (up to 16 bytes).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int RenameWorkspace(uint workspaceId, string name)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            BasaltDesktopWire.PackTitleAscii(name, out ulong name0, out ulong name1);
            return _session.Call(VulkanCapsuleProtocol.CompOpManageWorkspace, VulkanCapsuleProtocol.WorkspaceOpRename, workspaceId, name0, name1).Status;
        }

        /// <summary>Removes an empty linked workspace.</summary>
        /// <param name="workspaceId">Zero-based target workspace index.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int RemoveEmptyWorkspace(uint workspaceId)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpManageWorkspace, VulkanCapsuleProtocol.WorkspaceOpRemoveEmpty, workspaceId).Status;
        }

        /// <summary>Adjusts or centers a Flush split divider in the active workspace.</summary>
        /// <param name="axis">Axis selector (`VulkanCapsuleProtocol.FlushAxis*`).</param>
        /// <param name="value">Signed pixel position or percent step when <paramref name="isPercentStep"/> is true.</param>
        /// <param name="isPercentStep">True to interpret <paramref name="value"/> as a relative percentage step.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int AdjustFlushDivider(uint axis, int value, bool isPercentStep = false)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            uint flags = isPercentStep ? 1U : 0U;
            return _session.Call(VulkanCapsuleProtocol.CompOpAdjustFlushDivider, flags, axis, (ulong)(uint)value).Status;
        }

        /// <summary>Configures Open Edge reserved display insets and optionally registers this session for shell actions.</summary>
        /// <param name="left">Reserved left inset in pixels.</param>
        /// <param name="top">Reserved top inset in pixels.</param>
        /// <param name="right">Reserved right inset in pixels.</param>
        /// <param name="bottom">Reserved bottom inset in pixels.</param>
        /// <param name="subscribeShellEvents">True to receive `CompEventShellAction` notifications on this session.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int RegisterShellInsets(uint left, uint top, uint right, uint bottom, bool subscribeShellEvents = true)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            uint flags = subscribeShellEvents ? 1U : 0U;
            ulong lt = VulkanCapsuleProtocol.PackU32Pair(left, top);
            ulong rb = VulkanCapsuleProtocol.PackU32Pair(right, bottom);
            return _session.Call(VulkanCapsuleProtocol.CompOpSetShellInsets, flags, lt, rb).Status;
        }

        /// <summary>Routes a pointer scroll wheel event to the window under (<paramref name="x"/>, <paramref name="y"/>) without altering focus or stacking.</summary>
        /// <param name="x">Desktop pointer X coordinate.</param>
        /// <param name="y">Desktop pointer Y coordinate.</param>
        /// <param name="deltaX">Signed horizontal scroll delta.</param>
        /// <param name="deltaY">Signed vertical scroll delta.</param>
        /// <param name="modifiers">Keyboard modifier bitmask (`InputNetworkProtocol.Mod*`).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SendPointerWheel(uint x, uint y, int deltaX, int deltaY, uint modifiers = 0U)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong xy = VulkanCapsuleProtocol.PackU32Pair(x, y);
            ulong deltas = VulkanCapsuleProtocol.PackU32Pair((uint)deltaX, (uint)deltaY);
            return _session.Call(VulkanCapsuleProtocol.CompOpPointerWheel, 0U, xy, deltas, modifiers).Status;
        }

        /// <summary>Invokes simulated display topology operations for disconnect and reconnect recovery verification.</summary>
        /// <param name="op">Topology sub-operation (`VulkanCapsuleProtocol.DisplayTopoOp*`).</param>
        /// <param name="displayId">Logical display identifier.</param>
        /// <param name="x">Logical display X origin.</param>
        /// <param name="y">Logical display Y origin.</param>
        /// <param name="width">Logical display width in pixels.</param>
        /// <param name="height">Logical display height in pixels.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SimulateDisplayTopology(uint op, uint displayId, uint x, uint y, uint width, uint height)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong xy = VulkanCapsuleProtocol.PackU32Pair(x, y);
            ulong wh = VulkanCapsuleProtocol.PackU32Pair(width, height);
            return _session.Call(VulkanCapsuleProtocol.CompOpSimulateDisplayTopology, op, displayId, xy, wh).Status;
        }

        /// <summary>Sends a privileged liveness ping event to <paramref name="windowId"/>.</summary>
        /// <param name="windowId">One-based target window identifier.</param>
        /// <param name="nonce">Correlation nonce (0 lets `UI.COMP` assign one).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SendPing(uint windowId, uint nonce)
        {
            if (_session == null || !_session.IsConnected || windowId == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpPingClient, 0U, windowId, nonce).Status;
        }

        /// <summary>Echoes a liveness pong reply for <paramref name="windowId"/>.</summary>
        /// <param name="windowId">One-based target window identifier.</param>
        /// <param name="nonce">Ping nonce being echoed.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SendPong(uint windowId, uint nonce)
        {
            if (_session == null || !_session.IsConnected || windowId == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpPingClient, 1U, windowId, nonce).Status;
        }

        /// <summary>Queries whether <paramref name="windowId"/> has answered its latest compositor liveness ping.</summary>
        /// <param name="windowId">One-based target window identifier.</param>
        /// <param name="isResponsive">Receives true when no ping is unanswered.</param>
        /// <param name="pendingNonce">Receives the unanswered ping nonce, or 0.</param>
        /// <param name="elapsedCycles">Receives elapsed TSC cycles since the ping was sent.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int QueryWindowResponsive(uint windowId, out bool isResponsive, out uint pendingNonce, out ulong elapsedCycles)
        {
            isResponsive = true;
            pendingNonce = 0U;
            elapsedCycles = 0UL;
            if (_session == null || !_session.IsConnected || windowId == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.CompOpPingClient, 2U, windowId);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            isResponsive = reply.Res0 != 0UL;
            pendingNonce = (uint)reply.Res1;
            elapsedCycles = reply.Res2;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Sets the compositor software display dimming brightness (`10..100`).</summary>
        /// <param name="percent">Target brightness percentage clamped to `10..100`.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int SetBrightness(uint percent)
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.CompOpSetBrightness, 0U, percent).Status;
        }

        /// <summary>Queries the active compositor software display dimming brightness (`10..100`).</summary>
        /// <param name="percent">Receives the active brightness percentage.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int QueryBrightness(out uint percent)
        {
            percent = 100U;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.CompOpSetBrightness, 1U);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            percent = (uint)reply.Res0;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Closes the subscribed event ring, wake endpoint, and owned `UI.COMP` session.</summary>
        public void Dispose()
        {
            if (_eventWakeEp != 0UL)
            {
                _ = BasaltAbi.CapRevoke(_eventWakeEp, 0UL);
                _eventWakeEp = 0UL;
            }
            if (_eventRingVmo != null)
            {
                _eventRingVmo.Dispose();
                _eventRingVmo = null;
                if (_eventRingVa != 0UL)
                {
                    BasaltVaAllocator.Release(_eventRingVa, 4096UL);
                    _eventRingVa = 0UL;
                }
            }
            if (_ownsSession && _session != null)
            {
                _session.Dispose();
            }
            _session = null;
        }
    }
}
