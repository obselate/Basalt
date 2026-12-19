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

        /// <summary>Initializes a new desktop compositor telemetry snapshot.</summary>
        /// <param name="activeWindows">Active window count.</param>
        /// <param name="compositedFrames">Composited frame count.</param>
        /// <param name="lastFrameHash">Last frame digest.</param>
        /// <param name="gpuReconnects">GPU reconnect count.</param>
        public BasaltDesktopStats(uint activeWindows, ulong compositedFrames, ulong lastFrameHash, ulong gpuReconnects)
        {
            ActiveWindows = activeWindows;
            CompositedFrames = compositedFrames;
            LastFrameHash = lastFrameHash;
            GpuReconnects = gpuReconnects;
        }
    }

    /// <summary>Represents one BGRA8888 client window backed by a zero-copy swapchain VMO attached to `UI.COMP`.</summary>
    public sealed class BasaltWindow : IDisposable
    {
        /// <summary>Underlying `UI.COMP` service session.</summary>
        private readonly ServiceSession _compSession;

        /// <summary>Compositor-assigned window handle identifier.</summary>
        private uint _windowId;

        /// <summary>Owned swapchain pixel VMO mapped read-write in the client task.</summary>
        private VmoBuffer _surfaceVmo;

        /// <summary>Mapped virtual address allocated from <see cref="BasaltVaAllocator"/>.</summary>
        private ulong _surfaceVa;

        /// <summary>Initializes a created compositor window.</summary>
        /// <param name="compSession">Connected `UI.COMP` session.</param>
        /// <param name="windowId">Assigned window identifier.</param>
        /// <param name="width">Window client width in pixels.</param>
        /// <param name="height">Window client height in pixels.</param>
        /// <param name="surfaceVmo">Owned BGRA8888 swapchain VMO.</param>
        /// <param name="surfaceVa">Allocated virtual base address.</param>
        internal BasaltWindow(
            ServiceSession compSession,
            uint windowId,
            uint width,
            uint height,
            VmoBuffer surfaceVmo,
            ulong surfaceVa)
        {
            _compSession = compSession;
            _windowId = windowId;
            Width = width;
            Height = height;
            _surfaceVmo = surfaceVmo;
            _surfaceVa = surfaceVa;
        }

        /// <summary>Gets the compositor-assigned window identifier, or 0 when destroyed.</summary>
        public uint WindowId => _windowId;

        /// <summary>Gets the window pixel width.</summary>
        public uint Width { get; }

        /// <summary>Gets the window pixel height.</summary>
        public uint Height { get; }

        /// <summary>Gets the mapped Ring-3 virtual base address of the BGRA8888 pixel buffer.</summary>
        public ulong PixelBufferAddress => _surfaceVmo != null ? _surfaceVmo.MappedAddress : 0UL;

        /// <summary>Fills the entire BGRA8888 surface with solid <paramref name="bgraColor"/>.</summary>
        /// <param name="bgraColor">Packed `0xAARRGGBB` pixel color.</param>
        public void FillSolid(uint bgraColor)
        {
            ulong addr = PixelBufferAddress;
            if (addr == 0UL)
            {
                return;
            }
            ulong pixels = (ulong)Width * (ulong)Height;
            for (ulong i = 0UL; i < pixels; i++)
            {
                BasaltAbi.WriteU32(addr + (i * 4UL), bgraColor);
            }
            BasaltAbi.MemoryFence();
        }

        /// <summary>Fills a clamped rectangle inside the BGRA8888 surface with <paramref name="bgraColor"/>.</summary>
        /// <param name="x">Left pixel X coordinate.</param>
        /// <param name="y">Top pixel Y coordinate.</param>
        /// <param name="w">Rectangle width in pixels.</param>
        /// <param name="h">Rectangle height in pixels.</param>
        /// <param name="bgraColor">Packed `0xAARRGGBB` pixel color.</param>
        public void FillRect(uint x, uint y, uint w, uint h, uint bgraColor)
        {
            ulong addr = PixelBufferAddress;
            if (addr == 0UL || x >= Width || y >= Height)
            {
                return;
            }
            uint maxX = (x + w) > Width ? Width : (x + w);
            uint maxY = (y + h) > Height ? Height : (y + h);
            for (uint row = y; row < maxY; row++)
            {
                ulong rowBase = addr + ((ulong)row * (ulong)Width * 4UL);
                for (uint col = x; col < maxX; col++)
                {
                    BasaltAbi.WriteU32(rowBase + ((ulong)col * 4UL), bgraColor);
                }
            }
            BasaltAbi.MemoryFence();
        }

        /// <summary>Presents the current swapchain surface to `UI.COMP` for compositing and scanout.</summary>
        /// <param name="presentFlags">Optional `VulkanCapsuleProtocol.PresentFlag*` flags.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Present(uint presentFlags = 0U)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            BasaltAbi.MemoryFence();
            return _compSession.Call(VulkanCapsuleProtocol.CompOpPresentWindow, presentFlags, _windowId, 0UL).Status;
        }

        /// <summary>Moves the window to desktop coordinates (<paramref name="x"/>, <paramref name="y"/>).</summary>
        /// <param name="x">Target desktop X coordinate.</param>
        /// <param name="y">Target desktop Y coordinate.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Move(int x, int y)
        {
            if (_windowId == 0U || _compSession == null || !_compSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _compSession.Call(VulkanCapsuleProtocol.CompOpMoveWindow, 0U, _windowId, (ulong)(uint)x, (ulong)(uint)y).Status;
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

        /// <summary>Destroys the window on `UI.COMP`, unmaps its swapchain VMO, and releases virtual address space.</summary>
        public void Dispose()
        {
            if (_windowId != 0U && _compSession != null && _compSession.IsConnected)
            {
                _ = _compSession.Call(VulkanCapsuleProtocol.CompOpDestroyWindow, 0U, _windowId);
            }
            _windowId = 0U;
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
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int CreateWindow(
            uint x,
            uint y,
            uint width,
            uint height,
            uint zOrder,
            out BasaltWindow window,
            uint flags = 0U)
        {
            window = null;
            if (_session == null || !_session.IsConnected || width == 0U || height == 0U || width > 1920U || height > 1080U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong rawBytes = (ulong)width * (ulong)height * 4UL;
            ulong vmoBytes = BasaltVaAllocator.AlignUp(rawBytes, 4096UL);
            ulong va = BasaltVaAllocator.Allocate(vmoBytes, 65536UL);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (VmoBuffer.CreateAndMap(vmoBytes, va, MapProt.ReadWrite, out VmoBuffer vmo) != BasaltStatus.Ok)
            {
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrNoSpace;
            }

            RpcReply createReply = _session.Call(
                VulkanCapsuleProtocol.CompOpCreateWindow,
                flags,
                ((ulong)y << 32) | x,
                ((ulong)height << 32) | width,
                zOrder);
            if (!createReply.IsOk)
            {
                vmo.Dispose();
                BasaltVaAllocator.Release(va, vmoBytes);
                return createReply.Status;
            }
            uint winId = (uint)createReply.Res0;

            if (vmo.GrantReadOnly(out ulong roGrant) != BasaltStatus.Ok || !_session.SendHandle(roGrant))
            {
                if (roGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(roGrant, 1UL);
                }
                _ = _session.Call(VulkanCapsuleProtocol.CompOpDestroyWindow, 0U, winId);
                vmo.Dispose();
                BasaltVaAllocator.Release(va, vmoBytes);
                return SipServiceProtocol.RpcErrIo;
            }

            RpcReply attachReply = _session.Call(
                VulkanCapsuleProtocol.CompOpAttachSwapchainVmo,
                0U,
                winId,
                0UL,
                rawBytes,
                ((ulong)height << 32) | width);
            if (!attachReply.IsOk)
            {
                _ = _session.Call(VulkanCapsuleProtocol.CompOpDestroyWindow, 0U, winId);
                vmo.Dispose();
                BasaltVaAllocator.Release(va, vmoBytes);
                return attachReply.Status;
            }

            window = new BasaltWindow(_session, winId, width, height, vmo, va);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Queries compositor window count, composited frame count, last frame digest, and GPU reconnect counters.</summary>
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
            stats = new BasaltDesktopStats((uint)reply.Res0, reply.Res1, reply.Res2, reply.Res3);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Delivers a pointer position and button state update to `UI.COMP` for hit-testing and focus.</summary>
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
            return _session.Call(VulkanCapsuleProtocol.CompOpPointerInput, 0U, x, y, buttonMask).Status;
        }

        /// <summary>Closes the owned `UI.COMP` session.</summary>
        public void Dispose()
        {
            if (_ownsSession && _session != null)
            {
                _session.Dispose();
            }
            _session = null;
        }
    }
}
