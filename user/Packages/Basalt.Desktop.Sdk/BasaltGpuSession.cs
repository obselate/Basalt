using System;
using Basalt.Sdk;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Desktop.Sdk
{
    /// <summary>Physical GPU adapter identity, backend mode, display geometry, and hardware counters returned by `VkOpQueryPhysicalDevice`.</summary>
    public readonly struct BasaltGpuDeviceInfo
    {
        /// <summary>PCI vendor identifier of the active graphics adapter.</summary>
        public readonly ushort VendorId;

        /// <summary>PCI device identifier of the active graphics adapter.</summary>
        public readonly ushort DeviceId;

        /// <summary>Active GPU backend kind (`VulkanCapsuleProtocol.GpuBackend*`).</summary>
        public readonly uint BackendKind;

        /// <summary>Negotiated VirtIO or backend feature bits from the high 32 bits of Res1.</summary>
        public readonly uint NegotiatedFeatures;

        /// <summary>Active scanout display width in pixels.</summary>
        public readonly uint DisplayWidth;

        /// <summary>Active scanout display height in pixels.</summary>
        public readonly uint DisplayHeight;

        /// <summary>Cumulative DMA or hardware blit count reported by `GPU.VK`.</summary>
        public readonly ulong DmaCommandCount;

        /// <summary>Cumulative MSI-X interrupt count reported by `GPU.VK`.</summary>
        public readonly uint MsixInterruptCount;

        /// <summary>Initializes a new GPU physical device descriptor.</summary>
        /// <param name="vendorId">PCI vendor identifier.</param>
        /// <param name="deviceId">PCI device identifier.</param>
        /// <param name="backendKind">Backend kind constant.</param>
        /// <param name="negotiatedFeatures">Backend feature bitmask.</param>
        /// <param name="displayWidth">Display width in pixels.</param>
        /// <param name="displayHeight">Display height in pixels.</param>
        /// <param name="dmaCommandCount">Cumulative DMA or hardware blit count.</param>
        /// <param name="msixInterruptCount">Cumulative MSI-X interrupt count.</param>
        public BasaltGpuDeviceInfo(
            ushort vendorId,
            ushort deviceId,
            uint backendKind,
            uint negotiatedFeatures,
            uint displayWidth,
            uint displayHeight,
            ulong dmaCommandCount,
            uint msixInterruptCount)
        {
            VendorId = vendorId;
            DeviceId = deviceId;
            BackendKind = backendKind;
            NegotiatedFeatures = negotiatedFeatures;
            DisplayWidth = displayWidth;
            DisplayHeight = displayHeight;
            DmaCommandCount = dmaCommandCount;
            MsixInterruptCount = msixInterruptCount;
        }

        /// <summary>Unpacks a <see cref="BasaltGpuDeviceInfo"/> value from a `VkOpQueryPhysicalDevice` <see cref="RpcReply"/>.</summary>
        /// <param name="reply">Reply returned by `VkOpQueryPhysicalDevice`.</param>
        /// <returns>Decoded GPU device descriptor.</returns>
        public static BasaltGpuDeviceInfo FromRpcReply(RpcReply reply)
        {
            uint backendKind = VulkanCapsuleProtocol.UnpackLowU32(reply.Res1);
            bool isVendorPcie = backendKind == VulkanCapsuleProtocol.GpuBackendVendorPcie;
            ulong dmaCount = isVendorPcie ? reply.Res3 : (reply.Res3 & 0xFFFFFFFFUL);
            uint msixCount = isVendorPcie ? 0U : VulkanCapsuleProtocol.UnpackHighU32(reply.Res3);
            return new BasaltGpuDeviceInfo(
                (ushort)(reply.Res0 & 0xFFFFUL),
                (ushort)((reply.Res0 >> 16) & 0xFFFFUL),
                backendKind,
                VulkanCapsuleProtocol.UnpackHighU32(reply.Res1),
                VulkanCapsuleProtocol.UnpackLowU32(reply.Res2),
                VulkanCapsuleProtocol.UnpackHighU32(reply.Res2),
                dmaCount,
                msixCount);
        }
    }

    /// <summary>Display geometry, refresh rate, scanout count, scale factor, and presentation timing returned by `VkOpQueryDisplayInfo` or `CompOpQueryDisplayInfo`.</summary>
    public readonly struct BasaltDisplayInfo
    {
        /// <summary>Active primary scanout width in pixels.</summary>
        public readonly uint Width;

        /// <summary>Active primary scanout height in pixels.</summary>
        public readonly uint Height;

        /// <summary>Active refresh rate in millihertz (for example 60000 for 60 Hz).</summary>
        public readonly uint RefreshMilliHz;

        /// <summary>Number of enabled scanout displays (minimum 1).</summary>
        public readonly ushort DisplayCount;

        /// <summary>Recommended integer HiDPI UI scale factor (1 or 2).</summary>
        public readonly ushort UiScale;

        /// <summary>Cumulative presentation sequence counter.</summary>
        public readonly ulong VSyncSequence;

        /// <summary>Monotonic TSC timestamp of the most recent completed present.</summary>
        public readonly ulong LastPresentTsc;

        /// <summary>Initializes a new display descriptor.</summary>
        /// <param name="width">Active display width in pixels.</param>
        /// <param name="height">Active display height in pixels.</param>
        /// <param name="refreshMilliHz">Refresh rate in millihertz.</param>
        /// <param name="displayCount">Number of enabled displays.</param>
        /// <param name="uiScale">Integer UI scale factor.</param>
        /// <param name="vSyncSequence">Presentation sequence counter.</param>
        /// <param name="lastPresentTsc">Most recent present TSC timestamp.</param>
        public BasaltDisplayInfo(
            uint width,
            uint height,
            uint refreshMilliHz,
            ushort displayCount,
            ushort uiScale,
            ulong vSyncSequence,
            ulong lastPresentTsc)
        {
            Width = width;
            Height = height;
            RefreshMilliHz = refreshMilliHz;
            DisplayCount = displayCount;
            UiScale = uiScale;
            VSyncSequence = vSyncSequence;
            LastPresentTsc = lastPresentTsc;
        }

        /// <summary>Unpacks a <see cref="BasaltDisplayInfo"/> value from a `VkOpQueryDisplayInfo` or `CompOpQueryDisplayInfo` <see cref="RpcReply"/>.</summary>
        /// <param name="reply">Reply returned by `GPU.VK` or `UI.COMP`.</param>
        /// <returns>Decoded display descriptor.</returns>
        public static BasaltDisplayInfo FromRpcReply(RpcReply reply)
            => new BasaltDisplayInfo(
                VulkanCapsuleProtocol.UnpackLowU32(reply.Res0),
                VulkanCapsuleProtocol.UnpackHighU32(reply.Res0),
                VulkanCapsuleProtocol.UnpackHighU32(reply.Res1),
                (ushort)((reply.Res1 >> 16) & 0xFFFFUL),
                (ushort)(reply.Res1 & 0xFFFFUL),
                reply.Res2,
                reply.Res3);
    }

    /// <summary>Shared 4 KB Vulkan timeline semaphore registered with `GPU.VK` for monotonic CPU/GPU synchronization.</summary>
    public sealed class BasaltGpuTimeline : IDisposable
    {
        /// <summary>Owning `GPU.VK` service session.</summary>
        private readonly ServiceSession _gpuSession;

        /// <summary>One-based timeline semaphore identifier assigned by `GPU.VK`.</summary>
        private uint _timelineId;

        /// <summary>Shared 4 KB read-write timeline counter VMO.</summary>
        private VmoBuffer _vmo;

        /// <summary>Allocated virtual address window for <see cref="_vmo"/>.</summary>
        private ulong _va;

        /// <summary>True when disposing also disposes <see cref="_vmo"/> and releases <see cref="_va"/>.</summary>
        private readonly bool _ownsVmo;

        /// <summary>Initializes a registered timeline semaphore wrapper.</summary>
        /// <param name="gpuSession">Connected `GPU.VK` session.</param>
        /// <param name="timelineId">Assigned one-based timeline semaphore identifier.</param>
        /// <param name="vmo">Backing 4 KB timeline VMO.</param>
        /// <param name="va">Allocated virtual base address when owned, or 0.</param>
        /// <param name="ownsVmo">True when disposing tears down <paramref name="vmo"/> and <paramref name="va"/>.</param>
        internal BasaltGpuTimeline(ServiceSession gpuSession, uint timelineId, VmoBuffer vmo, ulong va, bool ownsVmo = true)
        {
            _gpuSession = gpuSession;
            _timelineId = timelineId;
            _vmo = vmo;
            _va = va;
            _ownsVmo = ownsVmo;
        }

        /// <summary>Gets the one-based `GPU.VK` timeline semaphore identifier, or 0 when destroyed.</summary>
        public uint TimelineId => _timelineId;

        /// <summary>Gets the underlying 4 KB shared timeline <see cref="VmoBuffer"/>.</summary>
        public VmoBuffer Vmo => _vmo;

        /// <summary>Reads the current monotonic 64-bit counter value published at offset 0 of the timeline VMO.</summary>
        /// <returns>Current 64-bit timeline counter value, or 0 if disposed.</returns>
        public ulong ReadValue()
        {
            if (_vmo == null || !_vmo.IsMapped)
            {
                return 0UL;
            }
            BasaltAbi.MemoryFence();
            return _vmo.ReadUInt64(0UL);
        }

        /// <summary>Monotonically advances this writable timeline semaphore via `VkOpSignalTimeline` and wakes parked GPU waiters.</summary>
        /// <param name="value">Target 64-bit monotonic value.</param>
        /// <param name="currentValue">Receives the resulting 64-bit counter value on success.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Signal(ulong value, out ulong currentValue)
        {
            currentValue = 0UL;
            if (_timelineId == 0U || _gpuSession == null || !_gpuSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _gpuSession.Call(VulkanCapsuleProtocol.VkOpSignalTimeline, 0U, _timelineId, value);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            currentValue = reply.Res0;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Blocks ticklessly via `VkOpWaitTimeline` until the timeline reaches at least <paramref name="targetValue"/>.</summary>
        /// <param name="targetValue">Minimum 64-bit counter value required.</param>
        /// <param name="observedValue">Receives the observed counter value upon completion.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Wait(ulong targetValue, out ulong observedValue)
        {
            observedValue = 0UL;
            if (_timelineId == 0U || _gpuSession == null || !_gpuSession.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _gpuSession.Call(VulkanCapsuleProtocol.VkOpWaitTimeline, 0U, _timelineId, targetValue);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            observedValue = reply.Res0;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Derives a read-only wait-only VMO capability handle suitable for cross-process timeline import.</summary>
        /// <param name="grantHandle">Receives the derived VMO capability handle.</param>
        /// <returns>Signed kernel status code.</returns>
        public BasaltStatus GrantReadOnly(out ulong grantHandle)
        {
            grantHandle = 0UL;
            return _vmo != null ? _vmo.GrantReadOnly(out grantHandle) : BasaltStatus.InvalidArgument;
        }

        /// <summary>Derives a read-write signal-and-wait VMO capability handle suitable for cross-process timeline sharing.</summary>
        /// <param name="grantHandle">Receives the derived VMO capability handle.</param>
        /// <returns>Signed kernel status code.</returns>
        public BasaltStatus GrantReadWrite(out ulong grantHandle)
        {
            grantHandle = 0UL;
            return _vmo != null ? _vmo.GrantReadWrite(out grantHandle) : BasaltStatus.InvalidArgument;
        }

        /// <summary>Unregisters the timeline semaphore from `GPU.VK` and releases its mapped VMO when owned.</summary>
        public void Dispose()
        {
            if (_timelineId != 0U && _gpuSession != null && _gpuSession.IsConnected)
            {
                _ = _gpuSession.Call(VulkanCapsuleProtocol.VkOpDestroyTimelineSemaphore, 0U, _timelineId);
            }
            _timelineId = 0U;
            if (_ownsVmo && _vmo != null)
            {
                ulong len = _vmo.ByteLength;
                _vmo.Dispose();
                if (_va != 0UL)
                {
                    BasaltVaAllocator.Release(_va, len);
                    _va = 0UL;
                }
            }
            _vmo = null;
        }
    }

    /// <summary>Bounds-checked Vulkan command stream buffer (4 KB to 64 KB) backed by a shared VMO registered with `GPU.VK`.</summary>
    public sealed class BasaltGpuCommandBuffer : IDisposable
    {
        /// <summary>Owning `GPU.VK` service session used to unregister this command buffer on disposal.</summary>
        private readonly ServiceSession _gpuSession;

        /// <summary>One-based command buffer identifier assigned by `GPU.VK`.</summary>
        private uint _commandBufferId;

        /// <summary>Owned command buffer VMO mapped read-write locally and read-only on `GPU.VK`.</summary>
        private VmoBuffer _vmo;

        /// <summary>Allocated virtual address window for <see cref="_vmo"/>.</summary>
        private ulong _va;

        /// <summary>Current 8-byte-aligned write cursor inside the command VMO.</summary>
        private ulong _cursor;

        /// <summary>Initializes a registered command buffer wrapper.</summary>
        /// <param name="gpuSession">Connected `GPU.VK` service session.</param>
        /// <param name="commandBufferId">Assigned one-based `GPU.VK` command buffer identifier.</param>
        /// <param name="vmo">Owned command buffer VMO.</param>
        /// <param name="va">Allocated virtual base address.</param>
        internal BasaltGpuCommandBuffer(ServiceSession gpuSession, uint commandBufferId, VmoBuffer vmo, ulong va)
        {
            _gpuSession = gpuSession;
            _commandBufferId = commandBufferId;
            _vmo = vmo;
            _va = va;
            _cursor = 0UL;
        }

        /// <summary>Gets the one-based `GPU.VK` command buffer identifier, or 0 when disposed.</summary>
        public uint CommandBufferId => _commandBufferId;

        /// <summary>Gets the byte capacity of the underlying command buffer VMO.</summary>
        public ulong CapacityBytes => _vmo != null ? _vmo.ByteLength : 0UL;

        /// <summary>Gets the current recorded command stream byte length.</summary>
        public ulong ByteLength => _cursor;

        /// <summary>Resets the write cursor to byte 0 for recording a new command stream.</summary>
        public void Reset() => _cursor = 0UL;

        /// <summary>Appends a 24-byte `VkCmdBeginRendering` packet if space permits.</summary>
        /// <param name="targetImageId">Registered writable target image identifier.</param>
        /// <param name="clear">True to clear the target image with <paramref name="clearColorBgra"/>.</param>
        /// <param name="clearColorBgra">32-bit B8G8R8A8 clear color.</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool BeginRendering(uint targetImageId, bool clear, uint clearColorBgra)
        {
            if (!HasCapacity(24UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdBeginRendering(
                _vmo.MappedAddress,
                _cursor,
                targetImageId,
                clear ? 1U : 0U,
                clearColorBgra);
            return true;
        }

        /// <summary>Appends a 32-byte `VkCmdClearColorRect` packet if space permits.</summary>
        /// <param name="x">Left X pixel coordinate.</param>
        /// <param name="y">Top Y pixel coordinate.</param>
        /// <param name="width">Rectangle width in pixels.</param>
        /// <param name="height">Rectangle height in pixels.</param>
        /// <param name="colorBgra">32-bit B8G8R8A8 fill color.</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool ClearColorRect(uint x, uint y, uint width, uint height, uint colorBgra)
        {
            if (!HasCapacity(32UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdClearColorRect(_vmo.MappedAddress, _cursor, x, y, width, height, colorBgra);
            return true;
        }

        /// <summary>Appends a 48-byte `VkCmdDrawGradientTriangle` packet if space permits.</summary>
        /// <param name="x0">First vertex X coordinate.</param>
        /// <param name="y0">First vertex Y coordinate.</param>
        /// <param name="color0Bgra">First vertex B8G8R8A8 color.</param>
        /// <param name="x1">Second vertex X coordinate.</param>
        /// <param name="y1">Second vertex Y coordinate.</param>
        /// <param name="color1Bgra">Second vertex B8G8R8A8 color.</param>
        /// <param name="x2">Third vertex X coordinate.</param>
        /// <param name="y2">Third vertex Y coordinate.</param>
        /// <param name="color2Bgra">Third vertex B8G8R8A8 color.</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool DrawGradientTriangle(
            int x0,
            int y0,
            uint color0Bgra,
            int x1,
            int y1,
            uint color1Bgra,
            int x2,
            int y2,
            uint color2Bgra)
        {
            if (!HasCapacity(48UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdDrawGradientTriangle(
                _vmo.MappedAddress,
                _cursor,
                x0,
                y0,
                color0Bgra,
                x1,
                y1,
                color1Bgra,
                x2,
                y2,
                color2Bgra);
            return true;
        }

        /// <summary>Appends a 40-byte `VkCmdBlitImage` packet if space permits.</summary>
        /// <param name="srcImageId">Registered source image identifier.</param>
        /// <param name="alphaBlend">True for SrcOver alpha blending, false for opaque row copy.</param>
        /// <param name="srcX">Source region left X coordinate.</param>
        /// <param name="srcY">Source region top Y coordinate.</param>
        /// <param name="dstX">Destination region left X coordinate.</param>
        /// <param name="dstY">Destination region top Y coordinate.</param>
        /// <param name="width">Blit width in pixels.</param>
        /// <param name="height">Blit height in pixels.</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool BlitImage(
            uint srcImageId,
            bool alphaBlend,
            uint srcX,
            uint srcY,
            uint dstX,
            uint dstY,
            uint width,
            uint height)
        {
            if (!HasCapacity(40UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdBlitImage(
                _vmo.MappedAddress,
                _cursor,
                srcImageId,
                alphaBlend ? 1U : 0U,
                srcX,
                srcY,
                dstX,
                dstY,
                width,
                height);
            return true;
        }

        /// <summary>Appends a 40-byte `VkCmdBlitImage` packet using premultiplied alpha blending if space permits.</summary>
        /// <param name="srcImageId">Registered source image identifier.</param>
        /// <param name="srcX">Source region left X coordinate.</param>
        /// <param name="srcY">Source region top Y coordinate.</param>
        /// <param name="dstX">Destination region left X coordinate.</param>
        /// <param name="dstY">Destination region top Y coordinate.</param>
        /// <param name="width">Blit width in pixels.</param>
        /// <param name="height">Blit height in pixels.</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool BlitImagePremultiplied(
            uint srcImageId,
            uint srcX,
            uint srcY,
            uint dstX,
            uint dstY,
            uint width,
            uint height)
        {
            if (!HasCapacity(40UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdBlitImage(
                _vmo.MappedAddress,
                _cursor,
                srcImageId,
                VulkanCapsuleProtocol.VkBlendPremultiplied,
                srcX,
                srcY,
                dstX,
                dstY,
                width,
                height);
            return true;
        }

        /// <summary>Appends a 24-byte `VkCmdSetScissor` packet if space permits.</summary>
        /// <param name="x">Scissor left X coordinate in pixels.</param>
        /// <param name="y">Scissor top Y coordinate in pixels.</param>
        /// <param name="width">Scissor width in pixels (0 resets to full target bounds).</param>
        /// <param name="height">Scissor height in pixels (0 resets to full target bounds).</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool SetScissor(uint x, uint y, uint width, uint height)
        {
            if (!HasCapacity(24UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdSetScissor(_vmo.MappedAddress, _cursor, x, y, width, height);
            return true;
        }

        /// <summary>Appends a 24-byte `VkCmdPushScissor` packet intersecting the active scissor clip stack if space permits.</summary>
        /// <param name="x">Child scissor left X coordinate in pixels.</param>
        /// <param name="y">Child scissor top Y coordinate in pixels.</param>
        /// <param name="width">Child scissor width in pixels (0 creates an empty clip).</param>
        /// <param name="height">Child scissor height in pixels (0 creates an empty clip).</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool PushScissor(uint x, uint y, uint width, uint height)
        {
            if (!HasCapacity(24UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdPushScissor(_vmo.MappedAddress, _cursor, x, y, width, height);
            return true;
        }

        /// <summary>Appends a 16-byte `VkCmdPopScissor` packet restoring the prior scissor clip rectangle if space permits.</summary>
        /// <returns>True when written within buffer capacity.</returns>
        public bool PopScissor()
        {
            if (!HasCapacity(16UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdPopScissor(_vmo.MappedAddress, _cursor);
            return true;
        }

        /// <summary>Appends a 56-byte `VkCmdBlitImageScaled` packet for scaled and optionally tinted image blits if space permits.</summary>
        /// <param name="srcImageId">Registered BGRA8888 source image identifier.</param>
        /// <param name="blendMode">Blend mode (`VulkanCapsuleProtocol.VkBlend*`).</param>
        /// <param name="filterMode">Filter mode (`VulkanCapsuleProtocol.VkFilter*`).</param>
        /// <param name="srcX">Source rectangle left X coordinate.</param>
        /// <param name="srcY">Source rectangle top Y coordinate.</param>
        /// <param name="srcWidth">Source rectangle width in pixels.</param>
        /// <param name="srcHeight">Source rectangle height in pixels.</param>
        /// <param name="dstX">Signed destination rectangle left X coordinate.</param>
        /// <param name="dstY">Signed destination rectangle top Y coordinate.</param>
        /// <param name="dstWidth">Destination rectangle width in pixels.</param>
        /// <param name="dstHeight">Destination rectangle height in pixels.</param>
        /// <param name="tintBgra">Optional 32-bit B8G8R8A8 tint color (`0xFFFFFFFF` for untinted).</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool BlitImageScaled(
            uint srcImageId,
            uint blendMode,
            uint filterMode,
            uint srcX,
            uint srcY,
            uint srcWidth,
            uint srcHeight,
            int dstX,
            int dstY,
            uint dstWidth,
            uint dstHeight,
            uint tintBgra = 0xFFFFFFFFU)
        {
            if (!HasCapacity(56UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdBlitImageScaled(
                _vmo.MappedAddress,
                _cursor,
                srcImageId,
                blendMode,
                filterMode,
                srcX,
                srcY,
                srcWidth,
                srcHeight,
                dstX,
                dstY,
                dstWidth,
                dstHeight,
                tintBgra);
            return true;
        }

        /// <summary>Appends a 40-byte `VkCmdDrawLine` packet for an anti-aliased round-cap line segment if space permits.</summary>
        /// <param name="x0">Start endpoint X coordinate.</param>
        /// <param name="y0">Start endpoint Y coordinate.</param>
        /// <param name="x1">End endpoint X coordinate.</param>
        /// <param name="y1">End endpoint Y coordinate.</param>
        /// <param name="thickness256">Stroke thickness in 1/256-pixel units (256 = 1 px).</param>
        /// <param name="colorBgra">32-bit B8G8R8A8 stroke color including alpha.</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool DrawLine(int x0, int y0, int x1, int y1, uint thickness256, uint colorBgra)
        {
            if (!HasCapacity(40UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdDrawLine(
                _vmo.MappedAddress,
                _cursor,
                x0,
                y0,
                x1,
                y1,
                thickness256,
                colorBgra);
            return true;
        }

        /// <summary>Appends a 48-byte `VkCmdDrawRoundedRect` packet if space permits.</summary>
        /// <param name="x">Rectangle left X coordinate in pixels.</param>
        /// <param name="y">Rectangle top Y coordinate in pixels.</param>
        /// <param name="width">Rectangle width in pixels.</param>
        /// <param name="height">Rectangle height in pixels.</param>
        /// <param name="radiusPx">Uniform corner radius in pixels.</param>
        /// <param name="borderPx">Inner border thickness in pixels (0 for fill only).</param>
        /// <param name="fillBgra">32-bit B8G8R8A8 interior fill color.</param>
        /// <param name="borderBgra">32-bit B8G8R8A8 border stroke color.</param>
        /// <param name="cornerFlags">Corner mask (0 = all corners, 1 = top only, 2 = bottom only).</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool DrawRoundedRect(
            int x,
            int y,
            uint width,
            uint height,
            uint radiusPx,
            uint borderPx,
            uint fillBgra,
            uint borderBgra,
            uint cornerFlags = 0U)
        {
            if (!HasCapacity(48UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdDrawRoundedRect(
                _vmo.MappedAddress,
                _cursor,
                x,
                y,
                width,
                height,
                radiusPx,
                borderPx,
                fillBgra,
                borderBgra,
                cornerFlags);
            return true;
        }

        /// <summary>Appends a 48-byte `VkCmdDrawBoxShadow` packet if space permits.</summary>
        /// <param name="x">Casting box left X coordinate in pixels.</param>
        /// <param name="y">Casting box top Y coordinate in pixels.</param>
        /// <param name="width">Casting box width in pixels.</param>
        /// <param name="height">Casting box height in pixels.</param>
        /// <param name="radiusPx">Casting box corner radius in pixels.</param>
        /// <param name="blurPx">Soft exterior shadow blur radius in pixels.</param>
        /// <param name="spreadPx">Signed outward shadow spread in pixels.</param>
        /// <param name="colorBgra">32-bit B8G8R8A8 shadow color including alpha.</param>
        /// <param name="offsetX">Horizontal shadow offset in pixels.</param>
        /// <param name="offsetY">Vertical shadow offset in pixels.</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool DrawBoxShadow(
            int x,
            int y,
            uint width,
            uint height,
            uint radiusPx,
            uint blurPx,
            int spreadPx,
            uint colorBgra,
            int offsetX = 0,
            int offsetY = 0)
        {
            if (!HasCapacity(48UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdDrawBoxShadow(
                _vmo.MappedAddress,
                _cursor,
                x,
                y,
                width,
                height,
                radiusPx,
                blurPx,
                spreadPx,
                colorBgra,
                offsetX,
                offsetY);
            return true;
        }

        /// <summary>Appends a 48-byte `VkCmdDrawLinearGradientRect` packet if space permits.</summary>
        /// <param name="x">Rectangle left X coordinate in pixels.</param>
        /// <param name="y">Rectangle top Y coordinate in pixels.</param>
        /// <param name="width">Rectangle width in pixels.</param>
        /// <param name="height">Rectangle height in pixels.</param>
        /// <param name="startBgra">Start edge B8G8R8A8 color (top or left).</param>
        /// <param name="endBgra">End edge B8G8R8A8 color (bottom or right).</param>
        /// <param name="radiusPx">Optional corner radius in pixels (0 for sharp rectangle).</param>
        /// <param name="flags">Gradient orientation and blend flags (`VulkanCapsuleProtocol.VkGradFlag*`).</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool DrawLinearGradientRect(
            int x,
            int y,
            uint width,
            uint height,
            uint startBgra,
            uint endBgra,
            uint radiusPx = 0U,
            uint flags = 0U)
        {
            if (!HasCapacity(48UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdDrawLinearGradientRect(
                _vmo.MappedAddress,
                _cursor,
                x,
                y,
                width,
                height,
                startBgra,
                endBgra,
                radiusPx,
                flags);
            return true;
        }

        /// <summary>Appends a 40-byte `VkCmdBlitAlphaMask` packet for an `R8_UNORM` glyph atlas or coverage mask if space permits.</summary>
        /// <param name="srcImageId">Registered `R8_UNORM` source image identifier.</param>
        /// <param name="tintBgra">32-bit B8G8R8A8 foreground tint color including alpha.</param>
        /// <param name="srcX">Source region left X coordinate.</param>
        /// <param name="srcY">Source region top Y coordinate.</param>
        /// <param name="dstX">Destination region left X coordinate.</param>
        /// <param name="dstY">Destination region top Y coordinate.</param>
        /// <param name="width">Blit width in pixels.</param>
        /// <param name="height">Blit height in pixels.</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool BlitAlphaMask(
            uint srcImageId,
            uint tintBgra,
            uint srcX,
            uint srcY,
            int dstX,
            int dstY,
            uint width,
            uint height)
        {
            if (!HasCapacity(40UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdBlitAlphaMask(
                _vmo.MappedAddress,
                _cursor,
                srcImageId,
                tintBgra,
                srcX,
                srcY,
                dstX,
                dstY,
                width,
                height);
            return true;
        }

        /// <summary>Appends a 32-byte `VkCmdComputeXorPattern` packet if space permits.</summary>
        /// <param name="x">Region left X coordinate.</param>
        /// <param name="y">Region top Y coordinate.</param>
        /// <param name="width">Region width in pixels.</param>
        /// <param name="height">Region height in pixels.</param>
        /// <param name="seedMask">Deterministic 32-bit pattern bias.</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool ComputeXorPattern(uint x, uint y, uint width, uint height, uint seedMask)
        {
            if (!HasCapacity(32UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdComputeXorPattern(_vmo.MappedAddress, _cursor, x, y, width, height, seedMask);
            return true;
        }

        /// <summary>Appends a 16-byte `VkCmdPipelineBarrier` packet if space permits.</summary>
        /// <param name="srcStageMask">Source pipeline stage bitmask.</param>
        /// <param name="dstStageMask">Destination pipeline stage bitmask.</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool PipelineBarrier(uint srcStageMask, uint dstStageMask)
        {
            if (!HasCapacity(16UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdPipelineBarrier(_vmo.MappedAddress, _cursor, srcStageMask, dstStageMask);
            return true;
        }

        /// <summary>Appends a 16-byte `VkCmdEndRendering` packet if space permits.</summary>
        /// <param name="flags">Optional end-of-pass flags.</param>
        /// <returns>True when written within buffer capacity.</returns>
        public bool EndRendering(uint flags = 0U)
        {
            if (!HasCapacity(16UL))
            {
                return false;
            }
            _cursor = VulkanCapsuleProtocol.WriteCmdEndRendering(_vmo.MappedAddress, _cursor, flags);
            return true;
        }

        /// <summary>Unregisters, unmaps, and revokes the command buffer VMO and releases its virtual address window.</summary>
        public void Dispose()
        {
            if (_commandBufferId != 0U && _gpuSession != null && _gpuSession.IsConnected)
            {
                _ = _gpuSession.Call(VulkanCapsuleProtocol.VkOpUnregisterCommandVmo, 0U, _commandBufferId);
            }
            _commandBufferId = 0U;
            _cursor = 0UL;
            if (_vmo != null)
            {
                ulong len = _vmo.ByteLength;
                _vmo.Dispose();
                _vmo = null;
                if (_va != 0UL)
                {
                    BasaltVaAllocator.Release(_va, len);
                    _va = 0UL;
                }
            }
        }

        /// <summary>Checks whether <paramref name="packetBytes"/> fits within the mapped command buffer VMO.</summary>
        /// <param name="packetBytes">Required packet byte length.</param>
        /// <returns>True when the buffer is live and has enough remaining space.</returns>
        private bool HasCapacity(ulong packetBytes)
            => _vmo != null && _vmo.IsMapped && _cursor <= _vmo.ByteLength && packetBytes <= (_vmo.ByteLength - _cursor);
    }

    /// <summary>High-level `GPU.VK` Vulkan capsule session client for C#, F#, and G# applications and renderers.</summary>
    public sealed class BasaltGpuSession : IDisposable
    {
        /// <summary>Underlying `GPU.VK` service session.</summary>
        private ServiceSession _session;

        /// <summary>True when disposing also disposes <see cref="_session"/>.</summary>
        private readonly bool _ownsSession;

        /// <summary>Initializes a new `GPU.VK` client session wrapper.</summary>
        /// <param name="session">Connected `GPU.VK` service session.</param>
        /// <param name="ownsSession">True to dispose <paramref name="session"/> on teardown.</param>
        private BasaltGpuSession(ServiceSession session, bool ownsSession)
        {
            _session = session;
            _ownsSession = ownsSession;
        }

        /// <summary>Gets the underlying `GPU.VK` <see cref="ServiceSession"/>.</summary>
        public ServiceSession Session => _session;

        /// <summary>Connects to `GPU.VK` via <paramref name="directory"/>.</summary>
        /// <param name="directory">Connected `SUP.DIR` service session.</param>
        /// <param name="gpu">Receives the connected <see cref="BasaltGpuSession"/> on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int Connect(ServiceSession directory, out BasaltGpuSession gpu)
        {
            gpu = null;
            int st = ServiceSession.Connect(directory, VulkanCapsuleProtocol.ServiceTagGpuVk, out ServiceSession session);
            if (st != SipServiceProtocol.RpcOk)
            {
                return st;
            }
            gpu = new BasaltGpuSession(session, ownsSession: true);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Queries the active physical GPU adapter identity, backend mode, and scanout dimensions.</summary>
        /// <param name="info">Receives the decoded physical device descriptor.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int QueryPhysicalDevice(out BasaltGpuDeviceInfo info)
        {
            info = default;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.VkOpQueryPhysicalDevice);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            info = BasaltGpuDeviceInfo.FromRpcReply(reply);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Registers a BGRA8888 <see cref="VmoBuffer"/> with `GPU.VK` for zero-copy rendering or scanout.</summary>
        /// <param name="imageVmo">Caller-owned image VMO.</param>
        /// <param name="width">Image width in pixels (1..4096).</param>
        /// <param name="height">Image height in pixels (1..4096).</param>
        /// <param name="strideBytes">4-byte-aligned row stride in bytes (at least `width * 4`).</param>
        /// <param name="writable">True to grant read-write access for render targets, false for read-only source images.</param>
        /// <param name="imageId">Receives the assigned one-based `GPU.VK` image identifier.</param>
        /// <param name="boundIova">Receives the bound IOMMU IOVA, or 0 in GOP fallback mode.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int RegisterImage(
            VmoBuffer imageVmo,
            uint width,
            uint height,
            uint strideBytes,
            bool writable,
            out uint imageId,
            out ulong boundIova)
        {
            imageId = 0U;
            boundIova = 0UL;
            if (_session == null || !_session.IsConnected || imageVmo == null || width == 0U || height == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (width > 4096U || height > 4096U || (strideBytes & 3U) != 0U || strideBytes < (width * 4U))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (((ulong)strideBytes * (ulong)height) > imageVmo.ByteLength)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }

            BasaltStatus grantSt = writable
                ? imageVmo.GrantReadWrite(out ulong grant)
                : imageVmo.GrantReadOnly(out grant);
            if (grantSt != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrDenied;
            }
            if (!_session.SendHandle(grant))
            {
                _ = BasaltAbi.CapRevoke(grant, 1UL);
                return SipServiceProtocol.RpcErrPeerClosed;
            }

            ulong wh = VulkanCapsuleProtocol.PackU32Pair(width, height);
            ulong sf = VulkanCapsuleProtocol.PackU32Pair(strideBytes, VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm);
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.VkOpRegisterImageVmo, 0U, wh, sf, imageVmo.ByteLength);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            imageId = (uint)reply.Res0;
            boundIova = reply.Res1;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Registers a read-only single-channel `R8_UNORM` alpha mask or glyph atlas <see cref="VmoBuffer"/> with `GPU.VK`.</summary>
        /// <param name="imageVmo">Caller-owned single-channel byte image VMO.</param>
        /// <param name="width">Image width in pixels (1..4096).</param>
        /// <param name="height">Image height in pixels (1..4096).</param>
        /// <param name="strideBytes">Row stride in bytes (at least <paramref name="width"/>).</param>
        /// <param name="imageId">Receives the assigned one-based `GPU.VK` image identifier.</param>
        /// <param name="boundIova">Receives the bound IOMMU IOVA, or 0 in GOP fallback mode.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int RegisterAlphaMaskImage(
            VmoBuffer imageVmo,
            uint width,
            uint height,
            uint strideBytes,
            out uint imageId,
            out ulong boundIova)
        {
            imageId = 0U;
            boundIova = 0UL;
            if (_session == null || !_session.IsConnected || imageVmo == null || width == 0U || height == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (width > 4096U || height > 4096U || strideBytes < width || ((ulong)strideBytes * (ulong)height) > imageVmo.ByteLength)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (imageVmo.GrantReadOnly(out ulong grant) != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrDenied;
            }
            if (!_session.SendHandle(grant))
            {
                _ = BasaltAbi.CapRevoke(grant, 1UL);
                return SipServiceProtocol.RpcErrPeerClosed;
            }

            ulong wh = VulkanCapsuleProtocol.PackU32Pair(width, height);
            ulong sf = VulkanCapsuleProtocol.PackU32Pair(strideBytes, VulkanCapsuleProtocol.VkFormatR8Unorm);
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.VkOpRegisterImageVmo, 0U, wh, sf, imageVmo.ByteLength);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            imageId = (uint)reply.Res0;
            boundIova = reply.Res1;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Unregisters a previously registered `GPU.VK` image slot.</summary>
        /// <param name="imageId">One-based image identifier.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int UnregisterImage(uint imageId)
        {
            if (_session == null || !_session.IsConnected || imageId == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(VulkanCapsuleProtocol.VkOpUnregisterImageVmo, 0U, imageId).Status;
        }

        /// <summary>Allocates and registers the per-session Vulkan command buffer VMO (4 KB to 64 KB).</summary>
        /// <param name="capacityBytes">Requested capacity rounded up to 4 KB pages (must be 4096..65536).</param>
        /// <param name="commandBuffer">Receives the created <see cref="BasaltGpuCommandBuffer"/> on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int CreateCommandBuffer(ulong capacityBytes, out BasaltGpuCommandBuffer commandBuffer)
        {
            commandBuffer = null;
            if (_session == null || !_session.IsConnected || capacityBytes == 0UL)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong aligned = BasaltVaAllocator.AlignUp(capacityBytes, 4096UL);
            if (aligned < 4096UL || aligned > 65536UL)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong va = BasaltVaAllocator.Allocate(aligned);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (VmoBuffer.CreateAndMap(aligned, va, MapProt.ReadWrite, out VmoBuffer vmo) != BasaltStatus.Ok)
            {
                BasaltVaAllocator.Release(va, aligned);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (vmo.GrantReadOnly(out ulong roGrant) != BasaltStatus.Ok || !_session.SendHandle(roGrant))
            {
                if (roGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(roGrant, 1UL);
                }
                vmo.Dispose();
                BasaltVaAllocator.Release(va, aligned);
                return SipServiceProtocol.RpcErrIo;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.VkOpRegisterCommandVmo, 0U, aligned);
            if (!reply.IsOk)
            {
                vmo.Dispose();
                BasaltVaAllocator.Release(va, aligned);
                return reply.Status;
            }
            commandBuffer = new BasaltGpuCommandBuffer(_session, (uint)reply.Res0, vmo, va);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Allocates and registers a 4 KB shared Vulkan timeline semaphore with `GPU.VK`.</summary>
        /// <param name="initialValue">Initial 64-bit monotonic timeline counter value.</param>
        /// <param name="timeline">Receives the created <see cref="BasaltGpuTimeline"/> on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int CreateTimelineSemaphore(ulong initialValue, out BasaltGpuTimeline timeline)
        {
            timeline = null;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong va = BasaltVaAllocator.Allocate(4096UL);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (VmoBuffer.CreateAndMap(4096UL, va, MapProt.ReadWrite, out VmoBuffer vmo) != BasaltStatus.Ok)
            {
                BasaltVaAllocator.Release(va, 4096UL);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            vmo.WriteUInt64(0UL, initialValue);
            BasaltAbi.MemoryFence();

            if (vmo.GrantReadWrite(out ulong rwGrant) != BasaltStatus.Ok || !_session.SendHandle(rwGrant))
            {
                if (rwGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(rwGrant, 1UL);
                }
                vmo.Dispose();
                BasaltVaAllocator.Release(va, 4096UL);
                return SipServiceProtocol.RpcErrIo;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.VkOpCreateTimelineSemaphore, 0U, initialValue);
            if (!reply.IsOk)
            {
                vmo.Dispose();
                BasaltVaAllocator.Release(va, 4096UL);
                return reply.Status;
            }
            timeline = new BasaltGpuTimeline(_session, (uint)reply.Res0, vmo, va, ownsVmo: true);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Imports an existing 4 KB shared timeline semaphore <see cref="VmoBuffer"/> into this session without modifying its current counter value.</summary>
        /// <param name="sharedVmo">Caller-held 4 KB timeline VMO.</param>
        /// <param name="writable">True to grant read-write signal+wait access, false to grant read-only wait-only access.</param>
        /// <param name="timeline">Receives the imported <see cref="BasaltGpuTimeline"/> on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int ImportTimelineSemaphore(VmoBuffer sharedVmo, bool writable, out BasaltGpuTimeline timeline)
        {
            timeline = null;
            if (_session == null || !_session.IsConnected || sharedVmo == null || sharedVmo.ByteLength < 4096UL)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            BasaltStatus grantSt = writable
                ? sharedVmo.GrantReadWrite(out ulong grant)
                : sharedVmo.GrantReadOnly(out grant);
            if (grantSt != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrDenied;
            }
            if (!_session.SendHandle(grant))
            {
                _ = BasaltAbi.CapRevoke(grant, 1UL);
                return SipServiceProtocol.RpcErrPeerClosed;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.VkOpImportTimelineSemaphore);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            timeline = new BasaltGpuTimeline(_session, (uint)reply.Res0, sharedVmo, 0UL, ownsVmo: false);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Submits the recorded command slice in <paramref name="commandBuffer"/> to `GPU.VK`.</summary>
        /// <param name="commandBuffer">Command buffer containing recorded packets.</param>
        /// <param name="executedCount">Receives the count of executed command packets.</param>
        /// <param name="targetHash">Receives the 64-bit FNV-1a digest of the last target image, or 0 when skipped.</param>
        /// <param name="submitFlags">Optional `VulkanCapsuleProtocol.SubmitFlag*` flags.</param>
        /// <param name="waitTimelineId">Optional timeline semaphore identifier to check before execution.</param>
        /// <param name="waitValue">Minimum counter value required on <paramref name="waitTimelineId"/>.</param>
        /// <param name="signalTimelineId">Optional timeline semaphore identifier to advance after execution.</param>
        /// <param name="signalValue">New monotonic value published on <paramref name="signalTimelineId"/>.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Submit(
            BasaltGpuCommandBuffer commandBuffer,
            out ulong executedCount,
            out ulong targetHash,
            uint submitFlags = 0U,
            uint waitTimelineId = 0U,
            ulong waitValue = 0UL,
            uint signalTimelineId = 0U,
            ulong signalValue = 0UL)
        {
            executedCount = 0UL;
            targetHash = 0UL;
            if (_session == null || !_session.IsConnected || commandBuffer == null || commandBuffer.CommandBufferId == 0U || commandBuffer.ByteLength == 0UL)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            BasaltAbi.MemoryFence();
            ulong offsetAndLen = VulkanCapsuleProtocol.PackU32Pair(0U, (uint)commandBuffer.ByteLength);
            ulong waitSigIds = VulkanCapsuleProtocol.PackU32Pair(waitTimelineId, signalTimelineId);
            RpcReply reply = _session.Call(
                VulkanCapsuleProtocol.VkOpSubmitCommandBuffer,
                submitFlags,
                offsetAndLen,
                waitSigIds,
                waitValue,
                signalValue,
                commandBuffer.CommandBufferId);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            executedCount = reply.Res0;
            targetHash = reply.Res1;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Presents a registered image rectangle directly to the active scanout display via `VkOpPresentScanout`.</summary>
        /// <param name="imageId">Registered one-based image identifier.</param>
        /// <param name="dirtyX">Dirty region left X coordinate.</param>
        /// <param name="dirtyY">Dirty region top Y coordinate.</param>
        /// <param name="dirtyWidth">Dirty region width in pixels (0 for full image width).</param>
        /// <param name="dirtyHeight">Dirty region height in pixels (0 for full image height).</param>
        /// <param name="frameSeq">Receives the cumulative presented frame count.</param>
        /// <param name="frameHash">Receives the 64-bit FNV-1a scanout digest, or 0 when skipped.</param>
        /// <param name="presentFlags">Optional `VulkanCapsuleProtocol.PresentFlag*` flags.</param>
        /// <param name="signalTimelineId">Optional timeline semaphore identifier to advance after present.</param>
        /// <param name="signalValue">New monotonic value published on <paramref name="signalTimelineId"/>.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int PresentScanout(
            uint imageId,
            uint dirtyX,
            uint dirtyY,
            uint dirtyWidth,
            uint dirtyHeight,
            out ulong frameSeq,
            out ulong frameHash,
            uint presentFlags = 0U,
            uint signalTimelineId = 0U,
            ulong signalValue = 0UL)
        {
            frameSeq = 0UL;
            frameHash = 0UL;
            if (_session == null || !_session.IsConnected || imageId == 0U)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            ulong imgAndFlags = VulkanCapsuleProtocol.PackU32Pair(imageId, presentFlags);
            ulong xyPacked = VulkanCapsuleProtocol.PackU32Pair(dirtyX, dirtyY);
            ulong whPacked = VulkanCapsuleProtocol.PackU32Pair(dirtyWidth, dirtyHeight);
            RpcReply reply = _session.Call(
                VulkanCapsuleProtocol.VkOpPresentScanout,
                0U,
                imgAndFlags,
                xyPacked,
                whPacked,
                signalValue,
                signalTimelineId);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            frameSeq = reply.Res0;
            frameHash = reply.Res1;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Queries primary display dimensions, refresh rate, enabled display count, UI scale, and present timing.</summary>
        /// <param name="info">Receives the decoded <see cref="BasaltDisplayInfo"/> snapshot.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int QueryDisplayInfo(out BasaltDisplayInfo info)
        {
            info = default;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.VkOpQueryDisplayInfo);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            info = BasaltDisplayInfo.FromRpcReply(reply);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Queries current VSync timing or blocks ticklessly until at least <paramref name="minSequence"/> presents have completed.</summary>
        /// <param name="minSequence">Minimum target presentation sequence (0 returns immediately with current timing).</param>
        /// <param name="sequence">Receives the current presentation sequence.</param>
        /// <param name="nowTsc">Receives the current monotonic TSC timestamp.</param>
        /// <param name="nextVblankTsc">Receives the estimated next vblank TSC timestamp.</param>
        /// <param name="refreshMilliHz">Receives the active refresh rate in millihertz.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int WaitVSync(
            ulong minSequence,
            out ulong sequence,
            out ulong nowTsc,
            out ulong nextVblankTsc,
            out uint refreshMilliHz)
        {
            sequence = 0UL;
            nowTsc = 0UL;
            nextVblankTsc = 0UL;
            refreshMilliHz = 0U;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(VulkanCapsuleProtocol.VkOpWaitVSync, 0U, minSequence);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            sequence = reply.Res0;
            nowTsc = reply.Res1;
            nextVblankTsc = reply.Res2;
            refreshMilliHz = (uint)(reply.Res3 & 0xFFFFFFFFUL);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Closes the owned `GPU.VK` session.</summary>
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
