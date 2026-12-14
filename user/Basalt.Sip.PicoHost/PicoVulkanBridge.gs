package Basalt.Sip.PicoHost

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 Vulkan 1.3 and Wayland / Win32 surface bridge mapping foreign graphics calls onto pre-brokered GPU.VK and UI.COMP channels.
public shared class PicoVulkanBridge {
    /// Virtual mapping base for the pre-brokered 4 KiB GPU.VK session ring.
    private const GpuRingBase uint64 = 0x0000007002020000UL

    /// Virtual mapping base for the pre-brokered 4 KiB UI.COMP session ring.
    private const CompRingBase uint64 = 0x0000007002030000UL

    /// Virtual mapping base for the 16 KiB Vulkan command buffer VMO shared with GPU.VK.
    private const CmdBufBase uint64 = 0x0000007002100000UL

    /// Virtual mapping base for the 4 KiB Vulkan timeline semaphore VMO shared with GPU.VK.
    private const TimelineBase uint64 = 0x0000007002110000UL

    /// Byte length of the Vulkan command buffer VMO (16 KiB).
    private const CmdBufBytes uint64 = 16384UL

    /// Synthetic Vulkan instance handle returned to foreign guests.
    private const FakeVkInstance uint64 = 0xBA5A010000000001UL

    /// Synthetic Vulkan physical device handle returned to foreign guests.
    private const FakeVkPhysDev uint64 = 0xBA5A020000000001UL

    /// Synthetic Vulkan logical device handle returned to foreign guests.
    private const FakeVkDevice uint64 = 0xBA5A030000000001UL

    /// Synthetic Vulkan command buffer handle returned to foreign guests.
    private const FakeVkCmdBuf uint64 = 0xBA5A040000000001UL

    /// Synthetic Vulkan swapchain handle returned to foreign guests.
    private const FakeVkSwapchain uint64 = 0xBA5A050000000001UL

    /// Synthetic Wayland display handle returned by wl_display_connect.
    private const FakeWlDisplay uint64 = 0xBA5A060000000001UL

    /// Synthetic Wayland surface handle returned by wl_compositor_create_surface.
    private const FakeWlSurface uint64 = 0xBA5A070000000001UL

    /// Synthetic Win32 HWND handle returned by CreateWindowExW.
    private const FakeWinHwnd uint64 = 0xBA5A080000000001UL

    /// Synthetic Vulkan WSI surface handle returned by vkCreateWaylandSurfaceKHR or vkCreateWin32SurfaceKHR.
    private const FakeVkSurface uint64 = 0xBA5A090000000001UL

    /// Cumulative number of frames presented via vkQueuePresentKHR.
    public var PresentedFrames uint64 = 0UL

    /// Active guest personality (1=Linux ELF64 System V, 2=Win64 PE32+).
    private var _guestKind uint64 = 0UL

    /// Pre-brokered GPU.VK session endpoint handle.
    private var _gpuEp uint64 = 0UL

    /// Pre-brokered GPU.VK 4 KiB session ring VMO handle.
    private var _gpuRingVmo uint64 = 0UL

    /// Pre-brokered UI.COMP session endpoint handle.
    private var _compEp uint64 = 0UL

    /// Pre-brokered UI.COMP 4 KiB session ring VMO handle.
    private var _compRingVmo uint64 = 0UL

    /// Root 16 KiB command buffer VMO handle registered with GPU.VK.
    private var _cmdVmo uint64 = 0UL

    /// Root 4 KiB timeline semaphore VMO handle registered with GPU.VK.
    private var _tlVmo uint64 = 0UL

    /// Active GPU.VK timeline semaphore identifier.
    private var _tlId uint32 = 0U

    /// Last signaled timeline semaphore value.
    private var _tlValue uint64 = 0UL

    /// Root swapchain backing VMO handle created during vkCreateSwapchainKHR.
    private var _swapVmo uint64 = 0UL

    /// GPU.VK registered image identifier for the active swapchain surface.
    private var _gpuImageId uint32 = 0U

    /// UI.COMP registered window identifier for the active swapchain surface.
    private var _compWindowId uint32 = 0U

    /// Monotonic RPC correlation counter for GPU.VK and UI.COMP calls.
    private var _nextReqId uint64 = 1UL

    /// Default window X coordinate configured by the launcher control VMO.
    private var _winX uint32 = 36U

    /// Default window Y coordinate configured by the launcher control VMO.
    private var _winY uint32 = 56U

    /// Default window width in pixels configured by the launcher control VMO.
    private var _winW uint32 = 260U

    /// Default window height in pixels configured by the launcher control VMO.
    private var _winH uint32 = 180U

    /// Compositor Z-order priority configured by the launcher control VMO.
    private var _winZOrder uint32 = 1U

    /// First 8-byte ASCII window title chunk configured by the launcher control VMO.
    private var _title0 uint64 = 0UL

    /// Second 8-byte ASCII window title chunk configured by the launcher control VMO.
    private var _title1 uint64 = 0UL

    /// Current write cursor inside CmdBufBase during command buffer recording.
    private var _cmdCursor uint64 = 0UL

    /// Bound guest vertex buffer base address supplied via vkCmdBindVertexBuffers.
    private var _boundVbAddr uint64 = 0UL

    /// Bound guest vertex buffer byte offset supplied via vkCmdBindVertexBuffers.
    private var _boundVbOffset uint64 = 0UL

    /// True once GPU.VK command buffer and timeline semaphore have been registered.
    private var _gpuPrepared bool = false

    /// Returns the address of the System V AMD64 Vulkan and Wayland export pointer table.
    /// @returns Address of PicoSysvVulkanTable in .rdata.
    @DllImport("sip_abi", EntryPoint: "PicoGetSysvVulkanTableAddr")
    public func GetSysvVulkanTableAddr() uint64;

    /// Returns the address of the parallel System V AMD64 Vulkan and Wayland ASCII symbol name pointer table.
    /// @returns Address of PicoSysvVulkanNameTable in .rdata.
    @DllImport("sip_abi", EntryPoint: "PicoGetSysvVulkanNameTableAddr")
    public func GetSysvVulkanNameTableAddr() uint64;

    /// Returns the address of the System V AMD64 dlsym bridge thunk.
    /// @returns Executable address of PicoSysv_Dlsym.
    @DllImport("sip_abi", EntryPoint: "PicoGetSysvDlsymAddr")
    public func GetSysvDlsymAddr() uint64;

    /// Initializes the Vulkan and compositor bridge from pre-brokered endpoints and launcher window geometry.
    /// @param guestKind Active personality (1=Linux ELF64, 2=Win64 PE32+).
    /// @param gpuEp Pre-brokered GPU.VK session endpoint handle.
    /// @param gpuRingVmo Pre-brokered GPU.VK 4 KiB ring VMO handle.
    /// @param compEp Pre-brokered UI.COMP session endpoint handle.
    /// @param compRingVmo Pre-brokered UI.COMP 4 KiB ring VMO handle.
    /// @param winXY Packed default window origin ((y << 32) | x).
    /// @param winWH Packed default window dimensions ((h << 32) | w).
    /// @param winZOrder Compositor window Z-order priority.
    /// @param title0 First 8-byte ASCII window title chunk.
    /// @param title1 Second 8-byte ASCII window title chunk.
    /// @returns True when both rings, the command VMO, and the timeline VMO mapped cleanly.
    public func Initialize(
        guestKind uint64,
        gpuEp uint64,
        gpuRingVmo uint64,
        compEp uint64,
        compRingVmo uint64,
        winXY uint64,
        winWH uint64,
        winZOrder uint64,
        title0 uint64,
        title1 uint64
    ) bool {
        _guestKind = guestKind
        _gpuEp = gpuEp
        _gpuRingVmo = gpuRingVmo
        _compEp = compEp
        _compRingVmo = compRingVmo
        _winX = uint32(winXY & 0xFFFFFFFFUL)
        _winY = uint32(winXY >> 32)
        _winW = uint32(winWH & 0xFFFFFFFFUL)
        _winH = uint32(winWH >> 32)
        _winZOrder = uint32(winZOrder & 0xFFFFFFFFUL)
        _title0 = title0
        _title1 = title1
        _nextReqId = 1UL
        _cmdCursor = 0UL
        _boundVbAddr = 0UL
        _boundVbOffset = 0UL
        _tlId = 0U
        _tlValue = 0UL
        _gpuImageId = 0U
        _compWindowId = 0U
        _swapVmo = 0UL
        _gpuPrepared = false
        PresentedFrames = 0UL

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, gpuRingVmo, GpuRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            return false
        }
        if SipAbi.VmoMap(0UL, compRingVmo, CompRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            return false
        }
        if SipAbi.VmoCreate(CmdBufBytes, out _cmdVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _cmdVmo,
            CmdBufBase,
            0UL,
            CmdBufBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            return false
        }
        if SipAbi.VmoCreate(4096UL, out _tlVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _tlVmo,
            TimelineBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            return false
        }
        SipAbi.WriteU64(TimelineBase, 0UL)
        return true
    }

    /// Destroys the active compositor window, unregisters GPU.VK image and timeline resources, and revokes all Vulkan bridge capabilities.
    public func Shutdown() void {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        if _compWindowId != 0U && _compEp != 0UL {
            let _ = SipServiceProtocol.CallSessionBlocking(
                _compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpDestroyWindow,
                0U,
                AllocReqId(),
                uint64(_compWindowId),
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
            _compWindowId = 0U
        }
        if _gpuImageId != 0U && _gpuEp != 0UL {
            let _ = SipServiceProtocol.CallSessionBlocking(
                _gpuEp,
                GpuRingBase,
                VulkanCapsuleProtocol.VkOpUnregisterImageVmo,
                0U,
                AllocReqId(),
                uint64(_gpuImageId),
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
            _gpuImageId = 0U
        }
        if _tlId != 0U && _gpuEp != 0UL {
            let _ = SipServiceProtocol.CallSessionBlocking(
                _gpuEp,
                GpuRingBase,
                VulkanCapsuleProtocol.VkOpDestroyTimelineSemaphore,
                0U,
                AllocReqId(),
                uint64(_tlId),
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
            _tlId = 0U
        }
        if _swapVmo != 0UL {
            let _ = SipAbi.CapRevoke(_swapVmo, 1UL)
            _swapVmo = 0UL
        }
        if _tlVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _tlVmo, TimelineBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_tlVmo, 1UL)
            _tlVmo = 0UL
        }
        if _cmdVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _cmdVmo, CmdBufBase, 0UL, CmdBufBytes)
            let _ = SipAbi.CapRevoke(_cmdVmo, 1UL)
            _cmdVmo = 0UL
        }
        if _compEp != 0UL {
            let _ = SipAbi.CapRevoke(_compEp, 0UL)
            _compEp = 0UL
        }
        if _compRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _compRingVmo, CompRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_compRingVmo, 1UL)
            _compRingVmo = 0UL
        }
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

    /// Resolves Linux libvulkan.so.1 and libwayland-client.so.0 System V AMD64 entry points supplied via AT_BASALT_DLSYM.
    /// @param handle Optional module handle (ignored).
    /// @param namePtr Null-terminated ASCII symbol name pointer.
    /// @returns System V AMD64 callable thunk address, or 0 if not found.
    @UnmanagedCallersOnly(EntryPoint: "PicoLinux_Dlsym")
    public func LinuxDlsym(handle uint64, namePtr uint64) uint64 {
        let _ = handle
        return ResolveSymbol(namePtr, true)
    }

    /// Implements libwayland-client wl_display_connect returning a synthetic display handle bound to UI.COMP.
    /// @param namePtr Optional Wayland display socket name pointer.
    /// @returns Non-zero synthetic wl_display handle.
    @UnmanagedCallersOnly(EntryPoint: "PicoWl_DisplayConnect")
    public func WlDisplayConnect(namePtr uint64) uint64 {
        let _ = namePtr
        return FakeWlDisplay
    }

    /// Implements libwayland-client wl_compositor_create_surface returning a synthetic surface handle bound to UI.COMP.
    /// @param compositor Wayland compositor handle.
    /// @returns Non-zero synthetic wl_surface handle.
    @UnmanagedCallersOnly(EntryPoint: "PicoWl_CompositorCreateSurface")
    public func WlCompositorCreateSurface(compositor uint64) uint64 {
        let _ = compositor
        return FakeWlSurface
    }

    /// Implements Win32 user32.dll CreateWindowExW storing optional explicit window geometry and returning a synthetic HWND.
    /// @param exStyle Extended window style bitmask.
    /// @param className Wide-string class name pointer.
    /// @param windowName Wide-string title pointer.
    /// @param style Window style bitmask.
    /// @param x Requested left X coordinate.
    /// @param y Requested top Y coordinate.
    /// @param width Requested width in pixels.
    /// @param height Requested height in pixels.
    /// @param parent Optional parent HWND.
    /// @param menu Optional menu handle.
    /// @param instance Module instance handle.
    /// @param param Optional creation parameter pointer.
    /// @returns Non-zero synthetic HWND handle.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_CreateWindowExW")
    public func WinCreateWindowExW(
        exStyle uint64,
        className uint64,
        windowName uint64,
        style uint64,
        x uint64,
        y uint64,
        width uint64,
        height uint64,
        parent uint64,
        menu uint64,
        instance uint64,
        param uint64
    ) uint64 {
        let _ = exStyle
        let _ = className
        let _ = windowName
        let _ = style
        let _ = parent
        let _ = menu
        let _ = instance
        let _ = param
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if x < 640UL && y < 480UL {
            _winX = uint32(x)
            _winY = uint32(y)
        }
        if width >= 32UL && width <= 640UL && height >= 32UL && height <= 480UL {
            _winW = uint32(width)
            _winH = uint32(height)
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
        return FakeWinHwnd
    }

    /// Implements Win32 user32.dll DestroyWindow releasing the active UI.COMP window if still open.
    /// @param hwnd Synthetic HWND handle returned by CreateWindowExW.
    /// @returns 1 on success, or 0 on invalid handle.
    @UnmanagedCallersOnly(EntryPoint: "PicoWin_DestroyWindow")
    public func WinDestroyWindow(hwnd uint64) uint64 {
        if hwnd != FakeWinHwnd {
            return 0UL
        }
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if _compWindowId != 0U && _compEp != 0UL {
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                _compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpDestroyWindow,
                0U,
                AllocReqId(),
                uint64(_compWindowId),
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
            _compWindowId = 0U
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
        return 1UL
    }

    /// Implements vkGetInstanceProcAddr returning either System V (Linux) or Win64 (Windows) Vulkan 1.3 function pointers.
    /// @param instance Vulkan instance handle.
    /// @param pName Null-terminated ASCII Vulkan function name pointer.
    /// @returns Resolved function pointer, or 0 if unknown.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_GetInstanceProcAddr")
    public func VkGetInstanceProcAddr(instance uint64, pName uint64) uint64 {
        let _ = instance
        return ResolveSymbol(pName, _guestKind == PicoLauncherProtocol.GuestKindLinuxElf64)
    }

    /// Implements vkCreateInstance validating live GPU.VK session reachability and returning a synthetic VkInstance handle.
    /// @param pCreateInfo Pointer to VkInstanceCreateInfo.
    /// @param pAllocator Optional allocator callbacks pointer.
    /// @param pInstance Receives the synthetic VkInstance handle.
    /// @returns 0 (VK_SUCCESS) on success, or -3 (VK_ERROR_INITIALIZATION_FAILED) on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CreateInstance")
    public func VkCreateInstance(pCreateInfo uint64, pAllocator uint64, pInstance uint64) int32 {
        let _ = pCreateInfo
        let _ = pAllocator
        if pInstance < 0x10000UL || _gpuEp == 0UL {
            return -3
        }
        SipAbi.WriteU64(pInstance, FakeVkInstance)
        return 0
    }

    /// Implements vkEnumeratePhysicalDevices querying GPU.VK adapter presence and reporting 1 physical device.
    /// @param instance Vulkan instance handle.
    /// @param pPhysicalDeviceCount Pointer to in/out device count.
    /// @param pPhysicalDevices Optional output array of VkPhysicalDevice handles.
    /// @returns 0 (VK_SUCCESS) on success, or negative VkResult on error.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_EnumeratePhysicalDevices")
    public func VkEnumeratePhysicalDevices(
        instance uint64,
        pPhysicalDeviceCount uint64,
        pPhysicalDevices uint64
    ) int32 {
        let _ = instance
        if pPhysicalDeviceCount < 0x10000UL || _gpuEp == 0UL {
            return -3
        }
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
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
        )
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
        if st != SipServiceProtocol.RpcOk {
            return -3
        }
        SipAbi.WriteU32(pPhysicalDeviceCount, 1U)
        if pPhysicalDevices >= 0x10000UL {
            SipAbi.WriteU64(pPhysicalDevices, FakeVkPhysDev)
        }
        return 0
    }

    /// Implements vkCreateDevice registering the per-sandbox command buffer and timeline semaphore with GPU.VK.
    /// @param physicalDevice Vulkan physical device handle.
    /// @param pCreateInfo Pointer to VkDeviceCreateInfo.
    /// @param pAllocator Optional allocator callbacks pointer.
    /// @param pDevice Receives the synthetic VkDevice handle.
    /// @returns 0 (VK_SUCCESS) on success, or negative VkResult on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CreateDevice")
    public func VkCreateDevice(physicalDevice uint64, pCreateInfo uint64, pAllocator uint64, pDevice uint64) int32 {
        let _ = physicalDevice
        let _ = pCreateInfo
        let _ = pAllocator
        if pDevice < 0x10000UL || _gpuEp == 0UL {
            return -3
        }
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if !_gpuPrepared {
            if !PrepareGpuSessionLocked() {
                PicoSyncTable.ReleaseSpinLock(0x0CUL)
                return -3
            }
            _gpuPrepared = true
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
        SipAbi.WriteU64(pDevice, FakeVkDevice)
        return 0
    }

    /// Implements VK_KHR_wayland_surface vkCreateWaylandSurfaceKHR binding a Wayland surface to UI.COMP.
    /// @param instance Vulkan instance handle.
    /// @param pCreateInfo Pointer to VkWaylandSurfaceCreateInfoKHR.
    /// @param pAllocator Optional allocator callbacks pointer.
    /// @param pSurface Receives the synthetic VkSurfaceKHR handle.
    /// @returns 0 (VK_SUCCESS) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CreateWaylandSurfaceKHR")
    public func VkCreateWaylandSurfaceKHR(
        instance uint64,
        pCreateInfo uint64,
        pAllocator uint64,
        pSurface uint64
    ) int32 {
        let _ = instance
        let _ = pCreateInfo
        let _ = pAllocator
        if pSurface < 0x10000UL {
            return -3
        }
        SipAbi.WriteU64(pSurface, FakeVkSurface)
        return 0
    }

    /// Implements VK_KHR_win32_surface vkCreateWin32SurfaceKHR binding a Win32 HWND to UI.COMP.
    /// @param instance Vulkan instance handle.
    /// @param pCreateInfo Pointer to VkWin32SurfaceCreateInfoKHR.
    /// @param pAllocator Optional allocator callbacks pointer.
    /// @param pSurface Receives the synthetic VkSurfaceKHR handle.
    /// @returns 0 (VK_SUCCESS) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CreateWin32SurfaceKHR")
    public func VkCreateWin32SurfaceKHR(instance uint64, pCreateInfo uint64, pAllocator uint64, pSurface uint64) int32 {
        let _ = instance
        let _ = pCreateInfo
        let _ = pAllocator
        if pSurface < 0x10000UL {
            return -3
        }
        SipAbi.WriteU64(pSurface, FakeVkSurface)
        return 0
    }

    /// Implements vkCreateSwapchainKHR allocating a shared VMO registered with GPU.VK (RW) and UI.COMP (RO+Grant).
    /// @param device Vulkan logical device handle.
    /// @param pCreateInfo Pointer to VkSwapchainCreateInfoKHR.
    /// @param pAllocator Optional allocator callbacks pointer.
    /// @param pSwapchain Receives the synthetic VkSwapchainKHR handle.
    /// @returns 0 (VK_SUCCESS) on success, or negative VkResult on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CreateSwapchainKHR")
    public func VkCreateSwapchainKHR(device uint64, pCreateInfo uint64, pAllocator uint64, pSwapchain uint64) int32 {
        let _ = device
        let _ = pAllocator
        if pCreateInfo < 0x10000UL || pSwapchain < 0x10000UL || _gpuEp == 0UL || _compEp == 0UL {
            return -3
        }

        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if !_gpuPrepared {
            if !PrepareGpuSessionLocked() {
                PicoSyncTable.ReleaseSpinLock(0x0CUL)
                return -3
            }
            _gpuPrepared = true
        }

        let reqW = SipAbi.ReadU32(pCreateInfo + 0x2CUL)
        let reqH = SipAbi.ReadU32(pCreateInfo + 0x30UL)
        let w = if reqW >= 32U && reqW <= 640U {
            reqW
        } else {
            _winW
        }
        let h = if reqH >= 32U && reqH <= 480U {
            reqH
        } else {
            _winH
        }
        _winW = w
        _winH = h

        let stride = uint64(w) * 4UL
        let byteLen = ((stride * uint64(h)) + 4095UL) & ElfPeGuestLoader.PageMask
        if SipAbi.VmoCreate(byteLen, out _swapVmo) != 0L {
            PicoSyncTable.ReleaseSpinLock(0x0CUL)
            return -1
        }

        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let roGrantRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsGrant | SipAbi.RightsTransfer

        var gpuImgGrant uint64 = 0UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        var ok bool = SipAbi.VmoGrant(_swapVmo, rwRights, out gpuImgGrant) == 0L
        if ok {
            ok = SipServiceProtocol.SendHandleBlocking(_gpuEp, gpuImgGrant)
        }
        if ok {
            ok = SipServiceProtocol.CallSessionBlocking(
                _gpuEp,
                GpuRingBase,
                VulkanCapsuleProtocol.VkOpRegisterImageVmo,
                0U,
                AllocReqId(),
                (uint64(h) << 32) | uint64(w),
                (uint64(VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm) << 32) | stride,
                byteLen,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
            _gpuImageId = uint32(r0 & 0xFFFFFFFFUL)
        }

        if ok {
            ok = SipServiceProtocol.CallSessionBlocking(
                _compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpCreateWindow,
                0U,
                AllocReqId(),
                (uint64(_winY) << 32) | uint64(_winX),
                (uint64(h) << 32) | uint64(w),
                uint64(_winZOrder),
                0UL,
                _title0,
                _title1,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
            _compWindowId = uint32(r0 & 0xFFFFFFFFUL)
        }

        var compGrant uint64 = 0UL
        if ok {
            ok = SipAbi.VmoGrant(_swapVmo, roGrantRights, out compGrant) == 0L
        }
        if ok {
            ok = SipServiceProtocol.SendHandleBlocking(_compEp, compGrant)
        }
        if ok {
            ok = SipServiceProtocol.CallSessionBlocking(
                _compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpAttachSwapchainVmo,
                0U,
                AllocReqId(),
                uint64(_compWindowId),
                stride,
                byteLen,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
        }

        PicoSyncTable.ReleaseSpinLock(0x0CUL)
        if !ok || _gpuImageId == 0U || _compWindowId == 0U {
            return -3
        }
        SipAbi.WriteU64(pSwapchain, FakeVkSwapchain)
        return 0
    }

    /// Implements vkGetSwapchainImagesKHR returning the registered GPU.VK image identifier as image 0.
    /// @param device Vulkan logical device handle.
    /// @param swapchain Vulkan swapchain handle.
    /// @param pSwapchainImageCount Pointer to in/out image count.
    /// @param pSwapchainImages Optional output array of VkImage handles.
    /// @returns 0 (VK_SUCCESS) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_GetSwapchainImagesKHR")
    public func VkGetSwapchainImagesKHR(
        device uint64,
        swapchain uint64,
        pSwapchainImageCount uint64,
        pSwapchainImages uint64
    ) int32 {
        let _ = device
        let _ = swapchain
        if pSwapchainImageCount < 0x10000UL || _gpuImageId == 0U {
            return -3
        }
        SipAbi.WriteU32(pSwapchainImageCount, 1U)
        if pSwapchainImages >= 0x10000UL {
            SipAbi.WriteU64(pSwapchainImages, uint64(_gpuImageId))
        }
        return 0
    }

    /// Implements vkAllocateCommandBuffers returning the per-sandbox Vulkan command buffer handle.
    /// @param device Vulkan logical device handle.
    /// @param pAllocateInfo Pointer to VkCommandBufferAllocateInfo.
    /// @param pCommandBuffers Output pointer receiving the VkCommandBuffer handle.
    /// @returns 0 (VK_SUCCESS) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_AllocateCommandBuffers")
    public func VkAllocateCommandBuffers(device uint64, pAllocateInfo uint64, pCommandBuffers uint64) int32 {
        let _ = device
        let _ = pAllocateInfo
        if pCommandBuffers < 0x10000UL {
            return -3
        }
        SipAbi.WriteU64(pCommandBuffers, FakeVkCmdBuf)
        return 0
    }

    /// Implements vkBeginCommandBuffer resetting the command stream cursor inside CmdBufBase.
    /// @param commandBuffer Vulkan command buffer handle.
    /// @param pBeginInfo Pointer to VkCommandBufferBeginInfo.
    /// @returns 0 (VK_SUCCESS).
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_BeginCommandBuffer")
    public func VkBeginCommandBuffer(commandBuffer uint64, pBeginInfo uint64) int32 {
        let _ = commandBuffer
        let _ = pBeginInfo
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        _cmdCursor = 0UL
        _boundVbAddr = 0UL
        _boundVbOffset = 0UL
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
        return 0
    }

    /// Implements Vulkan 1.3 dynamic rendering vkCmdBeginRendering encoding a VkCmdBeginRendering packet into CmdBufBase.
    /// @param commandBuffer Vulkan command buffer handle.
    /// @param pRenderingInfo Pointer to VkRenderingInfo containing color attachment loadOp and clear color.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CmdBeginRendering")
    public func VkCmdBeginRendering(commandBuffer uint64, pRenderingInfo uint64) void {
        let _ = commandBuffer
        if pRenderingInfo < 0x10000UL {
            return
        }
        var targetImg = _gpuImageId
        var loadOp uint32 = 1U
        var clearBgra uint32 = 0xFF000000U
        let colorCount = SipAbi.ReadU32(pRenderingInfo + 0x2CUL)
        let colorPtr = SipAbi.ReadU64(pRenderingInfo + 0x30UL)
        if colorCount > 0U && colorPtr >= 0x10000UL {
            let viewImg = SipAbi.ReadU64(colorPtr + 0x10UL)
            if viewImg != 0UL {
                targetImg = uint32(viewImg & 0xFFFFFFFFUL)
            }
            loadOp = SipAbi.ReadU32(colorPtr + 0x2CUL)
            clearBgra = SipAbi.ReadU32(colorPtr + 0x34UL)
        }
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if _cmdCursor + 24UL <= CmdBufBytes {
            _cmdCursor = VulkanCapsuleProtocol.WriteCmdBeginRendering(
                CmdBufBase,
                _cmdCursor,
                targetImg,
                loadOp,
                clearBgra
            )
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Implements vkCmdClearAttachments encoding one VkCmdClearColorRect packet per clear rectangle.
    /// @param commandBuffer Vulkan command buffer handle.
    /// @param attachmentCount Number of VkClearAttachment records.
    /// @param pAttachments Pointer to VkClearAttachment array (BGRA clear color at +0x08).
    /// @param rectCount Number of VkClearRect records.
    /// @param pRects Pointer to VkClearRect array.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CmdClearAttachments")
    public func VkCmdClearAttachments(
        commandBuffer uint64,
        attachmentCount uint32,
        pAttachments uint64,
        rectCount uint32,
        pRects uint64
    ) void {
        let _ = commandBuffer
        if attachmentCount == 0U || rectCount == 0U || pAttachments < 0x10000UL || pRects < 0x10000UL {
            return
        }
        let colorBgra = SipAbi.ReadU32(pAttachments + 0x08UL)
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        var i uint32 = 0U
        while i < rectCount && _cmdCursor + 32UL <= CmdBufBytes {
            let r = pRects + (uint64(i) * 24UL)
            let x = SipAbi.ReadU32(r + 0x00UL)
            let y = SipAbi.ReadU32(r + 0x04UL)
            let w = SipAbi.ReadU32(r + 0x08UL)
            let h = SipAbi.ReadU32(r + 0x0CUL)
            _cmdCursor = VulkanCapsuleProtocol.WriteCmdClearColorRect(CmdBufBase, _cmdCursor, x, y, w, h, colorBgra)
            i = i + 1U
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Implements vkCmdDispatch encoding a deterministic GPU compute XOR tile packet into CmdBufBase.
    /// @param commandBuffer Vulkan command buffer handle.
    /// @param groupCountX Packed ((x << 16) | width) compute tile horizontal geometry.
    /// @param groupCountY Packed ((y << 16) | height) compute tile vertical geometry.
    /// @param groupCountZ Deterministic 32-bit compute XOR seed bias.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CmdDispatch")
    public func VkCmdDispatch(commandBuffer uint64, groupCountX uint32, groupCountY uint32, groupCountZ uint32) void {
        let _ = commandBuffer
        let x = groupCountX >> 16
        let w = groupCountX & 0xFFFFU
        let y = groupCountY >> 16
        let h = groupCountY & 0xFFFFU
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if _cmdCursor + 32UL <= CmdBufBytes {
            _cmdCursor = VulkanCapsuleProtocol.WriteCmdComputeXorPattern(
                CmdBufBase,
                _cmdCursor,
                x,
                y,
                w,
                h,
                groupCountZ
            )
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Implements vkCmdPipelineBarrier encoding a VkCmdPipelineBarrier synchronization packet into CmdBufBase.
    /// @param commandBuffer Vulkan command buffer handle.
    /// @param srcStageMask Source pipeline stage mask.
    /// @param dstStageMask Destination pipeline stage mask.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CmdPipelineBarrier")
    public func VkCmdPipelineBarrier(commandBuffer uint64, srcStageMask uint32, dstStageMask uint32) void {
        let _ = commandBuffer
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if _cmdCursor + 16UL <= CmdBufBytes {
            _cmdCursor = VulkanCapsuleProtocol.WriteCmdPipelineBarrier(
                CmdBufBase,
                _cmdCursor,
                srcStageMask,
                dstStageMask
            )
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Implements vkCmdBindVertexBuffers storing the guest vertex buffer pointer and byte offset for subsequent vkCmdDraw calls.
    /// @param commandBuffer Vulkan command buffer handle.
    /// @param firstBinding First vertex binding slot index.
    /// @param bindingCount Number of vertex buffer bindings.
    /// @param pBuffers Pointer to array of guest vertex buffer base addresses.
    /// @param pOffsets Pointer to array of byte offsets.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CmdBindVertexBuffers")
    public func VkCmdBindVertexBuffers(
        commandBuffer uint64,
        firstBinding uint32,
        bindingCount uint32,
        pBuffers uint64,
        pOffsets uint64
    ) void {
        let _ = commandBuffer
        let _ = firstBinding
        if bindingCount == 0U || pBuffers < 0x10000UL {
            return
        }
        let vb = SipAbi.ReadU64(pBuffers)
        let off = if pOffsets >= 0x10000UL {
            SipAbi.ReadU64(pOffsets)
        } else {
            0UL
        }
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        _boundVbAddr = vb
        _boundVbOffset = off
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Implements vkCmdDraw reading 3-vertex gradient triangles (int32 x, int32 y, uint32 bgra) from the bound vertex buffer.
    /// @param commandBuffer Vulkan command buffer handle.
    /// @param vertexCount Number of vertices to rasterize (groups of 3).
    /// @param instanceCount Instance count (ignored beyond 1).
    /// @param firstVertex Starting vertex index.
    /// @param firstInstance Starting instance index.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CmdDraw")
    public func VkCmdDraw(
        commandBuffer uint64,
        vertexCount uint32,
        instanceCount uint32,
        firstVertex uint32,
        firstInstance uint32
    ) void {
        let _ = commandBuffer
        let _ = instanceCount
        let _ = firstInstance
        if vertexCount < 3U {
            return
        }
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if _boundVbAddr >= 0x10000UL {
            var v uint32 = firstVertex
            let endV = firstVertex + vertexCount
            while (v + 3U) <= endV && (_cmdCursor + 48UL) <= CmdBufBytes {
                let b0 = _boundVbAddr + _boundVbOffset + (uint64(v) * 12UL)
                let b1 = b0 + 12UL
                let b2 = b0 + 24UL
                let x0 = int32(SipAbi.ReadU32(b0 + 0x00UL))
                let y0 = int32(SipAbi.ReadU32(b0 + 0x04UL))
                let c0 = SipAbi.ReadU32(b0 + 0x08UL)
                let x1 = int32(SipAbi.ReadU32(b1 + 0x00UL))
                let y1 = int32(SipAbi.ReadU32(b1 + 0x04UL))
                let c1 = SipAbi.ReadU32(b1 + 0x08UL)
                let x2 = int32(SipAbi.ReadU32(b2 + 0x00UL))
                let y2 = int32(SipAbi.ReadU32(b2 + 0x04UL))
                let c2 = SipAbi.ReadU32(b2 + 0x08UL)
                _cmdCursor = VulkanCapsuleProtocol.WriteCmdDrawGradientTriangle(
                    CmdBufBase,
                    _cmdCursor,
                    x0,
                    y0,
                    c0,
                    x1,
                    y1,
                    c1,
                    x2,
                    y2,
                    c2
                )
                v = v + 3U
            }
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Implements vkCmdEndRendering encoding a VkCmdEndRendering packet into CmdBufBase.
    /// @param commandBuffer Vulkan command buffer handle.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_CmdEndRendering")
    public func VkCmdEndRendering(commandBuffer uint64) void {
        let _ = commandBuffer
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if _cmdCursor + 16UL <= CmdBufBytes {
            _cmdCursor = VulkanCapsuleProtocol.WriteCmdEndRendering(CmdBufBase, _cmdCursor, 0U)
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Implements vkEndCommandBuffer flushing recorded Vulkan packets to memory visibility before submission.
    /// @param commandBuffer Vulkan command buffer handle.
    /// @returns 0 (VK_SUCCESS).
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_EndCommandBuffer")
    public func VkEndCommandBuffer(commandBuffer uint64) int32 {
        let _ = commandBuffer
        SipAbi.MemoryFence()
        return 0
    }

    /// Implements vkQueueSubmit forwarding the recorded command buffer stream to GPU.VK with timeline semaphore synchronization.
    /// @param queue Vulkan queue handle.
    /// @param submitCount Number of submit batches.
    /// @param pSubmits Pointer to VkSubmitInfo array.
    /// @param fence Optional fence handle.
    /// @returns 0 (VK_SUCCESS) on success, or negative VkResult on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_QueueSubmit")
    public func VkQueueSubmit(queue uint64, submitCount uint32, pSubmits uint64, fence uint64) int32 {
        let _ = queue
        let _ = submitCount
        let _ = pSubmits
        let _ = fence
        if _gpuEp == 0UL || _tlId == 0U {
            return -3
        }
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        let bytes = _cmdCursor
        let waitVal = _tlValue
        let sigVal = _tlValue + 1UL
        let waitSig = (uint64(_tlId) << 32) | uint64(_tlId)
        SipAbi.MemoryFence()

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpSubmitCommandBuffer,
            0U,
            AllocReqId(),
            bytes << 32,
            waitSig,
            waitVal,
            sigVal,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        SipAbi.MemoryFence()
        let curTl = SipAbi.ReadU64(TimelineBase)
        if st == SipServiceProtocol.RpcOk && curTl >= sigVal {
            _tlValue = sigVal
            PicoSyncTable.ReleaseSpinLock(0x0CUL)
            return 0
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
        return -4
    }

    /// Implements vkQueuePresentKHR presenting the swapchain window through UI.COMP with GOP scanout mirroring.
    /// @param queue Vulkan queue handle.
    /// @param pPresentInfo Pointer to VkPresentInfoKHR.
    /// @returns 0 (VK_SUCCESS) on success, or negative VkResult on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoVk_QueuePresentKHR")
    public func VkQueuePresentKHR(queue uint64, pPresentInfo uint64) int32 {
        let _ = queue
        let _ = pPresentInfo
        if _compEp == 0UL || _compWindowId == 0U {
            return -3
        }
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpPresentWindow,
            VulkanCapsuleProtocol.PresentFlagMirrorGop,
            AllocReqId(),
            uint64(_compWindowId),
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
        if st == SipServiceProtocol.RpcOk {
            PresentedFrames = PresentedFrames + 1UL
            PicoSyncTable.ReleaseSpinLock(0x0CUL)
            return 0
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
        return -4
    }

    /// Registers the per-sandbox command buffer VMO and timeline semaphore VMO with GPU.VK while holding lock 0x0C.
    /// @returns True when both GPU.VK registrations succeeded.
    private func PrepareGpuSessionLocked() bool {
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer

        var cmdGrant uint64 = 0UL
        var tlGrant uint64 = 0UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        var ok bool = SipAbi.VmoGrant(_cmdVmo, roRights, out cmdGrant) == 0L
        if ok {
            ok = SipServiceProtocol.SendHandleBlocking(_gpuEp, cmdGrant)
        }
        if ok {
            ok = SipServiceProtocol.CallSessionBlocking(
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
            ) == SipServiceProtocol.RpcOk
        }
        if ok {
            ok = SipAbi.VmoGrant(_tlVmo, rwRights, out tlGrant) == 0L
        }
        if ok {
            ok = SipServiceProtocol.SendHandleBlocking(_gpuEp, tlGrant)
        }
        if ok {
            ok = SipServiceProtocol.CallSessionBlocking(
                _gpuEp,
                GpuRingBase,
                VulkanCapsuleProtocol.VkOpCreateTimelineSemaphore,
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
            ) == SipServiceProtocol.RpcOk
            _tlId = uint32(r0 & 0xFFFFFFFFUL)
        }
        return ok && _tlId != 0U
    }

    /// Queries physical adapter PCI vendor and device IDs plus backend kind from GPU.VK for DXGI adapter enumeration.
    /// @param outVendorAndDevice Receives packed ((deviceId << 16) | vendorId).
    /// @param outBackend Receives active GPU backend kind.
    /// @returns True when GPU.VK responded cleanly.
    public func QueryAdapterDesc(out outVendorAndDevice uint64, out outBackend uint64) bool {
        outVendorAndDevice = 0UL
        outBackend = 0UL
        if _gpuEp == 0UL {
            return false
        }
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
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
        )
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
        if st != SipServiceProtocol.RpcOk {
            return false
        }
        outVendorAndDevice = r0
        outBackend = r1 & 0xFFFFFFFFUL
        return true
    }

    /// Prepares the GPU.VK session, allocates the shared swapchain VMO, and creates the UI.COMP window for DirectX 12 swapchain creation.
    /// @param reqW Requested swapchain width in pixels (0 uses launcher default).
    /// @param reqH Requested swapchain height in pixels (0 uses launcher default).
    /// @param outImageId Receives the registered GPU.VK image identifier.
    /// @returns True when device and swapchain initialization succeeded.
    public func PrepareDx12Swapchain(reqW uint32, reqH uint32, out outImageId uint32) bool {
        outImageId = 0U
        if _gpuEp == 0UL || _compEp == 0UL {
            return false
        }
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if !_gpuPrepared {
            if !PrepareGpuSessionLocked() {
                PicoSyncTable.ReleaseSpinLock(0x0CUL)
                return false
            }
            _gpuPrepared = true
        }
        let w = if reqW >= 32U && reqW <= 640U {
            reqW
        } else {
            _winW
        }
        let h = if reqH >= 32U && reqH <= 480U {
            reqH
        } else {
            _winH
        }
        _winW = w
        _winH = h

        if _gpuImageId != 0U && _compWindowId != 0U {
            outImageId = _gpuImageId
            PicoSyncTable.ReleaseSpinLock(0x0CUL)
            return true
        }

        let stride = uint64(w) * 4UL
        let byteLen = ((stride * uint64(h)) + 4095UL) & ElfPeGuestLoader.PageMask
        if SipAbi.VmoCreate(byteLen, out _swapVmo) != 0L {
            PicoSyncTable.ReleaseSpinLock(0x0CUL)
            return false
        }
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let roGrantRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsGrant | SipAbi.RightsTransfer
        var gpuImgGrant uint64 = 0UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        var ok bool = SipAbi.VmoGrant(_swapVmo, rwRights, out gpuImgGrant) == 0L
        if ok {
            ok = SipServiceProtocol.SendHandleBlocking(_gpuEp, gpuImgGrant)
        }
        if ok {
            ok = SipServiceProtocol.CallSessionBlocking(
                _gpuEp,
                GpuRingBase,
                VulkanCapsuleProtocol.VkOpRegisterImageVmo,
                0U,
                AllocReqId(),
                (uint64(h) << 32) | uint64(w),
                (uint64(VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm) << 32) | stride,
                byteLen,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
            _gpuImageId = uint32(r0 & 0xFFFFFFFFUL)
        }
        if ok {
            ok = SipServiceProtocol.CallSessionBlocking(
                _compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpCreateWindow,
                0U,
                AllocReqId(),
                (uint64(_winY) << 32) | uint64(_winX),
                (uint64(h) << 32) | uint64(w),
                uint64(_winZOrder),
                0UL,
                _title0,
                _title1,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
            _compWindowId = uint32(r0 & 0xFFFFFFFFUL)
        }
        var compGrant uint64 = 0UL
        if ok {
            ok = SipAbi.VmoGrant(_swapVmo, roGrantRights, out compGrant) == 0L
        }
        if ok {
            ok = SipServiceProtocol.SendHandleBlocking(_compEp, compGrant)
        }
        if ok {
            ok = SipServiceProtocol.CallSessionBlocking(
                _compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpAttachSwapchainVmo,
                0U,
                AllocReqId(),
                uint64(_compWindowId),
                stride,
                byteLen,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
        }
        outImageId = _gpuImageId
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
        return ok && _gpuImageId != 0U && _compWindowId != 0U
    }

    /// Resets the shared GPU.VK command stream and begins a render pass targeting the active swapchain image.
    /// @param clearOnLoad Non-zero to clear on pass begin, or 0 to preserve existing pixels.
    /// @param clearBgra 32-bit B8G8R8A8 clear color when <paramref name="clearOnLoad"/> is non-zero.
    public func Dx12ResetAndBeginPass(clearOnLoad uint32, clearBgra uint32) void {
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        _cmdCursor = 0UL
        _boundVbAddr = 0UL
        _boundVbOffset = 0UL
        if _gpuImageId != 0U && _cmdCursor + 24UL <= CmdBufBytes {
            _cmdCursor = VulkanCapsuleProtocol.WriteCmdBeginRendering(
                CmdBufBase,
                _cmdCursor,
                _gpuImageId,
                clearOnLoad,
                clearBgra
            )
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Appends a clipped solid color clear rectangle packet into the active GPU.VK command stream.
    /// @param x Left X coordinate.
    /// @param y Top Y coordinate.
    /// @param w Rectangle width in pixels.
    /// @param h Rectangle height in pixels.
    /// @param colorBgra 32-bit B8G8R8A8 fill color.
    public func Dx12RecordClearRect(x uint32, y uint32, w uint32, h uint32, colorBgra uint32) void {
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if _cmdCursor + 32UL <= CmdBufBytes {
            _cmdCursor = VulkanCapsuleProtocol.WriteCmdClearColorRect(CmdBufBase, _cmdCursor, x, y, w, h, colorBgra)
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Appends a deterministic compute XOR tile packet into the active GPU.VK command stream.
    /// @param x Tile left X coordinate.
    /// @param y Tile top Y coordinate.
    /// @param w Tile width in pixels.
    /// @param h Tile height in pixels.
    /// @param seed Deterministic 32-bit XOR seed mask.
    public func Dx12RecordComputeXor(x uint32, y uint32, w uint32, h uint32, seed uint32) void {
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if _cmdCursor + 32UL <= CmdBufBytes {
            _cmdCursor = VulkanCapsuleProtocol.WriteCmdComputeXorPattern(CmdBufBase, _cmdCursor, x, y, w, h, seed)
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Appends gradient triangle rasterization packets from <paramref name="vbAddr"/> into the active GPU.VK command stream.
    /// @param vbAddr Readable guest vertex buffer base address (12 bytes per vertex: int32 x, int32 y, uint32 bgra).
    /// @param vertexCount Number of vertices in groups of 3.
    /// @param startVertex First vertex index.
    public func Dx12RecordDrawTriangles(vbAddr uint64, vertexCount uint32, startVertex uint32) void {
        if vbAddr < 0x10000UL || vertexCount < 3U {
            return
        }
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        var v = startVertex
        let endV = startVertex + vertexCount
        while (v + 3U) <= endV && (_cmdCursor + 48UL) <= CmdBufBytes {
            let b0 = vbAddr + (uint64(v) * 12UL)
            let b1 = b0 + 12UL
            let b2 = b0 + 24UL
            _cmdCursor = VulkanCapsuleProtocol.WriteCmdDrawGradientTriangle(
                CmdBufBase,
                _cmdCursor,
                int32(SipAbi.ReadU32(b0 + 0UL)),
                int32(SipAbi.ReadU32(b0 + 4UL)),
                SipAbi.ReadU32(b0 + 8UL),
                int32(SipAbi.ReadU32(b1 + 0UL)),
                int32(SipAbi.ReadU32(b1 + 4UL)),
                SipAbi.ReadU32(b1 + 8UL),
                int32(SipAbi.ReadU32(b2 + 0UL)),
                int32(SipAbi.ReadU32(b2 + 4UL)),
                SipAbi.ReadU32(b2 + 8UL)
            )
            v = v + 3U
        }
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Ends the active GPU.VK render pass and flushes command buffer writes for ExecuteCommandLists.
    public func Dx12EndAndClosePass() void {
        PicoSyncTable.AcquireSpinLock(0x0CUL)
        if _cmdCursor + 16UL <= CmdBufBytes {
            _cmdCursor = VulkanCapsuleProtocol.WriteCmdEndRendering(CmdBufBase, _cmdCursor, 0U)
        }
        SipAbi.MemoryFence()
        PicoSyncTable.ReleaseSpinLock(0x0CUL)
    }

    /// Returns the active window width and height configured on the Vulkan/DX12 swapchain.
    /// @param outW Receives active window width in pixels.
    /// @param outH Receives active window height in pixels.
    public func GetWindowDims(out outW uint32, out outH uint32) void {
        outW = _winW
        outH = _winH
    }

    /// Returns the latest completed GPU.VK timeline semaphore value.
    /// @returns Monotonic 64-bit completed timeline value.
    public func GetCompletedTimelineValue() uint64 -> _tlValue

    /// Resolves a Vulkan or Wayland symbol name to either a System V thunk (Linux) or Win64 export (Windows).
    /// @param namePtr Null-terminated ASCII symbol name pointer.
    /// @param sysvAbi True to return System V AMD64 thunk pointers, false for Win64 x64 pointers.
    /// @returns Callable function address, or 0 if not found.
    private func ResolveSymbol(namePtr uint64, sysvAbi bool) uint64 {
        if namePtr < 0x10000UL {
            return 0UL
        }
        let fnTable = if sysvAbi {
            GetSysvVulkanTableAddr()
        } else {
            Win64ModuleProjector.GetWinExportTableAddr() + (51UL * 8UL)
        }
        let nameTable = GetSysvVulkanNameTableAddr()
        let count uint64 = if sysvAbi {
            22UL
        } else {
            20UL
        }
        var i uint64 = 0UL
        while i < count {
            let expectedPtr = SipAbi.ReadU64(nameTable + (i * 8UL))
            if Win64ModuleProjector.CompareGuestAscii(namePtr, expectedPtr) {
                return SipAbi.ReadU64(fnTable + (i * 8UL))
            }
            i = i + 1UL
        }
        return 0UL
    }

    /// Allocates the next monotonic RPC correlation identifier while holding lock 0x0C.
    /// @returns Unique non-zero request identifier.
    private func AllocReqId() uint64 {
        let id = _nextReqId
        _nextReqId = _nextReqId + 1UL
        return id
    }
}
