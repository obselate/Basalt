package Basalt.Sip.PicoHost

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 DirectX 12 (d3d12.dll and dxgi.dll) Microsoft x64 COM bridge projecting IDXGIFactory4, IDXGIAdapter1, IDXGISwapChain3, ID3D12Device, ID3D12CommandQueue, ID3D12GraphicsCommandList, ID3D12Resource, and ID3D12Fence onto GPU.VK and UI.COMP.
public shared class Win64Dx12Bridge {
    /// Guest read-only virtual mapping base for the 4 KB COM vtable stub page (64 slots x 64 bytes).
    public const ComObjGuestBase uint64 = 0x0000006FFF080000UL

    /// Host read-write alias virtual base for the 4 KB COM vtable stub page.
    private const ComObjHostBase uint64 = 0x0000007002120000UL

    /// Byte length of the COM vtable stub page (4 KB).
    private const ComObjVmoBytes uint64 = 4096UL

    /// Guest read-write virtual mapping base for the 256 KB upload-heap buffer VMO.
    public const UploadVmoBase uint64 = 0x0000006FFF090000UL

    /// Total byte length of the upload-heap buffer VMO (256 KB).
    private const UploadVmoBytes uint64 = 262144UL

    /// Allocation block size inside the upload-heap buffer VMO (4 KB).
    private const UploadBlockBytes uint64 = 4096UL

    /// Total number of 4 KB allocation blocks inside the upload-heap buffer VMO.
    private const MaxUploadBlocks int32 = 64

    /// Maximum concurrent live COM object instances tracked in host-private metadata arrays.
    private const MaxComObjects int32 = 64

    /// Maximum concurrent parked ID3D12Fence::SetEventOnCompletion waiters.
    private const MaxFenceWaiters int32 = 16

    /// Vtable table index for IDXGIFactory4 inside PicoDx12VtableTable.
    private const VtFactory4 uint64 = 0UL

    /// Vtable table index for IDXGIAdapter1 inside PicoDx12VtableTable.
    private const VtAdapter1 uint64 = 1UL

    /// Vtable table index for IDXGISwapChain3 inside PicoDx12VtableTable.
    private const VtSwapChain3 uint64 = 2UL

    /// Vtable table index for ID3D12Device inside PicoDx12VtableTable.
    private const VtDevice uint64 = 3UL

    /// Vtable table index for ID3D12CommandQueue inside PicoDx12VtableTable.
    private const VtCommandQueue uint64 = 4UL

    /// Vtable table index for ID3D12CommandAllocator inside PicoDx12VtableTable.
    private const VtCommandAllocator uint64 = 5UL

    /// Vtable table index for ID3D12GraphicsCommandList inside PicoDx12VtableTable.
    private const VtCommandList uint64 = 6UL

    /// Vtable table index for ID3D12Resource inside PicoDx12VtableTable.
    private const VtResource uint64 = 7UL

    /// Vtable table index for ID3D12Fence inside PicoDx12VtableTable.
    private const VtFence uint64 = 8UL

    /// Vtable table index for ID3D12DescriptorHeap inside PicoDx12VtableTable.
    private const VtDescriptorHeap uint64 = 9UL

    /// Root VMO handle backing the read-only guest COM stub page and read-write host alias.
    private var _comObjVmo uint64 = 0UL

    /// Root VMO handle backing committed upload-heap vertex and resource buffers.
    private var _uploadVmo uint64 = 0UL

    /// Host-private active flags for COM object slots (0=free, 1=live).
    private var _objActive[]uint32 = [64]uint32{}

    /// Host-private reference counts for live COM objects.
    private var _objRefCount[]uint32 = [64]uint32{}

    /// Host-private vtable indices identifying the interface type of each COM slot.
    private var _objVtIdx[]uint32 = [64]uint32{}

    /// Host-private primary 64-bit metadata payload per COM slot.
    private var _objData0[]uint64 = [64]uint64{}

    /// Host-private secondary 64-bit metadata payload per COM slot.
    private var _objData1[]uint64 = [64]uint64{}

    /// Host-private starting 4 KB upload block index owned by each COM slot.
    private var _objUploadStart[]int32 = [64]int32{}

    /// Host-private contiguous 4 KB upload block count owned by each COM slot (0 if none).
    private var _objUploadBlocks[]int32 = [64]int32{}

    /// Host-private occupancy bitmap for the 64 x 4 KB upload-heap allocation blocks.
    private var _uploadBlockUsed[]uint32 = [64]uint32{}

    /// Host-private active flags for pending SetEventOnCompletion fence waiters.
    private var _waitActive[]uint32 = [16]uint32{}

    /// Host-private COM slot indices for pending fence waiters.
    private var _waitFenceSlot[]int32 = [16]int32{}

    /// Host-private target fence completion values for pending waiters.
    private var _waitTargetVal[]uint64 = [16]uint64{}

    /// Host-private synthetic Win32 event handles signaled when fence waiters complete.
    private var _waitEventHandle[]uint64 = [16]uint64{}

    /// True once the active command list has begun a GPU.VK render pass.
    private var _passOpen bool = false

    /// Bound D3D12 vertex buffer GPU/CPU virtual address set by IASetVertexBuffers.
    private var _boundVbAddr uint64 = 0UL

    /// Latest signaled D3D12 fence value persisted across Queue::Signal and Fence::GetCompletedValue.
    private var _fenceValue uint64 = 0UL

    /// Returns the address of PicoDx12VtableTable in .rdata containing all 10 slot-accurate COM vtable pointers.
    /// @returns Virtual base address of PicoDx12VtableTable.
    @DllImport("sip_abi", EntryPoint: "PicoGetDx12VtableTableAddr")
    public func GetDx12VtableTableAddr() uint64;

    /// Resets DirectX 12 host-private bridge state cleanly before a Win64 guest runs.
    public func Reset() void {
        PicoSyncTable.AcquireSpinLock(0x18UL)
        ResetLocked()
        PicoSyncTable.ReleaseSpinLock(0x18UL)
    }

    /// Unmaps and revokes the COM stub page and upload-heap VMOs during sandbox shutdown.
    public func Shutdown() void {
        PicoSyncTable.AcquireSpinLock(0x18UL)
        if _comObjVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _comObjVmo, ComObjGuestBase, 0UL, ComObjVmoBytes)
            let _ = SipAbi.VmoUnmap(0UL, _comObjVmo, ComObjHostBase, 0UL, ComObjVmoBytes)
            let _ = SipAbi.CapRevoke(_comObjVmo, 1UL)
            _comObjVmo = 0UL
        }
        if _uploadVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _uploadVmo, UploadVmoBase, 0UL, UploadVmoBytes)
            let _ = SipAbi.CapRevoke(_uploadVmo, 1UL)
            _uploadVmo = 0UL
        }
        ResetLocked()
        PicoSyncTable.ReleaseSpinLock(0x18UL)
    }

    /// Implements dxgi.dll CreateDXGIFactory1 allocating an IDXGIFactory4 COM object.
    /// @param riid Requested interface GUID pointer.
    /// @param ppFactory Output pointer receiving the IDXGIFactory4 interface pointer.
    /// @returns 0 (S_OK) on success, or 0x80070057 (E_INVALIDARG) on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgi_CreateDXGIFactory1")
    public func DxgiCreateFactory1(riid uint64, ppFactory uint64) uint32 -> DxgiCreateFactory2(0U, riid, ppFactory)

    /// Implements dxgi.dll CreateDXGIFactory2 allocating an IDXGIFactory4 COM object backed by GPU.VK.
    /// @param flags Factory creation flags.
    /// @param riid Requested interface GUID pointer.
    /// @param ppFactory Output pointer receiving the IDXGIFactory4 interface pointer.
    /// @returns 0 (S_OK) on success, or negative HRESULT on failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgi_CreateDXGIFactory2")
    public func DxgiCreateFactory2(flags uint32, riid uint64, ppFactory uint64) uint32 {
        let _ = flags
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppFactory, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        if !EnsureVmosLocked() {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x8007000EU
        }
        let obj = AllocComObjectLocked(VtFactory4, 0UL, 0UL, 0, 0)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppFactory, obj)
        return 0U
    }

    /// Implements d3d12.dll D3D12CreateDevice creating an ID3D12Device COM object wired to GPU.VK.
    /// @param pAdapter Optional IDXGIAdapter pointer.
    /// @param minFeatureLevel Requested D3D_FEATURE_LEVEL.
    /// @param riid Requested interface GUID pointer.
    /// @param ppDevice Output pointer receiving the ID3D12Device interface pointer.
    /// @returns 0 (S_OK) on success, or HRESULT error.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12_CreateDevice")
    public func D3d12CreateDevice(pAdapter uint64, minFeatureLevel uint32, riid uint64, ppDevice uint64) uint32 {
        let _ = pAdapter
        let _ = minFeatureLevel
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppDevice, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        if !EnsureVmosLocked() {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x8007000EU
        }
        let obj = AllocComObjectLocked(VtDevice, 0UL, 0UL, 0, 0)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppDevice, obj)
        return 0U
    }

    /// Implements d3d12.dll D3D12GetDebugInterface returning E_NOINTERFACE in lean Ring-3 release mode.
    /// @param riid Requested debug interface GUID pointer.
    /// @param ppvDebug Output pointer cleared to null.
    /// @returns 0x80004002 (E_NOINTERFACE).
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12_GetDebugInterface")
    public func D3d12GetDebugInterface(riid uint64, ppvDebug uint64) uint32 {
        let _ = riid
        if PicoVmSpace.IsValidGuestBuffer(ppvDebug, 8UL) {
            SipAbi.WriteU64(ppvDebug, 0UL)
        }
        return 0x80004002U
    }

    /// Implements IUnknown::QueryInterface returning the same COM interface pointer with incremented reference count.
    /// @param selfPtr COM object instance pointer.
    /// @param riid Requested IID pointer.
    /// @param ppvObject Output pointer receiving <paramref name="selfPtr"/>.
    /// @returns 0 (S_OK) on valid pointers, or 0x80004003 (E_POINTER).
    @UnmanagedCallersOnly(EntryPoint: "PicoDx12_QueryInterface")
    public func ComQueryInterface(selfPtr uint64, riid uint64, ppvObject uint64) uint32 {
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppvObject, 8UL) {
            return 0x80004003U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80004003U
        }
        _objRefCount[slot] = _objRefCount[slot] + 1U
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        SipAbi.WriteU64(ppvObject, selfPtr)
        return 0U
    }

    /// Implements IUnknown::AddRef incrementing the host-private COM object reference counter.
    /// @param selfPtr COM object instance pointer.
    /// @returns Updated reference count, or 0 if invalid.
    @UnmanagedCallersOnly(EntryPoint: "PicoDx12_AddRef")
    public func ComAddRef(selfPtr uint64) uint32 {
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0U
        }
        let next = _objRefCount[slot] + 1U
        _objRefCount[slot] = next
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        return next
    }

    /// Implements IUnknown::Release decrementing the host-private COM reference counter and reclaiming slots, upload blocks, and fence waiters at zero.
    /// @param selfPtr COM object instance pointer.
    /// @returns Updated reference count.
    @UnmanagedCallersOnly(EntryPoint: "PicoDx12_Release")
    public func ComRelease(selfPtr uint64) uint32 {
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0U
        }
        let cur = _objRefCount[slot]
        if cur > 1U {
            let next = cur - 1U
            _objRefCount[slot] = next
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return next
        }
        ReleaseComSlotLocked(slot)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        return 0U
    }

    /// Generic S_OK COM stub for optional metadata and state methods.
    /// @param selfPtr COM object instance pointer.
    /// @returns 0 (S_OK).
    @UnmanagedCallersOnly(EntryPoint: "PicoDx12_StubOk")
    public func ComStubOk(selfPtr uint64) uint32 {
        let _ = selfPtr
        return 0U
    }

    /// Generic void COM stub for no-op command list state setters.
    /// @param selfPtr COM object instance pointer.
    @UnmanagedCallersOnly(EntryPoint: "PicoDx12_StubVoid")
    public func ComStubVoid(selfPtr uint64) void {
        let _ = selfPtr
    }

    /// Implements IDXGIFactory1::EnumAdapters1 returning adapter 0 backed by live GPU.VK physical device metadata.
    /// @param selfPtr IDXGIFactory4 pointer.
    /// @param adapterIdx Zero-based adapter index (0 returns primary adapter, >0 returns DXGI_ERROR_NOT_FOUND).
    /// @param ppAdapter Output pointer receiving the IDXGIAdapter1 pointer.
    /// @returns 0 (S_OK) for index 0, or 0x887A0002 (DXGI_ERROR_NOT_FOUND).
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgi_EnumAdapters1")
    public func DxgiEnumAdapters1(selfPtr uint64, adapterIdx uint32, ppAdapter uint64) uint32 {
        if !PicoVmSpace.IsValidGuestBuffer(ppAdapter, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var selfSlot int32 = -1
        let selfOk = TryGetComSlotLocked(selfPtr, out selfSlot) && uint64(_objVtIdx[selfSlot]) == VtFactory4
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if !selfOk {
            return 0x80070057U
        }
        if adapterIdx != 0U {
            SipAbi.WriteU64(ppAdapter, 0UL)
            return 0x887A0002U
        }
        var vendorAndDevice uint64 = 0UL
        var backend uint64 = 0UL
        if !PicoVulkanBridge.QueryAdapterDesc(out vendorAndDevice, out backend) {
            return 0x887A0002U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        let obj = AllocComObjectLocked(VtAdapter1, vendorAndDevice, backend, 0, 0)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppAdapter, obj)
        return 0U
    }

    /// Implements IDXGIAdapter::GetDesc populating the 304-byte DXGI_ADAPTER_DESC structure.
    /// @param selfPtr IDXGIAdapter1 pointer.
    /// @param pDesc Writable guest pointer to 304-byte DXGI_ADAPTER_DESC.
    /// @returns 0 (S_OK) on success, or 0x80070057 (E_INVALIDARG).
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgiAdapter_GetDesc")
    public func DxgiAdapterGetDesc(selfPtr uint64, pDesc uint64) uint32 {
        if !PicoVmSpace.IsValidGuestBuffer(pDesc, 304UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) || uint64(_objVtIdx[slot]) != VtAdapter1 {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let ids = _objData0[slot]
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        SipAbi.MemZero(pDesc, 304UL)
        WriteAdapterDescCommon(pDesc, ids)
        return 0U
    }

    /// Implements IDXGIAdapter1::GetDesc1 populating the 312-byte DXGI_ADAPTER_DESC1 with live GPU.VK PCI vendor/device IDs and VRAM metrics.
    /// @param selfPtr IDXGIAdapter1 pointer.
    /// @param pDesc Writable guest pointer to 312-byte DXGI_ADAPTER_DESC1.
    /// @returns 0 (S_OK) on success, or 0x80070057 (E_INVALIDARG).
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgiAdapter_GetDesc1")
    public func DxgiAdapterGetDesc1(selfPtr uint64, pDesc uint64) uint32 {
        if !PicoVmSpace.IsValidGuestBuffer(pDesc, 312UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) || uint64(_objVtIdx[slot]) != VtAdapter1 {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let ids = _objData0[slot]
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        SipAbi.MemZero(pDesc, 312UL)
        WriteAdapterDescCommon(pDesc, ids)
        SipAbi.WriteU32(pDesc + 304UL, 0U)
        return 0U
    }

    /// Implements IDXGIFactory2::CreateSwapChainForHwnd creating a shared GPU.VK and UI.COMP multi-buffer swapchain surface.
    /// @param selfPtr IDXGIFactory4 pointer.
    /// @param pDevice ID3D12CommandQueue or ID3D12Device pointer.
    /// @param hWnd Synthetic Win32 HWND.
    /// @param pDesc Pointer to DXGI_SWAP_CHAIN_DESC1 (Width at +0, Height at +4, BufferCount at +0x1C).
    /// @param pFullscreenDesc Optional fullscreen descriptor pointer.
    /// @param pRestrictToOutput Optional output restriction pointer.
    /// @param ppSwapChain Output pointer receiving the IDXGISwapChain3 pointer.
    /// @returns 0 (S_OK) on success, or HRESULT failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgi_CreateSwapChainForHwnd")
    public func DxgiCreateSwapChainForHwnd(
        selfPtr uint64,
        pDevice uint64,
        hWnd uint64,
        pDesc uint64,
        pFullscreenDesc uint64,
        pRestrictToOutput uint64,
        ppSwapChain uint64
    ) uint32 {
        let _ = pDevice
        let _ = hWnd
        let _ = pFullscreenDesc
        let _ = pRestrictToOutput
        if !PicoVmSpace.IsValidGuestBuffer(ppSwapChain, 8UL) || !PicoVmSpace.IsValidGuestBuffer(pDesc, 0x20UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var selfSlot int32 = -1
        let selfOk = TryGetComSlotLocked(selfPtr, out selfSlot) && uint64(_objVtIdx[selfSlot]) == VtFactory4
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if !selfOk {
            return 0x80070057U
        }
        let reqW = SipAbi.ReadU32(pDesc + 0UL)
        let reqH = SipAbi.ReadU32(pDesc + 4UL)
        let reqCount = SipAbi.ReadU32(pDesc + 0x1CUL)
        var imgId uint32 = 0U
        if !PicoVulkanBridge.PrepareDx12Swapchain(reqW, reqH, reqCount, out imgId) {
            return 0x80004005U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        let obj = AllocComObjectLocked(VtSwapChain3, uint64(imgId), 0UL, 0, 0)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppSwapChain, obj)
        return 0U
    }

    /// Implements IDXGISwapChain::Present presenting the composited DX12 swapchain window via UI.COMP and GPU.VK.
    /// @param selfPtr IDXGISwapChain3 pointer.
    /// @param syncInterval VSync interval.
    /// @param flags Present flags.
    /// @returns 0 (S_OK) on success, or 0x887A0005 on present failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgiSwap_Present")
    public func DxgiSwapPresent(selfPtr uint64, syncInterval uint32, flags uint32) uint32 {
        let _ = syncInterval
        let _ = flags
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        let ok = TryGetComSlotLocked(selfPtr, out slot) && uint64(_objVtIdx[slot]) == VtSwapChain3
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if !ok {
            return 0x80070057U
        }
        if PicoVulkanBridge.VkQueuePresentKHR(0UL, 0UL) == 0 {
            return 0U
        }
        return 0x887A0005U
    }

    /// Implements IDXGISwapChain::GetBuffer returning an ID3D12Resource COM object representing swapchain backbuffer <paramref name="bufferIdx"/>.
    /// @param selfPtr IDXGISwapChain3 pointer.
    /// @param bufferIdx Zero-based backbuffer index.
    /// @param riid Requested interface GUID pointer.
    /// @param ppSurface Output pointer receiving the ID3D12Resource pointer.
    /// @returns 0 (S_OK) on success, or HRESULT failure.
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgiSwap_GetBuffer")
    public func DxgiSwapGetBuffer(selfPtr uint64, bufferIdx uint32, riid uint64, ppSurface uint64) uint32 {
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppSurface, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var selfSlot int32 = -1
        let selfOk = TryGetComSlotLocked(selfPtr, out selfSlot) && uint64(_objVtIdx[selfSlot]) == VtSwapChain3
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if !selfOk {
            return 0x80070057U
        }
        let imgId = PicoVulkanBridge.GetSwapchainImageId(bufferIdx)
        if imgId == 0U {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        let obj = AllocComObjectLocked(VtResource, uint64(imgId), uint64(bufferIdx), 0, 0)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppSurface, obj)
        return 0U
    }

    /// Implements IDXGISwapChain3::GetCurrentBackBufferIndex returning the active swapchain backbuffer index.
    /// @param selfPtr IDXGISwapChain3 pointer.
    /// @returns Active backbuffer index, or 0 if invalid.
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgiSwap_GetCurrentBackBufferIndex")
    public func DxgiSwapGetCurrentBackBufferIndex(selfPtr uint64) uint32 {
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        let ok = TryGetComSlotLocked(selfPtr, out slot) && uint64(_objVtIdx[slot]) == VtSwapChain3
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if !ok {
            return 0U
        }
        return PicoVulkanBridge.GetCurrentSwapchainIndex()
    }

    /// Implements ID3D12Device::CreateCommandQueue allocating an ID3D12CommandQueue COM object.
    /// @param selfPtr ID3D12Device pointer.
    /// @param pDesc Command queue descriptor pointer.
    /// @param riid Requested interface GUID pointer.
    /// @param ppCommandQueue Output pointer receiving the ID3D12CommandQueue pointer.
    /// @returns 0 (S_OK) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Dev_CreateCommandQueue")
    public func D3d12CreateCommandQueue(selfPtr uint64, pDesc uint64, riid uint64, ppCommandQueue uint64) uint32 {
        let _ = pDesc
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppCommandQueue, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var selfSlot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out selfSlot) || uint64(_objVtIdx[selfSlot]) != VtDevice {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let obj = AllocComObjectLocked(VtCommandQueue, 0UL, 0UL, 0, 0)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppCommandQueue, obj)
        return 0U
    }

    /// Implements ID3D12Device::CreateCommandAllocator allocating an ID3D12CommandAllocator COM object.
    /// @param selfPtr ID3D12Device pointer.
    /// @param listType Command list type.
    /// @param riid Requested interface GUID pointer.
    /// @param ppCommandAllocator Output pointer receiving the ID3D12CommandAllocator pointer.
    /// @returns 0 (S_OK) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Dev_CreateCommandAllocator")
    public func D3d12CreateCommandAllocator(
        selfPtr uint64,
        listType uint32,
        riid uint64,
        ppCommandAllocator uint64
    ) uint32 {
        let _ = listType
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppCommandAllocator, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var selfSlot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out selfSlot) || uint64(_objVtIdx[selfSlot]) != VtDevice {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let obj = AllocComObjectLocked(VtCommandAllocator, 0UL, 0UL, 0, 0)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppCommandAllocator, obj)
        return 0U
    }

    /// Implements ID3D12Device::CreateGraphicsPipelineState allocating a pipeline state COM token.
    /// @param selfPtr ID3D12Device pointer.
    /// @param pDesc Pipeline state descriptor pointer.
    /// @param riid Requested interface GUID pointer.
    /// @param ppPipelineState Output pointer receiving the COM object pointer.
    /// @returns 0 (S_OK) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Dev_CreateGraphicsPipelineState")
    public func D3d12CreateGraphicsPipelineState(
        selfPtr uint64,
        pDesc uint64,
        riid uint64,
        ppPipelineState uint64
    ) uint32 {
        let _ = pDesc
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppPipelineState, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var selfSlot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out selfSlot) || uint64(_objVtIdx[selfSlot]) != VtDevice {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let obj = AllocComObjectLocked(VtCommandAllocator, 1UL, 0UL, 0, 0)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppPipelineState, obj)
        return 0U
    }

    /// Implements ID3D12Device::CreateCommandList allocating an ID3D12GraphicsCommandList COM object in the open recording state.
    /// @param selfPtr ID3D12Device pointer.
    /// @param nodeMask GPU node mask.
    /// @param listType Command list type.
    /// @param pCommandAllocator Associated command allocator pointer.
    /// @param pInitialState Optional initial pipeline state pointer.
    /// @param riid Requested interface GUID pointer.
    /// @param ppCommandList Output pointer receiving the ID3D12GraphicsCommandList pointer.
    /// @returns 0 (S_OK) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Dev_CreateCommandList")
    public func D3d12CreateCommandList(
        selfPtr uint64,
        nodeMask uint32,
        listType uint32,
        pCommandAllocator uint64,
        pInitialState uint64,
        riid uint64,
        ppCommandList uint64
    ) uint32 {
        let _ = nodeMask
        let _ = listType
        let _ = pCommandAllocator
        let _ = pInitialState
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppCommandList, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var selfSlot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out selfSlot) || uint64(_objVtIdx[selfSlot]) != VtDevice {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let obj = AllocComObjectLocked(VtCommandList, 0UL, 0UL, 0, 0)
        if obj == 0UL {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x8007000EU
        }
        _passOpen = false
        _boundVbAddr = 0UL
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        SipAbi.WriteU64(ppCommandList, obj)
        return 0U
    }

    /// Implements ID3D12Device::CreateDescriptorHeap allocating an ID3D12DescriptorHeap COM object.
    /// @param selfPtr ID3D12Device pointer.
    /// @param pDesc Descriptor heap description pointer.
    /// @param riid Requested interface GUID pointer.
    /// @param ppvHeap Output pointer receiving the ID3D12DescriptorHeap pointer.
    /// @returns 0 (S_OK) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Dev_CreateDescriptorHeap")
    public func D3d12CreateDescriptorHeap(selfPtr uint64, pDesc uint64, riid uint64, ppvHeap uint64) uint32 {
        let _ = pDesc
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppvHeap, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var selfSlot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out selfSlot) || uint64(_objVtIdx[selfSlot]) != VtDevice {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let obj = AllocComObjectLocked(VtDescriptorHeap, 0xD312000000000100UL, 0UL, 0, 0)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppvHeap, obj)
        return 0U
    }

    /// Implements ID3D12Device::GetDescriptorHandleIncrementSize returning a deterministic 32-byte descriptor stride.
    /// @param selfPtr ID3D12Device pointer.
    /// @param heapType D3D12_DESCRIPTOR_HEAP_TYPE value.
    /// @returns 32 bytes per descriptor.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Dev_GetDescriptorHandleIncrementSize")
    public func D3d12GetDescriptorHandleIncrementSize(selfPtr uint64, heapType uint32) uint32 {
        let _ = selfPtr
        let _ = heapType
        return 32U
    }

    /// Implements ID3D12Device::CreateRootSignature allocating a root signature COM token.
    /// @param selfPtr ID3D12Device pointer.
    /// @param nodeMask GPU node mask.
    /// @param pBlob Pointer to serialized root signature blob.
    /// @param blobLen Byte length of serialized blob.
    /// @param riid Requested interface GUID pointer.
    /// @param ppvRootSignature Output pointer receiving the COM object pointer.
    /// @returns 0 (S_OK) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Dev_CreateRootSignature")
    public func D3d12CreateRootSignature(
        selfPtr uint64,
        nodeMask uint32,
        pBlob uint64,
        blobLen uint64,
        riid uint64,
        ppvRootSignature uint64
    ) uint32 {
        let _ = nodeMask
        let _ = pBlob
        let _ = blobLen
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppvRootSignature, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var selfSlot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out selfSlot) || uint64(_objVtIdx[selfSlot]) != VtDevice {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let obj = AllocComObjectLocked(VtCommandAllocator, 2UL, 0UL, 0, 0)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppvRootSignature, obj)
        return 0U
    }

    /// Implements ID3D12Device::CreateCommittedResource allocating reclaimable 4 KB blocks from UploadVmoBase.
    /// @param selfPtr ID3D12Device pointer.
    /// @param pHeapProps Pointer to D3D12_HEAP_PROPERTIES.
    /// @param heapFlags Heap flags.
    /// @param pDesc Pointer to D3D12_RESOURCE_DESC (Width at +0x10).
    /// @param initialState Initial resource state.
    /// @param pClearValue Optional clear value pointer.
    /// @param riid Requested interface GUID pointer.
    /// @param ppvResource Output pointer receiving the ID3D12Resource pointer.
    /// @returns 0 (S_OK) on success, or E_OUTOFMEMORY.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Dev_CreateCommittedResource")
    public func D3d12CreateCommittedResource(
        selfPtr uint64,
        pHeapProps uint64,
        heapFlags uint32,
        pDesc uint64,
        initialState uint32,
        pClearValue uint64,
        riid uint64,
        ppvResource uint64
    ) uint32 {
        let _ = pHeapProps
        let _ = heapFlags
        let _ = initialState
        let _ = pClearValue
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppvResource, 8UL) || !PicoVmSpace.IsValidGuestBuffer(pDesc, 0x18UL) {
            return 0x80070057U
        }
        let rawBytes = SipAbi.ReadU64(pDesc + 0x10UL)
        if rawBytes > UploadVmoBytes {
            return 0x8007000EU
        }
        let reqBytes = if rawBytes < UploadBlockBytes {
            UploadBlockBytes
        } else {
            rawBytes
        }
        let needBlocks = int32((reqBytes + (UploadBlockBytes - 1UL)) / UploadBlockBytes)
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var selfSlot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out selfSlot) || uint64(_objVtIdx[selfSlot]) != VtDevice {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let startBlock = AllocUploadBlocksLocked(needBlocks)
        if startBlock < 0 {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x8007000EU
        }
        let bufAddr = UploadVmoBase + (uint64(startBlock) * UploadBlockBytes)
        let allocBytes = uint64(needBlocks) * UploadBlockBytes
        let obj = AllocComObjectLocked(VtResource, bufAddr, allocBytes, startBlock, needBlocks)
        if obj == 0UL {
            FreeUploadBlocksLocked(startBlock, needBlocks)
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x8007000EU
        }
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        SipAbi.WriteU64(ppvResource, obj)
        return 0U
    }

    /// Implements ID3D12Device::CreateFence allocating an ID3D12Fence COM object backed by host-private monotonic state.
    /// @param selfPtr ID3D12Device pointer.
    /// @param initialValue Initial monotonic 64-bit fence value.
    /// @param flags Fence flags.
    /// @param riid Requested interface GUID pointer.
    /// @param ppFence Output pointer receiving the ID3D12Fence pointer.
    /// @returns 0 (S_OK) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Dev_CreateFence")
    public func D3d12CreateFence(
        selfPtr uint64,
        initialValue uint64,
        flags uint32,
        riid uint64,
        ppFence uint64
    ) uint32 {
        let _ = flags
        let _ = riid
        if !PicoVmSpace.IsValidGuestBuffer(ppFence, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var selfSlot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out selfSlot) || uint64(_objVtIdx[selfSlot]) != VtDevice {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        _fenceValue = initialValue
        let obj = AllocComObjectLocked(VtFence, initialValue, 0UL, 0, 0)
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppFence, obj)
        return 0U
    }

    /// Implements ID3D12DescriptorHeap::GetCPUDescriptorHandleForHeapStart following MSVC x64 member struct-return ABI (RDX=outPtr).
    /// @param selfPtr ID3D12DescriptorHeap pointer in RCX.
    /// @param outHandlePtr Hidden MSVC x64 return struct pointer in RDX.
    /// @returns <paramref name="outHandlePtr"/> in RAX.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Heap_GetCPUStart")
    public func D3d12HeapGetCpuStart(selfPtr uint64, outHandlePtr uint64) uint64 {
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        let baseHandle = if TryGetComSlotLocked(selfPtr, out slot) && uint64(_objVtIdx[slot]) == VtDescriptorHeap {
            _objData0[slot]
        } else {
            0xD312000000000100UL
        }
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if PicoVmSpace.IsValidGuestBuffer(outHandlePtr, 8UL) {
            SipAbi.WriteU64(outHandlePtr, baseHandle)
        }
        return outHandlePtr
    }

    /// Implements ID3D12CommandQueue::ExecuteCommandLists forwarding the recorded command buffer stream to GPU.VK.
    /// @param selfPtr ID3D12CommandQueue pointer.
    /// @param numCommandLists Number of command lists to submit.
    /// @param ppCommandLists Pointer to command list array.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Queue_ExecuteCommandLists")
    public func D3d12QueueExecuteCommandLists(selfPtr uint64, numCommandLists uint32, ppCommandLists uint64) void {
        let _ = ppCommandLists
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        let ok = TryGetComSlotLocked(selfPtr, out slot) && uint64(_objVtIdx[slot]) == VtCommandQueue
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if ok && numCommandLists > 0U {
            let _ = PicoVulkanBridge.VkQueueSubmit(0UL, 1U, 0UL, 0UL)
        }
    }

    /// Implements ID3D12CommandQueue::Signal advancing the fence monotonically and waking satisfied SetEventOnCompletion waiters.
    /// @param selfPtr ID3D12CommandQueue pointer.
    /// @param pFence Target ID3D12Fence pointer.
    /// @param value Target monotonic 64-bit fence value.
    /// @returns 0 (S_OK) on success, or 0x80070057 on invalid handles.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Queue_Signal")
    public func D3d12QueueSignal(selfPtr uint64, pFence uint64, value uint64) uint32 {
        var toSignal[]uint64 = [16]uint64{}
        var sigCount int32 = 0
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var queueSlot int32 = -1
        var fenceSlot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out queueSlot) ||
            uint64(_objVtIdx[queueSlot]) != VtCommandQueue ||
            !TryGetComSlotLocked(pFence, out fenceSlot) ||
            uint64(_objVtIdx[fenceSlot]) != VtFence {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        if value > _objData0[fenceSlot] {
            _objData0[fenceSlot] = value
        }
        if value > _fenceValue {
            _fenceValue = value
        }
        let curVal = _objData0[fenceSlot]
        var wi int32 = 0
        while wi < MaxFenceWaiters {
            if _waitActive[wi] != 0U && _waitFenceSlot[wi] == fenceSlot && curVal >= _waitTargetVal[wi] {
                if _waitEventHandle[wi] != 0UL && sigCount < MaxFenceWaiters {
                    toSignal[sigCount] = _waitEventHandle[wi]
                    sigCount = sigCount + 1
                }
                _waitActive[wi] = 0U
                _waitFenceSlot[wi] = -1
                _waitTargetVal[wi] = 0UL
                _waitEventHandle[wi] = 0UL
            }
            wi = wi + 1
        }
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        var i int32 = 0
        while i < sigCount {
            let _ = PicoSyncTable.SetWinEvent(toSignal[i])
            i = i + 1
        }
        return 0U
    }

    /// Implements ID3D12GraphicsCommandList::Close finalizing the active GPU.VK render pass.
    /// @param selfPtr ID3D12GraphicsCommandList pointer.
    /// @returns 0 (S_OK).
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12List_Close")
    public func D3d12ListClose(selfPtr uint64) uint32 {
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) || uint64(_objVtIdx[slot]) != VtCommandList {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let closePass = _passOpen
        _passOpen = false
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if closePass {
            PicoVulkanBridge.Dx12EndAndClosePass()
        }
        return 0U
    }

    /// Implements ID3D12GraphicsCommandList::Reset resetting the command list recording state.
    /// @param selfPtr ID3D12GraphicsCommandList pointer.
    /// @param pAllocator Associated command allocator pointer.
    /// @param pInitialState Optional initial pipeline state pointer.
    /// @returns 0 (S_OK).
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12List_Reset")
    public func D3d12ListReset(selfPtr uint64, pAllocator uint64, pInitialState uint64) uint32 {
        let _ = pAllocator
        let _ = pInitialState
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) || uint64(_objVtIdx[slot]) != VtCommandList {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        _passOpen = false
        _boundVbAddr = 0UL
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        return 0U
    }

    /// Implements ID3D12GraphicsCommandList::IASetVertexBuffers recording the uploaded vertex buffer GPU virtual address.
    /// @param selfPtr ID3D12GraphicsCommandList pointer.
    /// @param startSlot First input slot index.
    /// @param numViews Number of D3D12_VERTEX_BUFFER_VIEW entries.
    /// @param pViews Pointer to D3D12_VERTEX_BUFFER_VIEW array (BufferLocation at +0).
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12List_IASetVertexBuffers")
    public func D3d12ListIaSetVertexBuffers(selfPtr uint64, startSlot uint32, numViews uint32, pViews uint64) void {
        let _ = startSlot
        if numViews == 0U || !PicoVmSpace.IsValidGuestBuffer(pViews, 16UL) {
            return
        }
        let vbAddr = SipAbi.ReadU64(pViews + 0UL)
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if TryGetComSlotLocked(selfPtr, out slot) && uint64(_objVtIdx[slot]) == VtCommandList {
            _boundVbAddr = vbAddr
        }
        PicoSyncTable.ReleaseSpinLock(0x18UL)
    }

    /// Implements ID3D12GraphicsCommandList::ClearRenderTargetView converting float4 RGBA to B8G8R8A8 and recording clear packets on GPU.VK.
    /// @param selfPtr ID3D12GraphicsCommandList pointer.
    /// @param rtvHandle D3D12_CPU_DESCRIPTOR_HANDLE passed by value in RDX.
    /// @param pColorRgba Pointer to float[4] (R, G, B, A in 0.0..1.0).
    /// @param numRects Number of optional D3D12_RECT structures (0 clears the entire render target).
    /// @param pRects Pointer to D3D12_RECT array (int32 left, top, right, bottom).
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12List_ClearRenderTargetView")
    public func D3d12ListClearRenderTargetView(
        selfPtr uint64,
        rtvHandle uint64,
        pColorRgba uint64,
        numRects uint32,
        pRects uint64
    ) void {
        let _ = rtvHandle
        if !PicoVmSpace.IsValidGuestBuffer(pColorRgba, 16UL) {
            return
        }
        let bgra = FloatRgbaToBgra(pColorRgba)
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) || uint64(_objVtIdx[slot]) != VtCommandList {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return
        }
        let needOpen = !_passOpen
        _passOpen = true
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if needOpen {
            if numRects == 0U {
                PicoVulkanBridge.Dx12ResetAndBeginPass(1U, bgra)
                return
            }
            PicoVulkanBridge.Dx12ResetAndBeginPass(0U, 0U)
        }
        if numRects == 0U {
            var w uint32 = 0U
            var h uint32 = 0U
            PicoVulkanBridge.GetWindowDims(out w, out h)
            PicoVulkanBridge.Dx12RecordClearRect(0U, 0U, w, h, bgra)
            return
        }
        var i uint32 = 0U
        while i < numRects {
            let rectOff = uint64(i) * 16UL
            if !PicoVmSpace.IsValidGuestBuffer(pRects, rectOff + 16UL) {
                break
            }
            let r = pRects + rectOff
            let left = int32(SipAbi.ReadU32(r + 0UL))
            let top = int32(SipAbi.ReadU32(r + 4UL))
            let right = int32(SipAbi.ReadU32(r + 8UL))
            let bottom = int32(SipAbi.ReadU32(r + 12UL))
            if right > left && bottom > top && left >= 0 && top >= 0 {
                PicoVulkanBridge.Dx12RecordClearRect(
                    uint32(left),
                    uint32(top),
                    uint32(right - left),
                    uint32(bottom - top),
                    bgra
                )
            }
            i = i + 1U
        }
    }

    /// Implements ID3D12GraphicsCommandList::DrawInstanced recording gradient triangle packets from the bound vertex buffer.
    /// @param selfPtr ID3D12GraphicsCommandList pointer.
    /// @param vertexCount Number of vertices to draw.
    /// @param instanceCount Number of instances.
    /// @param startVertex Starting vertex index.
    /// @param startInstance Starting instance index.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12List_DrawInstanced")
    public func D3d12ListDrawInstanced(
        selfPtr uint64,
        vertexCount uint32,
        instanceCount uint32,
        startVertex uint32,
        startInstance uint32
    ) void {
        let _ = instanceCount
        let _ = startInstance
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) || uint64(_objVtIdx[slot]) != VtCommandList {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return
        }
        let needOpen = !_passOpen
        let vbAddr = _boundVbAddr
        _passOpen = true
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if needOpen {
            PicoVulkanBridge.Dx12ResetAndBeginPass(0U, 0U)
        }
        PicoVulkanBridge.Dx12RecordDrawTriangles(vbAddr, vertexCount, startVertex)
    }

    /// Implements ID3D12GraphicsCommandList::Dispatch recording a deterministic compute XOR tile packet onto GPU.VK.
    /// @param selfPtr ID3D12GraphicsCommandList pointer.
    /// @param groupX Packed ((x << 16) | width).
    /// @param groupY Packed ((y << 16) | height).
    /// @param groupZ Deterministic 32-bit XOR seed bias.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12List_Dispatch")
    public func D3d12ListDispatch(selfPtr uint64, groupX uint32, groupY uint32, groupZ uint32) void {
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) || uint64(_objVtIdx[slot]) != VtCommandList {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return
        }
        let needOpen = !_passOpen
        _passOpen = true
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        if needOpen {
            PicoVulkanBridge.Dx12ResetAndBeginPass(0U, 0U)
        }
        PicoVulkanBridge.Dx12RecordComputeXor(groupX >> 16, groupY >> 16, groupX & 0xFFFFU, groupY & 0xFFFFU, groupZ)
    }

    /// Implements ID3D12Resource::Map returning the guest-writable CPU virtual address of a committed upload-heap buffer.
    /// @param selfPtr ID3D12Resource pointer.
    /// @param subresource Subresource index.
    /// @param pReadRange Optional read range pointer.
    /// @param ppData Output pointer receiving the writable buffer address.
    /// @returns 0 (S_OK) on success, or 0x80070057 (E_INVALIDARG).
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Res_Map")
    public func D3d12ResourceMap(selfPtr uint64, subresource uint32, pReadRange uint64, ppData uint64) uint32 {
        let _ = subresource
        let _ = pReadRange
        if !PicoVmSpace.IsValidGuestBuffer(ppData, 8UL) {
            return 0x80070057U
        }
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) ||
            uint64(_objVtIdx[slot]) != VtResource ||
            _objUploadBlocks[slot] <= 0 {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let bufAddr = _objData0[slot]
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        SipAbi.WriteU64(ppData, bufAddr)
        return 0U
    }

    /// Implements ID3D12Resource::GetGPUVirtualAddress returning the stable address of a committed upload buffer.
    /// @param selfPtr ID3D12Resource pointer.
    /// @returns Buffer virtual address, or 0 for invalid or swapchain resources.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Res_GetGPUVirtualAddress")
    public func D3d12ResourceGetGpuVa(selfPtr uint64) uint64 {
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) ||
            uint64(_objVtIdx[slot]) != VtResource ||
            _objUploadBlocks[slot] <= 0 {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0UL
        }
        let bufAddr = _objData0[slot]
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        return bufAddr
    }

    /// Implements ID3D12Fence::GetCompletedValue returning the completed monotonic fence value.
    /// @param selfPtr ID3D12Fence pointer.
    /// @returns Current completed 64-bit fence value.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Fence_GetCompletedValue")
    public func D3d12FenceGetCompletedValue(selfPtr uint64) uint64 {
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        let val = if TryGetComSlotLocked(selfPtr, out slot) && uint64(_objVtIdx[slot]) == VtFence {
            _objData0[slot]
        } else {
            _fenceValue
        }
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        return val
    }

    /// Implements ID3D12Fence::SetEventOnCompletion signaling <paramref name="hEvent"/> immediately or queueing it until Queue::Signal reaches <paramref name="value"/>.
    /// @param selfPtr ID3D12Fence pointer.
    /// @param value Target fence value.
    /// @param hEvent Synthetic Win32 event handle returned by CreateEventA or CreateEventW.
    /// @returns 0 (S_OK) on success, or HRESULT error.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Fence_SetEventOnCompletion")
    public func D3d12FenceSetEventOnCompletion(selfPtr uint64, value uint64, hEvent uint64) uint32 {
        PicoSyncTable.AcquireSpinLock(0x18UL)
        var slot int32 = -1
        if !TryGetComSlotLocked(selfPtr, out slot) || uint64(_objVtIdx[slot]) != VtFence {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0x80070057U
        }
        let cur = _objData0[slot]
        if cur >= value {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            if hEvent != 0UL {
                let _ = PicoSyncTable.SetWinEvent(hEvent)
            }
            return 0U
        }
        if hEvent == 0UL {
            PicoSyncTable.ReleaseSpinLock(0x18UL)
            return 0U
        }
        var wi int32 = 0
        while wi < MaxFenceWaiters {
            if _waitActive[wi] == 0U {
                _waitActive[wi] = 1U
                _waitFenceSlot[wi] = slot
                _waitTargetVal[wi] = value
                _waitEventHandle[wi] = hEvent
                PicoSyncTable.ReleaseSpinLock(0x18UL)
                return 0U
            }
            wi = wi + 1
        }
        PicoSyncTable.ReleaseSpinLock(0x18UL)
        return 0x8007000EU
    }

    /// Resets all host-private COM slot, upload block, and fence waiter state while holding lock 0x18.
    private func ResetLocked() void {
        var i int32 = 0
        while i < MaxComObjects {
            _objActive[i] = 0U
            _objRefCount[i] = 0U
            _objVtIdx[i] = 0U
            _objData0[i] = 0UL
            _objData1[i] = 0UL
            _objUploadStart[i] = 0
            _objUploadBlocks[i] = 0
            i = i + 1
        }
        var bi int32 = 0
        while bi < MaxUploadBlocks {
            _uploadBlockUsed[bi] = 0U
            bi = bi + 1
        }
        var wi int32 = 0
        while wi < MaxFenceWaiters {
            _waitActive[wi] = 0U
            _waitFenceSlot[wi] = -1
            _waitTargetVal[wi] = 0UL
            _waitEventHandle[wi] = 0UL
            wi = wi + 1
        }
        _passOpen = false
        _boundVbAddr = 0UL
        _fenceValue = 0UL
    }

    /// Lazily creates and maps the read-only guest COM stub page, its RW host alias, and the 256 KB upload-heap VMO while holding lock 0x18.
    /// @returns True when all VMOs are mapped cleanly.
    private func EnsureVmosLocked() bool {
        if _comObjVmo != 0UL && _uploadVmo != 0UL {
            return true
        }
        var mapped uint64 = 0UL
        if _comObjVmo == 0UL {
            if SipAbi.VmoCreate(ComObjVmoBytes, out _comObjVmo) != 0L {
                _comObjVmo = 0UL
                return false
            }
            if SipAbi.VmoMap(
                0UL,
                _comObjVmo,
                ComObjHostBase,
                0UL,
                ComObjVmoBytes,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                let _ = SipAbi.CapRevoke(_comObjVmo, 1UL)
                _comObjVmo = 0UL
                return false
            }
            if SipAbi.VmoMap(0UL, _comObjVmo, ComObjGuestBase, 0UL, ComObjVmoBytes, SipAbi.ProtRead, out mapped) != 0L {
                let _ = SipAbi.VmoUnmap(0UL, _comObjVmo, ComObjHostBase, 0UL, ComObjVmoBytes)
                let _ = SipAbi.CapRevoke(_comObjVmo, 1UL)
                _comObjVmo = 0UL
                return false
            }
            SipAbi.MemZero(ComObjHostBase, ComObjVmoBytes)
            SipAbi.MemoryFence()
        }
        if _uploadVmo == 0UL {
            if SipAbi.VmoCreate(UploadVmoBytes, out _uploadVmo) != 0L {
                _uploadVmo = 0UL
                return false
            }
            if SipAbi.VmoMap(
                0UL,
                _uploadVmo,
                UploadVmoBase,
                0UL,
                UploadVmoBytes,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                let _ = SipAbi.CapRevoke(_uploadVmo, 1UL)
                _uploadVmo = 0UL
                return false
            }
            SipAbi.MemZero(UploadVmoBase, UploadVmoBytes)
        }
        return true
    }

    /// Validates a guest COM object pointer and resolves its live host-private slot index while holding lock 0x18.
    /// @param selfPtr Guest COM interface pointer.
    /// @param outSlot Receives the validated slot index (0..63).
    /// @returns True when <paramref name="selfPtr"/> points to a live, 64-byte-aligned COM slot.
    private func TryGetComSlotLocked(selfPtr uint64, out outSlot int32) bool {
        outSlot = -1
        if selfPtr < ComObjGuestBase || selfPtr >= (ComObjGuestBase + ComObjVmoBytes) {
            return false
        }
        let off = selfPtr - ComObjGuestBase
        if (off & 63UL) != 0UL {
            return false
        }
        let slot = int32(off >> 6)
        if slot < 0 || slot >= MaxComObjects || _objActive[slot] == 0U {
            return false
        }
        outSlot = slot
        return true
    }

    /// Allocates one host-private COM slot and writes only its vtable pointer into the read-only guest stub page via ComObjHostBase while holding lock 0x18.
    /// @param vtIndex Zero-based index inside PicoDx12VtableTable.
    /// @param data0 Primary 64-bit host-private metadata payload.
    /// @param data1 Secondary 64-bit host-private metadata payload.
    /// @param uploadStart Starting 4 KB upload block index (ignored when <paramref name="uploadBlocks"/> is 0).
    /// @param uploadBlocks Number of contiguous 4 KB upload blocks owned by this object.
    /// @returns Guest-accessible read-only COM object pointer, or 0 if no slot is available.
    private func AllocComObjectLocked(
        vtIndex uint64,
        data0 uint64,
        data1 uint64,
        uploadStart int32,
        uploadBlocks int32
    ) uint64 {
        if !EnsureVmosLocked() {
            return 0UL
        }
        var slot int32 = 0
        while slot < MaxComObjects {
            if _objActive[slot] == 0U {
                let vtAddr = SipAbi.ReadU64(GetDx12VtableTableAddr() + (vtIndex * 8UL))
                let off = uint64(slot) * 64UL
                SipAbi.WriteU64(ComObjHostBase + off, vtAddr)
                SipAbi.MemoryFence()
                _objActive[slot] = 1U
                _objRefCount[slot] = 1U
                _objVtIdx[slot] = uint32(vtIndex)
                _objData0[slot] = data0
                _objData1[slot] = data1
                _objUploadStart[slot] = uploadStart
                _objUploadBlocks[slot] = uploadBlocks
                return ComObjGuestBase + off
            }
            slot = slot + 1
        }
        return 0UL
    }

    /// Reclaims a COM slot, frees any owned upload blocks, and drops pending fence waiters for released fences while holding lock 0x18.
    /// @param slot Live slot index (0..63).
    private func ReleaseComSlotLocked(slot int32) void {
        if uint64(_objVtIdx[slot]) == VtFence {
            var wi int32 = 0
            while wi < MaxFenceWaiters {
                if _waitActive[wi] != 0U && _waitFenceSlot[wi] == slot {
                    _waitActive[wi] = 0U
                    _waitFenceSlot[wi] = -1
                    _waitTargetVal[wi] = 0UL
                    _waitEventHandle[wi] = 0UL
                }
                wi = wi + 1
            }
        }
        if _objUploadBlocks[slot] > 0 {
            FreeUploadBlocksLocked(_objUploadStart[slot], _objUploadBlocks[slot])
        }
        if _comObjVmo != 0UL {
            SipAbi.WriteU64(ComObjHostBase + (uint64(slot) * 64UL), 0UL)
            SipAbi.MemoryFence()
        }
        _objActive[slot] = 0U
        _objRefCount[slot] = 0U
        _objVtIdx[slot] = 0U
        _objData0[slot] = 0UL
        _objData1[slot] = 0UL
        _objUploadStart[slot] = 0
        _objUploadBlocks[slot] = 0
    }

    /// Allocates a contiguous run of 4 KB upload-heap blocks while holding lock 0x18.
    /// @param needBlocks Number of contiguous blocks required.
    /// @returns Starting block index, or -1 if exhausted.
    private func AllocUploadBlocksLocked(needBlocks int32) int32 {
        if needBlocks <= 0 || needBlocks > MaxUploadBlocks {
            return -1
        }
        var start int32 = 0
        while (start + needBlocks) <= MaxUploadBlocks {
            var ok bool = true
            var j int32 = 0
            while j < needBlocks {
                if _uploadBlockUsed[start + j] != 0U {
                    ok = false
                    start = start + j + 1
                    break
                }
                j = j + 1
            }
            if ok {
                var k int32 = 0
                while k < needBlocks {
                    _uploadBlockUsed[start + k] = 1U
                    k = k + 1
                }
                return start
            }
        }
        return -1
    }

    /// Releases a contiguous run of 4 KB upload-heap blocks while holding lock 0x18.
    /// @param startBlock Starting block index.
    /// @param blockCount Number of contiguous blocks to mark free.
    private func FreeUploadBlocksLocked(startBlock int32, blockCount int32) void {
        if startBlock < 0 || blockCount <= 0 || (startBlock + blockCount) > MaxUploadBlocks {
            return
        }
        var i int32 = 0
        while i < blockCount {
            _uploadBlockUsed[startBlock + i] = 0U
            i = i + 1
        }
    }

    /// Populates the shared 304-byte prefix common to DXGI_ADAPTER_DESC and DXGI_ADAPTER_DESC1.
    /// @param pDesc Zeroed destination guest buffer (at least 304 bytes).
    /// @param ids Packed ((deviceId << 16) | vendorId) adapter metadata.
    private func WriteAdapterDescCommon(pDesc uint64, ids uint64) void {
        WriteWideTag(pDesc, 0x746C61736142UL, 0x323144334420UL)
        SipAbi.WriteU32(pDesc + 256UL, uint32(ids & 0xFFFFUL))
        SipAbi.WriteU32(pDesc + 260UL, uint32((ids >> 16) & 0xFFFFUL))
        SipAbi.WriteU32(pDesc + 264UL, 0xBA5A1700U)
        SipAbi.WriteU32(pDesc + 268UL, 1U)
        SipAbi.WriteU64(pDesc + 272UL, 268435456UL)
        SipAbi.WriteU64(pDesc + 280UL, 0UL)
        SipAbi.WriteU64(pDesc + 288UL, 536870912UL)
        SipAbi.WriteU32(pDesc + 296UL, 0xBA5A0001U)
        SipAbi.WriteU32(pDesc + 300UL, 0U)
    }

    /// Converts four IEEE-754 single-precision RGBA floats at <paramref name="pRgba"/> into packed 32-bit B8G8R8A8_UNORM without floating-point CPU state.
    /// @param pRgba Readable guest pointer to four 32-bit IEEE-754 floats (R, G, B, A).
    /// @returns Packed 32-bit B8G8R8A8 pixel color.
    private func FloatRgbaToBgra(pRgba uint64) uint32 {
        let r = FloatBitsToByte(SipAbi.ReadU32(pRgba + 0UL))
        let g = FloatBitsToByte(SipAbi.ReadU32(pRgba + 4UL))
        let b = FloatBitsToByte(SipAbi.ReadU32(pRgba + 8UL))
        let a = FloatBitsToByte(SipAbi.ReadU32(pRgba + 12UL))
        return (a << 24) | (r << 16) | (g << 8) | b
    }

    /// Converts an IEEE-754 float32 bit pattern in [0.0, 1.0] into a rounded 8-bit UNORM byte using exact integer arithmetic.
    /// @param bits Raw IEEE-754 single-precision bit pattern.
    /// @returns Clamped 0..255 channel byte.
    private func FloatBitsToByte(bits uint32) uint32 {
        if (bits & 0x80000000U) != 0U {
            return 0U
        }
        let exp = int32((bits >> 23) & 0xFFU) - 127
        if exp >= 0 {
            return 255U
        }
        if exp < -12 {
            return 0U
        }
        let mant = uint64((bits & 0x007FFFFFU) | 0x00800000U)
        let shift = 23 - exp
        let scaled = ((mant * 255UL) + (1UL << (shift - 1))) >> shift
        if scaled > 255UL {
            return 255U
        }
        return uint32(scaled)
    }

    /// Writes up to 12 ASCII characters from two packed chunks as UTF-16LE into <paramref name="dst"/>.
    /// @param dst Writable guest destination buffer.
    /// @param c0 Packed little-endian ASCII chunk 0 (up to 8 chars).
    /// @param c1 Packed little-endian ASCII chunk 1 (up to 8 chars).
    private func WriteWideTag(dst uint64, c0 uint64, c1 uint64) void {
        var pos uint64 = 0UL
        var i int32 = 0
        while i < 8 {
            let ch = (c0 >> (i * 8)) & 0xFFUL
            if ch == 0UL {
                break
            }
            SipAbi.WriteU16(dst + (pos * 2UL), uint16(ch))
            pos = pos + 1UL
            i = i + 1
        }
        i = 0
        while i < 8 {
            let ch = (c1 >> (i * 8)) & 0xFFUL
            if ch == 0UL {
                break
            }
            SipAbi.WriteU16(dst + (pos * 2UL), uint16(ch))
            pos = pos + 1UL
            i = i + 1
        }
        SipAbi.WriteU16(dst + (pos * 2UL), 0U)
    }
}
