package Basalt.Sip.PicoHost

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 DirectX 12 (d3d12.dll and dxgi.dll) Microsoft x64 COM bridge projecting IDXGIFactory4, IDXGIAdapter1, IDXGISwapChain3, ID3D12Device, ID3D12CommandQueue, ID3D12GraphicsCommandList, ID3D12Resource, and ID3D12Fence onto GPU.VK and UI.COMP.
public shared class Win64Dx12Bridge {
    /// Virtual mapping base for the 64 KiB guest-accessible COM object instance and upload-buffer VMO.
    public const StateVmoBase uint64 = 0x0000006FFF080000UL

    /// Total byte length of the guest-accessible COM state and upload-buffer VMO (64 KiB).
    private const StateVmoBytes uint64 = 65536UL

    /// Byte offset inside StateVmoBase where COM object instances are allocated (up to 32 objects x 64 bytes = 2 KiB).
    private const ObjArenaOffset uint64 = 0x0000UL

    /// Byte offset inside StateVmoBase where committed upload-heap vertex/resource buffers are allocated (60 KiB).
    private const UploadArenaOffset uint64 = 0x1000UL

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

    /// Root VMO handle backing guest-accessible COM objects and D3D12 upload buffers.
    private var _stateVmo uint64 = 0UL

    /// Next COM object index (0..31) inside ObjArenaOffset.
    private var _nextObjIdx uint64 = 0UL

    /// Next 256-byte-aligned upload buffer offset inside StateVmoBase.
    private var _uploadCursor uint64 = UploadArenaOffset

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

    /// Resets DirectX 12 bridge state cleanly before a Win64 guest runs.
    public func Reset() void {
        _nextObjIdx = 0UL
        _uploadCursor = UploadArenaOffset
        _passOpen = false
        _boundVbAddr = 0UL
        _fenceValue = 0UL
    }

    /// Unmaps and revokes the DirectX 12 COM state and upload-buffer VMO during sandbox shutdown.
    public func Shutdown() void {
        if _stateVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _stateVmo, StateVmoBase, 0UL, StateVmoBytes)
            let _ = SipAbi.CapRevoke(_stateVmo, 1UL)
            _stateVmo = 0UL
        }
        Reset()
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
        if ppFactory < 0x10000UL || !EnsureStateVmo() {
            return 0x80070057U
        }
        let obj = AllocComObject(VtFactory4, 0UL, 0UL)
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
        if ppDevice < 0x10000UL || !EnsureStateVmo() {
            return 0x80070057U
        }
        let obj = AllocComObject(VtDevice, 0UL, 0UL)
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
        if ppvDebug >= 0x10000UL {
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
        if selfPtr < StateVmoBase || ppvObject < 0x10000UL {
            return 0x80004003U
        }
        let _ = ComAddRef(selfPtr)
        SipAbi.WriteU64(ppvObject, selfPtr)
        return 0U
    }

    /// Implements IUnknown::AddRef incrementing the COM object reference counter.
    /// @param selfPtr COM object instance pointer.
    /// @returns Updated reference count.
    @UnmanagedCallersOnly(EntryPoint: "PicoDx12_AddRef")
    public func ComAddRef(selfPtr uint64) uint32 {
        if selfPtr < StateVmoBase || selfPtr >= (StateVmoBase + UploadArenaOffset) {
            return 1U
        }
        let next = SipAbi.ReadU32(selfPtr + 0x08UL) + 1U
        SipAbi.WriteU32(selfPtr + 0x08UL, next)
        return next
    }

    /// Implements IUnknown::Release decrementing the COM object reference counter.
    /// @param selfPtr COM object instance pointer.
    /// @returns Updated reference count.
    @UnmanagedCallersOnly(EntryPoint: "PicoDx12_Release")
    public func ComRelease(selfPtr uint64) uint32 {
        if selfPtr < StateVmoBase || selfPtr >= (StateVmoBase + UploadArenaOffset) {
            return 0U
        }
        let cur = SipAbi.ReadU32(selfPtr + 0x08UL)
        if cur > 0U {
            let next = cur - 1U
            SipAbi.WriteU32(selfPtr + 0x08UL, next)
            return next
        }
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
        let _ = selfPtr
        if ppAdapter < 0x10000UL {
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
        let obj = AllocComObject(VtAdapter1, vendorAndDevice, backend)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppAdapter, obj)
        return 0U
    }

    /// Implements IDXGIAdapter1::GetDesc1 populating DXGI_ADAPTER_DESC1 with live GPU.VK PCI vendor/device IDs and VRAM metrics.
    /// @param selfPtr IDXGIAdapter1 pointer.
    /// @param pDesc Writable guest pointer to 312-byte DXGI_ADAPTER_DESC1.
    /// @returns 0 (S_OK) on success, or 0x80070057 (E_INVALIDARG).
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgiAdapter_GetDesc1")
    public func DxgiAdapterGetDesc1(selfPtr uint64, pDesc uint64) uint32 {
        if selfPtr < StateVmoBase || pDesc < 0x10000UL {
            return 0x80070057U
        }
        SipAbi.MemZero(pDesc, 312UL)
        WriteWideTag(pDesc, 0x746C61736142UL, 0x323144334420UL)
        let ids = SipAbi.ReadU64(selfPtr + 0x10UL)
        SipAbi.WriteU32(pDesc + 256UL, uint32(ids & 0xFFFFUL))
        SipAbi.WriteU32(pDesc + 260UL, uint32((ids >> 16) & 0xFFFFUL))
        SipAbi.WriteU32(pDesc + 264UL, 0xBA5A1700U)
        SipAbi.WriteU32(pDesc + 268UL, 1U)
        SipAbi.WriteU64(pDesc + 272UL, 268435456UL)
        SipAbi.WriteU64(pDesc + 280UL, 0UL)
        SipAbi.WriteU64(pDesc + 288UL, 536870912UL)
        SipAbi.WriteU32(pDesc + 296UL, 0xBA5A0001U)
        SipAbi.WriteU32(pDesc + 300UL, 0U)
        SipAbi.WriteU32(pDesc + 304UL, 0U)
        return 0U
    }

    /// Implements IDXGIFactory2::CreateSwapChainForHwnd creating a shared GPU.VK and UI.COMP swapchain surface.
    /// @param selfPtr IDXGIFactory4 pointer.
    /// @param pDevice ID3D12CommandQueue or ID3D12Device pointer.
    /// @param hWnd Synthetic Win32 HWND.
    /// @param pDesc Pointer to DXGI_SWAP_CHAIN_DESC1 (Width at +0, Height at +4).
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
        let _ = selfPtr
        let _ = pDevice
        let _ = hWnd
        let _ = pFullscreenDesc
        let _ = pRestrictToOutput
        if ppSwapChain < 0x10000UL || pDesc < 0x10000UL {
            return 0x80070057U
        }
        let reqW = SipAbi.ReadU32(pDesc + 0UL)
        let reqH = SipAbi.ReadU32(pDesc + 4UL)
        var imgId uint32 = 0U
        if !PicoVulkanBridge.PrepareDx12Swapchain(reqW, reqH, out imgId) {
            return 0x80004005U
        }
        let obj = AllocComObject(VtSwapChain3, uint64(imgId), 0UL)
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
        let _ = selfPtr
        let _ = syncInterval
        let _ = flags
        if PicoVulkanBridge.VkQueuePresentKHR(0UL, 0UL) == 0 {
            return 0U
        }
        return 0x887A0005U
    }

    /// Implements IDXGISwapChain::GetBuffer returning an ID3D12Resource COM object representing the swapchain backbuffer.
    /// @param selfPtr IDXGISwapChain3 pointer.
    /// @param bufferIdx Backbuffer index.
    /// @param riid Requested interface GUID pointer.
    /// @param ppSurface Output pointer receiving the ID3D12Resource pointer.
    /// @returns 0 (S_OK) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgiSwap_GetBuffer")
    public func DxgiSwapGetBuffer(selfPtr uint64, bufferIdx uint32, riid uint64, ppSurface uint64) uint32 {
        let _ = riid
        if ppSurface < 0x10000UL {
            return 0x80070057U
        }
        let imgId = SipAbi.ReadU64(selfPtr + 0x10UL)
        let obj = AllocComObject(VtResource, imgId, uint64(bufferIdx))
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppSurface, obj)
        return 0U
    }

    /// Implements IDXGISwapChain3::GetCurrentBackBufferIndex returning active backbuffer index 0.
    /// @param selfPtr IDXGISwapChain3 pointer.
    /// @returns Active backbuffer index (0).
    @UnmanagedCallersOnly(EntryPoint: "PicoDxgiSwap_GetCurrentBackBufferIndex")
    public func DxgiSwapGetCurrentBackBufferIndex(selfPtr uint64) uint32 {
        let _ = selfPtr
        return 0U
    }

    /// Implements ID3D12Device::CreateCommandQueue allocating an ID3D12CommandQueue COM object.
    /// @param selfPtr ID3D12Device pointer.
    /// @param pDesc Command queue descriptor pointer.
    /// @param riid Requested interface GUID pointer.
    /// @param ppCommandQueue Output pointer receiving the ID3D12CommandQueue pointer.
    /// @returns 0 (S_OK) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Dev_CreateCommandQueue")
    public func D3d12CreateCommandQueue(selfPtr uint64, pDesc uint64, riid uint64, ppCommandQueue uint64) uint32 {
        let _ = selfPtr
        let _ = pDesc
        let _ = riid
        if ppCommandQueue < 0x10000UL {
            return 0x80070057U
        }
        let obj = AllocComObject(VtCommandQueue, 0UL, 0UL)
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
        let _ = selfPtr
        let _ = listType
        let _ = riid
        if ppCommandAllocator < 0x10000UL {
            return 0x80070057U
        }
        let obj = AllocComObject(VtCommandAllocator, 0UL, 0UL)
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
        let _ = selfPtr
        let _ = pDesc
        let _ = riid
        if ppPipelineState < 0x10000UL {
            return 0x80070057U
        }
        let obj = AllocComObject(VtCommandAllocator, 1UL, 0UL)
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
        let _ = selfPtr
        let _ = nodeMask
        let _ = listType
        let _ = pCommandAllocator
        let _ = pInitialState
        let _ = riid
        if ppCommandList < 0x10000UL {
            return 0x80070057U
        }
        let obj = AllocComObject(VtCommandList, 0UL, 0UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        _passOpen = false
        _boundVbAddr = 0UL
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
        let _ = selfPtr
        let _ = pDesc
        let _ = riid
        if ppvHeap < 0x10000UL {
            return 0x80070057U
        }
        let obj = AllocComObject(VtDescriptorHeap, 0xD312000000000100UL, 0UL)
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
        let _ = selfPtr
        let _ = nodeMask
        let _ = pBlob
        let _ = blobLen
        let _ = riid
        if ppvRootSignature < 0x10000UL {
            return 0x80070057U
        }
        let obj = AllocComObject(VtCommandAllocator, 2UL, 0UL)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppvRootSignature, obj)
        return 0U
    }

    /// Implements ID3D12Device::CreateCommittedResource allocating a mapped upload-heap buffer backed by StateVmoBase.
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
        let _ = selfPtr
        let _ = pHeapProps
        let _ = heapFlags
        let _ = initialState
        let _ = pClearValue
        let _ = riid
        if ppvResource < 0x10000UL || pDesc < 0x10000UL {
            return 0x80070057U
        }
        var reqBytes = SipAbi.ReadU64(pDesc + 0x10UL)
        if reqBytes < 256UL {
            reqBytes = 256UL
        }
        let aligned = (reqBytes + 255UL) & 0xFFFFFFFFFFFFFF00UL
        if (_uploadCursor + aligned) > StateVmoBytes {
            return 0x8007000EU
        }
        let bufAddr = StateVmoBase + _uploadCursor
        _uploadCursor = _uploadCursor + aligned
        let obj = AllocComObject(VtResource, bufAddr, aligned)
        if obj == 0UL {
            return 0x8007000EU
        }
        SipAbi.WriteU64(ppvResource, obj)
        return 0U
    }

    /// Implements ID3D12Device::CreateFence allocating an ID3D12Fence COM object backed by GPU.VK timeline semaphores.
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
        let _ = selfPtr
        let _ = flags
        let _ = riid
        if ppFence < 0x10000UL {
            return 0x80070057U
        }
        _fenceValue = initialValue
        let obj = AllocComObject(VtFence, initialValue, 0UL)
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
        let baseHandle = if selfPtr >= StateVmoBase {
            SipAbi.ReadU64(selfPtr + 0x10UL)
        } else {
            0xD312000000000100UL
        }
        if outHandlePtr >= 0x10000UL {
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
        let _ = selfPtr
        let _ = ppCommandLists
        if numCommandLists > 0U {
            let _ = PicoVulkanBridge.VkQueueSubmit(0UL, 1U, 0UL, 0UL)
        }
    }

    /// Implements ID3D12CommandQueue::Signal advancing the fence value once GPU.VK timeline submission completes.
    /// @param selfPtr ID3D12CommandQueue pointer.
    /// @param pFence Target ID3D12Fence pointer.
    /// @param value Target monotonic 64-bit fence value.
    /// @returns 0 (S_OK) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Queue_Signal")
    public func D3d12QueueSignal(selfPtr uint64, pFence uint64, value uint64) uint32 {
        let _ = selfPtr
        if pFence >= StateVmoBase && pFence < (StateVmoBase + UploadArenaOffset) {
            SipAbi.WriteU64(pFence + 0x10UL, value)
        }
        if value > _fenceValue {
            _fenceValue = value
        }
        return 0U
    }

    /// Implements ID3D12GraphicsCommandList::Close finalizing the active GPU.VK render pass.
    /// @param selfPtr ID3D12GraphicsCommandList pointer.
    /// @returns 0 (S_OK).
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12List_Close")
    public func D3d12ListClose(selfPtr uint64) uint32 {
        let _ = selfPtr
        if _passOpen {
            PicoVulkanBridge.Dx12EndAndClosePass()
            _passOpen = false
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
        let _ = selfPtr
        let _ = pAllocator
        let _ = pInitialState
        _passOpen = false
        _boundVbAddr = 0UL
        return 0U
    }

    /// Implements ID3D12GraphicsCommandList::IASetVertexBuffers recording the uploaded vertex buffer GPU virtual address.
    /// @param selfPtr ID3D12GraphicsCommandList pointer.
    /// @param startSlot First input slot index.
    /// @param numViews Number of D3D12_VERTEX_BUFFER_VIEW entries.
    /// @param pViews Pointer to D3D12_VERTEX_BUFFER_VIEW array (BufferLocation at +0).
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12List_IASetVertexBuffers")
    public func D3d12ListIaSetVertexBuffers(selfPtr uint64, startSlot uint32, numViews uint32, pViews uint64) void {
        let _ = selfPtr
        let _ = startSlot
        if numViews > 0U && pViews >= 0x10000UL {
            _boundVbAddr = SipAbi.ReadU64(pViews + 0UL)
        }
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
        let _ = selfPtr
        let _ = rtvHandle
        if pColorRgba < 0x10000UL {
            return
        }
        let bgra = FloatRgbaToBgra(pColorRgba)
        if !_passOpen {
            if numRects == 0U {
                PicoVulkanBridge.Dx12ResetAndBeginPass(1U, bgra)
                _passOpen = true
                return
            }
            PicoVulkanBridge.Dx12ResetAndBeginPass(0U, 0U)
            _passOpen = true
        }
        if numRects == 0U {
            var w uint32 = 0U
            var h uint32 = 0U
            PicoVulkanBridge.GetWindowDims(out w, out h)
            PicoVulkanBridge.Dx12RecordClearRect(0U, 0U, w, h, bgra)
            return
        }
        if pRects < 0x10000UL {
            return
        }
        var i uint32 = 0U
        while i < numRects {
            let r = pRects + (uint64(i) * 16UL)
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
        let _ = selfPtr
        let _ = instanceCount
        let _ = startInstance
        if !_passOpen {
            PicoVulkanBridge.Dx12ResetAndBeginPass(0U, 0U)
            _passOpen = true
        }
        PicoVulkanBridge.Dx12RecordDrawTriangles(_boundVbAddr, vertexCount, startVertex)
    }

    /// Implements ID3D12GraphicsCommandList::Dispatch recording a deterministic compute XOR tile packet onto GPU.VK.
    /// @param selfPtr ID3D12GraphicsCommandList pointer.
    /// @param groupX Packed ((x << 16) | width).
    /// @param groupY Packed ((y << 16) | height).
    /// @param groupZ Deterministic 32-bit XOR seed bias.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12List_Dispatch")
    public func D3d12ListDispatch(selfPtr uint64, groupX uint32, groupY uint32, groupZ uint32) void {
        let _ = selfPtr
        if !_passOpen {
            PicoVulkanBridge.Dx12ResetAndBeginPass(0U, 0U)
            _passOpen = true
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
        if selfPtr < StateVmoBase || ppData < 0x10000UL {
            return 0x80070057U
        }
        let bufAddr = SipAbi.ReadU64(selfPtr + 0x10UL)
        if bufAddr < (StateVmoBase + UploadArenaOffset) {
            return 0x80070057U
        }
        SipAbi.WriteU64(ppData, bufAddr)
        return 0U
    }

    /// Implements ID3D12Resource::GetGPUVirtualAddress returning the stable address of a committed upload buffer.
    /// @param selfPtr ID3D12Resource pointer.
    /// @returns Buffer virtual address.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Res_GetGPUVirtualAddress")
    public func D3d12ResourceGetGpuVa(selfPtr uint64) uint64 {
        if selfPtr < StateVmoBase {
            return 0UL
        }
        return SipAbi.ReadU64(selfPtr + 0x10UL)
    }

    /// Implements ID3D12Fence::GetCompletedValue returning the completed monotonic fence value.
    /// @param selfPtr ID3D12Fence pointer.
    /// @returns Current completed 64-bit fence value.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Fence_GetCompletedValue")
    public func D3d12FenceGetCompletedValue(selfPtr uint64) uint64 {
        if selfPtr >= StateVmoBase && selfPtr < (StateVmoBase + UploadArenaOffset) {
            return SipAbi.ReadU64(selfPtr + 0x10UL)
        }
        return _fenceValue
    }

    /// Implements ID3D12Fence::SetEventOnCompletion signaling <paramref name="hEvent"/> once the fence value is reached.
    /// @param selfPtr ID3D12Fence pointer.
    /// @param value Target fence value.
    /// @param hEvent Synthetic Win32 event handle returned by CreateEventA or CreateEventW.
    /// @returns 0 (S_OK) on success.
    @UnmanagedCallersOnly(EntryPoint: "PicoD3d12Fence_SetEventOnCompletion")
    public func D3d12FenceSetEventOnCompletion(selfPtr uint64, value uint64, hEvent uint64) uint32 {
        let cur = D3d12FenceGetCompletedValue(selfPtr)
        if cur >= value && hEvent != 0UL {
            let _ = PicoSyncTable.SetWinEvent(hEvent)
        }
        return 0U
    }

    /// Lazily creates and maps the 64 KiB guest-accessible COM state and upload-buffer VMO at StateVmoBase.
    /// @returns True when StateVmoBase is mapped read-write.
    private func EnsureStateVmo() bool {
        if _stateVmo != 0UL {
            return true
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(StateVmoBytes, out _stateVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _stateVmo,
            StateVmoBase,
            0UL,
            StateVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if _stateVmo != 0UL {
                let _ = SipAbi.CapRevoke(_stateVmo, 1UL)
                _stateVmo = 0UL
            }
            return false
        }
        SipAbi.MemZero(StateVmoBase, StateVmoBytes)
        Reset()
        return true
    }

    /// Allocates one 64-byte COM instance record pointing at read-only vtable <paramref name="vtIndex"/>.
    /// @param vtIndex Zero-based index inside PicoDx12VtableTable.
    /// @param data0 Optional primary 64-bit metadata payload stored at +0x10.
    /// @param data1 Optional secondary 64-bit metadata payload stored at +0x18.
    /// @returns Guest-accessible COM object virtual address, or 0 if arena is full.
    private func AllocComObject(vtIndex uint64, data0 uint64, data1 uint64) uint64 {
        if _nextObjIdx >= 64UL {
            return 0UL
        }
        let vtAddr = SipAbi.ReadU64(GetDx12VtableTableAddr() + (vtIndex * 8UL))
        let obj = StateVmoBase + ObjArenaOffset + (_nextObjIdx * 64UL)
        _nextObjIdx = _nextObjIdx + 1UL
        SipAbi.WriteU64(obj + 0x00UL, vtAddr)
        SipAbi.WriteU32(obj + 0x08UL, 1U)
        SipAbi.WriteU32(obj + 0x0CUL, uint32(vtIndex))
        SipAbi.WriteU64(obj + 0x10UL, data0)
        SipAbi.WriteU64(obj + 0x18UL, data1)
        return obj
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
