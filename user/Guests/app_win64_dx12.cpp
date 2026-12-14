#include <stddef.h>
#include <stdint.h>

typedef void (*InitFn)(void);

#pragma section(".CRT$XCA", read)
#pragma section(".CRT$XCU", read)
#pragma section(".CRT$XCZ", read)
__declspec(allocate(".CRT$XCA")) static InitFn g_crt_xca[1] = {nullptr};
__declspec(allocate(".CRT$XCZ")) static InitFn g_crt_xcz[1] = {nullptr};

struct GUID {
    uint32_t d1;
    uint16_t d2;
    uint16_t d3;
    uint8_t d4[8];
};

struct LUID {
    uint32_t low;
    int32_t high;
};

struct DXGI_ADAPTER_DESC1 {
    uint16_t Description[128];
    uint32_t VendorId;
    uint32_t DeviceId;
    uint32_t SubSysId;
    uint32_t Revision;
    uint64_t DedicatedVideoMemory;
    uint64_t DedicatedSystemMemory;
    uint64_t SharedSystemMemory;
    LUID AdapterLuid;
    uint32_t Flags;
};

struct DXGI_SWAP_CHAIN_DESC1 {
    uint32_t Width;
    uint32_t Height;
    uint32_t Format;
    int32_t Stereo;
    uint32_t SampleCount;
    uint32_t SampleQuality;
    uint32_t BufferUsage;
    uint32_t BufferCount;
    uint32_t Scaling;
    uint32_t SwapEffect;
    uint32_t AlphaMode;
    uint32_t Flags;
};

struct D3D12_CPU_DESCRIPTOR_HANDLE {
    uint64_t ptr;
};

struct D3D12_GPU_DESCRIPTOR_HANDLE {
    uint64_t ptr;
};

struct D3D12_RECT {
    int32_t left;
    int32_t top;
    int32_t right;
    int32_t bottom;
};

struct D3D12_HEAP_PROPERTIES {
    uint32_t Type;
    uint32_t CPUPageProperty;
    uint32_t MemoryPoolPreference;
    uint32_t CreationNodeMask;
    uint32_t VisibleNodeMask;
};

struct D3D12_RESOURCE_DESC {
    uint32_t Dimension;
    uint32_t Pad0;
    uint64_t Alignment;
    uint64_t Width;
    uint32_t Height;
    uint16_t DepthOrArraySize;
    uint16_t MipLevels;
    uint32_t Format;
    uint32_t SampleCount;
    uint32_t SampleQuality;
    uint32_t Layout;
    uint32_t Flags;
};

struct D3D12_VERTEX_BUFFER_VIEW {
    uint64_t BufferLocation;
    uint32_t SizeInBytes;
    uint32_t StrideInBytes;
};

struct Dx12Vertex {
    int32_t x;
    int32_t y;
    uint32_t bgra;
};

struct IUnknown {
    virtual uint32_t __stdcall QueryInterface(const GUID *riid, void **ppv) = 0;
    virtual uint32_t __stdcall AddRef() = 0;
    virtual uint32_t __stdcall Release() = 0;
};

struct IDXGIObject : IUnknown {
    virtual uint32_t __stdcall SetPrivateData(const GUID *, uint32_t, const void *) = 0;
    virtual uint32_t __stdcall SetPrivateDataInterface(const GUID *, const IUnknown *) = 0;
    virtual uint32_t __stdcall GetPrivateData(const GUID *, uint32_t *, void *) = 0;
    virtual uint32_t __stdcall GetParent(const GUID *, void **) = 0;
};

struct IDXGIAdapter1 : IDXGIObject {
    virtual uint32_t __stdcall EnumOutputs(uint32_t, void **) = 0;
    virtual uint32_t __stdcall GetDesc(void *) = 0;
    virtual uint32_t __stdcall CheckInterfaceSupport(const GUID *, void *) = 0;
    virtual uint32_t __stdcall GetDesc1(DXGI_ADAPTER_DESC1 *pDesc) = 0;
};

struct IDXGISwapChain3 : IDXGIObject {
    virtual uint32_t __stdcall GetDevice(const GUID *, void **) = 0;
    virtual uint32_t __stdcall Present(uint32_t SyncInterval, uint32_t Flags) = 0;
    virtual uint32_t __stdcall GetBuffer(uint32_t Buffer, const GUID *riid, void **ppSurface) = 0;
    virtual uint32_t __stdcall Slot10() = 0;
    virtual uint32_t __stdcall Slot11() = 0;
    virtual uint32_t __stdcall Slot12() = 0;
    virtual uint32_t __stdcall Slot13() = 0;
    virtual uint32_t __stdcall Slot14() = 0;
    virtual uint32_t __stdcall Slot15() = 0;
    virtual uint32_t __stdcall Slot16() = 0;
    virtual uint32_t __stdcall Slot17() = 0;
    virtual uint32_t __stdcall Slot18() = 0;
    virtual uint32_t __stdcall Slot19() = 0;
    virtual uint32_t __stdcall Slot20() = 0;
    virtual uint32_t __stdcall Slot21() = 0;
    virtual uint32_t __stdcall Slot22() = 0;
    virtual uint32_t __stdcall Slot23() = 0;
    virtual uint32_t __stdcall Slot24() = 0;
    virtual uint32_t __stdcall Slot25() = 0;
    virtual uint32_t __stdcall Slot26() = 0;
    virtual uint32_t __stdcall Slot27() = 0;
    virtual uint32_t __stdcall Slot28() = 0;
    virtual uint32_t __stdcall Slot29() = 0;
    virtual uint32_t __stdcall Slot30() = 0;
    virtual uint32_t __stdcall Slot31() = 0;
    virtual uint32_t __stdcall Slot32() = 0;
    virtual uint32_t __stdcall Slot33() = 0;
    virtual uint32_t __stdcall Slot34() = 0;
    virtual uint32_t __stdcall Slot35() = 0;
    virtual uint32_t __stdcall GetCurrentBackBufferIndex() = 0;
};

struct IDXGIFactory4 : IDXGIObject {
    virtual uint32_t __stdcall EnumAdapters(uint32_t, void **) = 0;
    virtual uint32_t __stdcall MakeWindowAssociation(void *, uint32_t) = 0;
    virtual uint32_t __stdcall GetWindowAssociation(void **) = 0;
    virtual uint32_t __stdcall CreateSwapChain(IUnknown *, void *, void **) = 0;
    virtual uint32_t __stdcall CreateSoftwareAdapter(void *, void **) = 0;
    virtual uint32_t __stdcall EnumAdapters1(uint32_t Adapter, IDXGIAdapter1 **ppAdapter) = 0;
    virtual int32_t __stdcall IsCurrent() = 0;
    virtual int32_t __stdcall IsWindowedStereoEnabled() = 0;
    virtual uint32_t __stdcall CreateSwapChainForHwnd(
        IUnknown *pDevice,
        void *hWnd,
        const DXGI_SWAP_CHAIN_DESC1 *pDesc,
        const void *pFullscreenDesc,
        void *pRestrictToOutput,
        IDXGISwapChain3 **ppSwapChain
    ) = 0;
};

struct ID3D12Object : IUnknown {
    virtual uint32_t __stdcall GetPrivateData(const GUID *, uint32_t *, void *) = 0;
    virtual uint32_t __stdcall SetPrivateData(const GUID *, uint32_t, const void *) = 0;
    virtual uint32_t __stdcall SetPrivateDataInterface(const GUID *, const IUnknown *) = 0;
    virtual uint32_t __stdcall SetName(const uint16_t *) = 0;
};

struct ID3D12DeviceChild : ID3D12Object {
    virtual uint32_t __stdcall GetDevice(const GUID *, void **) = 0;
};

struct ID3D12Resource : ID3D12DeviceChild {
    virtual uint32_t __stdcall Map(uint32_t Subresource, const void *pReadRange, void **ppData) = 0;
    virtual void __stdcall Unmap(uint32_t Subresource, const void *pWrittenRange) = 0;
    virtual uint32_t __stdcall GetDesc() = 0;
    virtual uint64_t __stdcall GetGPUVirtualAddress() = 0;
};

struct ID3D12Fence : ID3D12DeviceChild {
    virtual uint64_t __stdcall GetCompletedValue() = 0;
    virtual uint32_t __stdcall SetEventOnCompletion(uint64_t Value, void *hEvent) = 0;
    virtual uint32_t __stdcall Signal(uint64_t Value) = 0;
};

struct ID3D12DescriptorHeap : ID3D12DeviceChild {
    virtual uint32_t __stdcall GetDesc() = 0;
    virtual D3D12_CPU_DESCRIPTOR_HANDLE __stdcall GetCPUDescriptorHandleForHeapStart() = 0;
    virtual D3D12_GPU_DESCRIPTOR_HANDLE __stdcall GetGPUDescriptorHandleForHeapStart() = 0;
};

struct ID3D12CommandAllocator : ID3D12DeviceChild {
    virtual uint32_t __stdcall Reset() = 0;
};

struct ID3D12GraphicsCommandList : ID3D12DeviceChild {
    virtual uint32_t __stdcall GetType() = 0;
    virtual uint32_t __stdcall Close() = 0;
    virtual uint32_t __stdcall Reset(ID3D12CommandAllocator *pAllocator, IUnknown *pInitialState) = 0;
    virtual void __stdcall ClearState(IUnknown *) = 0;
    virtual void __stdcall DrawInstanced(uint32_t vcnt, uint32_t icnt, uint32_t sv, uint32_t si) = 0;
    virtual void __stdcall Slot13() = 0;
    virtual void __stdcall Dispatch(uint32_t gx, uint32_t gy, uint32_t gz) = 0;
    virtual void __stdcall Slot15() = 0;
    virtual void __stdcall Slot16() = 0;
    virtual void __stdcall Slot17() = 0;
    virtual void __stdcall Slot18() = 0;
    virtual void __stdcall Slot19() = 0;
    virtual void __stdcall IASetPrimitiveTopology(uint32_t topo) = 0;
    virtual void __stdcall RSSetViewports(uint32_t n, const void *vp) = 0;
    virtual void __stdcall RSSetScissorRects(uint32_t n, const D3D12_RECT *r) = 0;
    virtual void __stdcall Slot23() = 0;
    virtual void __stdcall Slot24() = 0;
    virtual void __stdcall SetPipelineState(IUnknown *pso) = 0;
    virtual void __stdcall ResourceBarrier(uint32_t n, const void *b) = 0;
    virtual void __stdcall Slot27() = 0;
    virtual void __stdcall Slot28() = 0;
    virtual void __stdcall Slot29() = 0;
    virtual void __stdcall SetGraphicsRootSignature(IUnknown *rs) = 0;
    virtual void __stdcall Slot31() = 0;
    virtual void __stdcall Slot32() = 0;
    virtual void __stdcall Slot33() = 0;
    virtual void __stdcall Slot34() = 0;
    virtual void __stdcall Slot35() = 0;
    virtual void __stdcall Slot36() = 0;
    virtual void __stdcall Slot37() = 0;
    virtual void __stdcall Slot38() = 0;
    virtual void __stdcall Slot39() = 0;
    virtual void __stdcall Slot40() = 0;
    virtual void __stdcall Slot41() = 0;
    virtual void __stdcall Slot42() = 0;
    virtual void __stdcall Slot43() = 0;
    virtual void __stdcall IASetVertexBuffers(uint32_t slot, uint32_t n, const D3D12_VERTEX_BUFFER_VIEW *views) = 0;
    virtual void __stdcall Slot45() = 0;
    virtual void __stdcall OMSetRenderTargets(uint32_t n, const D3D12_CPU_DESCRIPTOR_HANDLE *rtvs, int32_t single, const void *dsv) = 0;
    virtual void __stdcall Slot47() = 0;
    virtual void __stdcall ClearRenderTargetView(D3D12_CPU_DESCRIPTOR_HANDLE rtv, const float rgba[4], uint32_t nRects, const D3D12_RECT *rects) = 0;
};

struct ID3D12CommandQueue : ID3D12DeviceChild {
    virtual void __stdcall Slot8() = 0;
    virtual void __stdcall Slot9() = 0;
    virtual void __stdcall ExecuteCommandLists(uint32_t n, ID3D12GraphicsCommandList *const *lists) = 0;
    virtual void __stdcall Slot11() = 0;
    virtual void __stdcall Slot12() = 0;
    virtual void __stdcall Slot13() = 0;
    virtual uint32_t __stdcall Signal(ID3D12Fence *pFence, uint64_t Value) = 0;
};

struct ID3D12Device : ID3D12Object {
    virtual uint32_t __stdcall GetNodeCount() = 0;
    virtual uint32_t __stdcall CreateCommandQueue(const void *desc, const GUID *riid, void **pp) = 0;
    virtual uint32_t __stdcall CreateCommandAllocator(uint32_t type, const GUID *riid, void **pp) = 0;
    virtual uint32_t __stdcall CreateGraphicsPipelineState(const void *desc, const GUID *riid, void **pp) = 0;
    virtual uint32_t __stdcall CreateComputePipelineState(const void *desc, const GUID *riid, void **pp) = 0;
    virtual uint32_t __stdcall CreateCommandList(uint32_t mask, uint32_t type, ID3D12CommandAllocator *alloc, IUnknown *pso, const GUID *riid, void **pp) = 0;
    virtual uint32_t __stdcall CheckFeatureSupport(uint32_t, void *, uint32_t) = 0;
    virtual uint32_t __stdcall CreateDescriptorHeap(const void *desc, const GUID *riid, void **pp) = 0;
    virtual uint32_t __stdcall GetDescriptorHandleIncrementSize(uint32_t type) = 0;
    virtual uint32_t __stdcall CreateRootSignature(uint32_t mask, const void *blob, size_t len, const GUID *riid, void **pp) = 0;
    virtual void __stdcall Slot17() = 0;
    virtual void __stdcall Slot18() = 0;
    virtual void __stdcall Slot19() = 0;
    virtual void __stdcall CreateRenderTargetView(ID3D12Resource *res, const void *desc, D3D12_CPU_DESCRIPTOR_HANDLE dest) = 0;
    virtual void __stdcall Slot21() = 0;
    virtual void __stdcall Slot22() = 0;
    virtual void __stdcall Slot23() = 0;
    virtual void __stdcall Slot24() = 0;
    virtual uint32_t __stdcall Slot25() = 0;
    virtual uint32_t __stdcall Slot26() = 0;
    virtual uint32_t __stdcall CreateCommittedResource(
        const D3D12_HEAP_PROPERTIES *heapProps,
        uint32_t heapFlags,
        const D3D12_RESOURCE_DESC *desc,
        uint32_t initState,
        const void *clearVal,
        const GUID *riid,
        void **pp
    ) = 0;
    virtual uint32_t __stdcall Slot28() = 0;
    virtual uint32_t __stdcall Slot29() = 0;
    virtual uint32_t __stdcall Slot30() = 0;
    virtual uint32_t __stdcall Slot31() = 0;
    virtual uint32_t __stdcall Slot32() = 0;
    virtual uint32_t __stdcall Slot33() = 0;
    virtual uint32_t __stdcall Slot34() = 0;
    virtual uint32_t __stdcall Slot35() = 0;
    virtual uint32_t __stdcall CreateFence(uint64_t initialValue, uint32_t flags, const GUID *riid, void **pp) = 0;
};

extern "C" {
__declspec(dllimport) uint32_t MathGetInitOrder(void);
__declspec(dllimport) uint32_t MathGetDetachCount(void);
__declspec(dllimport) uint32_t EngineGetInitOrder(void);
__declspec(dllimport) uint32_t EngineBuildDx12Triangle(Dx12Vertex *out3, uint32_t seed);
__declspec(dllimport) uint32_t EngineForwardedScale(uint32_t x);

__declspec(dllimport) uint32_t CreateDXGIFactory2(uint32_t flags, const GUID *riid, void **ppFactory);
__declspec(dllimport) uint32_t D3D12CreateDevice(IUnknown *pAdapter, uint32_t minFeatureLevel, const GUID *riid, void **ppDevice);

__declspec(dllimport) void *CreateWindowExW(uint32_t, const uint16_t *, const uint16_t *, uint32_t, int32_t, int32_t, int32_t, int32_t, void *, void *, void *, void *);
__declspec(dllimport) int32_t DestroyWindow(void *hwnd);

__declspec(dllimport) void *LoadLibraryW(const uint16_t *name);
__declspec(dllimport) void *GetModuleHandleW(const uint16_t *name);
__declspec(dllimport) void *GetProcAddress(void *mod, const char *name);
__declspec(dllimport) int32_t FreeLibrary(void *mod);
__declspec(dllimport) void *CreateEventW(void *attr, int32_t manualReset, int32_t initialState, const uint16_t *name);
__declspec(dllimport) uint32_t WaitForSingleObject(void *handle, uint32_t ms);
__declspec(dllimport) int32_t CloseHandle(void *handle);
__declspec(dllimport) void *CreateFileA(const char *path, uint32_t access, uint32_t share, void *sa, uint32_t disp, uint32_t flags, void *tmpl);
__declspec(dllimport) int32_t WriteFile(void *h, const void *buf, uint32_t len, uint32_t *written, void *ov);
__declspec(dllimport) int32_t ReadFile(void *h, void *buf, uint32_t len, uint32_t *rd, void *ov);
__declspec(dllimport) void *GetStdHandle(uint32_t id);
__declspec(dllimport) void ExitProcess(uint32_t code);
}

static uint32_t g_exe_ctor_stamp = 0;

struct ExeCtor {
    ExeCtor() {
        if (MathGetInitOrder() == 1u && EngineGetInitOrder() == 2u) {
            g_exe_ctor_stamp = 3u;
        }
    }
};

static ExeCtor g_exe_ctor;

extern "C" void WinMainCRTStartup(void) {
    for (InitFn *fn = g_crt_xca + 1; fn < g_crt_xcz; ++fn) {
        if (*fn) {
            (*fn)();
        }
    }

    if (g_exe_ctor_stamp != 3u) {
        ExitProcess(10u);
    }

    uint32_t fwd = EngineForwardedScale(11u);
    if (fwd != 96u) {
        ExitProcess(11u);
    }

    static const uint16_t kAddonName[] = {'a','d','d','o','n','c','p','.','d','l','l',0};
    void *hAddon = LoadLibraryW(kAddonName);
    if (!hAddon || GetModuleHandleW(kAddonName) != hAddon) {
        ExitProcess(12u);
    }
    using AddonFn = uint32_t (*)(uint32_t);
    AddonFn fnTransform = reinterpret_cast<AddonFn>(GetProcAddress(hAddon, "AddonTransform"));
    AddonFn fnOrdinal = reinterpret_cast<AddonFn>(GetProcAddress(hAddon, reinterpret_cast<const char *>(2ULL)));
    if (!fnTransform || !fnOrdinal) {
        ExitProcess(13u);
    }
    uint32_t add1 = fnTransform(5u);
    uint32_t add2 = fnOrdinal(0x0042u);
    if (FreeLibrary(hAddon) == 0 || MathGetDetachCount() != 1u) {
        ExitProcess(14u);
    }

    Dx12Vertex verts[3];
    uint32_t score = EngineBuildDx12Triangle(verts, 13u);

    static const uint16_t kCls[] = {'D','X','1','2',0};
    static const uint16_t kTitle[] = {'W','I','N','6','4','.','D','X','1','2',0};
    void *hwnd = CreateWindowExW(0u, kCls, kTitle, 0u, 268, 148, 236, 172, nullptr, nullptr, nullptr, nullptr);
    if (!hwnd) {
        ExitProcess(15u);
    }

    GUID dummyGuid = {};
    IDXGIFactory4 *factory = nullptr;
    IDXGIAdapter1 *adapter = nullptr;
    ID3D12Device *device = nullptr;
    ID3D12CommandQueue *queue = nullptr;
    IDXGISwapChain3 *swap = nullptr;
    ID3D12DescriptorHeap *rtvHeap = nullptr;
    ID3D12Resource *backBuf = nullptr;
    ID3D12CommandAllocator *alloc = nullptr;
    IUnknown *rootSig = nullptr;
    IUnknown *pso = nullptr;
    ID3D12Resource *vbRes = nullptr;
    ID3D12GraphicsCommandList *cmdList = nullptr;
    ID3D12Fence *fence = nullptr;

    if (CreateDXGIFactory2(0u, &dummyGuid, reinterpret_cast<void **>(&factory)) != 0u || !factory) {
        ExitProcess(16u);
    }
    if (factory->EnumAdapters1(0u, &adapter) != 0u || !adapter) {
        ExitProcess(17u);
    }
    DXGI_ADAPTER_DESC1 desc1 = {};
    if (adapter->GetDesc1(&desc1) != 0u || desc1.VendorId == 0u || desc1.DedicatedVideoMemory < 268435456ULL) {
        ExitProcess(18u);
    }
    if (D3D12CreateDevice(adapter, 0xB000u, &dummyGuid, reinterpret_cast<void **>(&device)) != 0u || !device) {
        ExitProcess(19u);
    }
    uint32_t dummyDesc[16] = {};
    if (device->CreateCommandQueue(dummyDesc, &dummyGuid, reinterpret_cast<void **>(&queue)) != 0u || !queue) {
        ExitProcess(20u);
    }

    DXGI_SWAP_CHAIN_DESC1 scDesc = {};
    scDesc.Width = 236u;
    scDesc.Height = 172u;
    scDesc.Format = 87u;
    scDesc.SampleCount = 1u;
    scDesc.BufferCount = 2u;
    if (factory->CreateSwapChainForHwnd(queue, hwnd, &scDesc, nullptr, nullptr, &swap) != 0u || !swap) {
        ExitProcess(21u);
    }
    if (swap->GetCurrentBackBufferIndex() != 0u) {
        ExitProcess(22u);
    }
    if (device->CreateDescriptorHeap(dummyDesc, &dummyGuid, reinterpret_cast<void **>(&rtvHeap)) != 0u ||
        device->GetDescriptorHandleIncrementSize(2u) != 32u ||
        swap->GetBuffer(0u, &dummyGuid, reinterpret_cast<void **>(&backBuf)) != 0u) {
        ExitProcess(23u);
    }
    D3D12_CPU_DESCRIPTOR_HANDLE rtvHandle = rtvHeap->GetCPUDescriptorHandleForHeapStart();
    if (rtvHandle.ptr == 0ULL) {
        ExitProcess(24u);
    }
    device->CreateRenderTargetView(backBuf, nullptr, rtvHandle);

    if (device->CreateCommandAllocator(0u, &dummyGuid, reinterpret_cast<void **>(&alloc)) != 0u ||
        device->CreateRootSignature(0u, dummyDesc, 16u, &dummyGuid, reinterpret_cast<void **>(&rootSig)) != 0u ||
        device->CreateGraphicsPipelineState(dummyDesc, &dummyGuid, reinterpret_cast<void **>(&pso)) != 0u) {
        ExitProcess(25u);
    }

    D3D12_HEAP_PROPERTIES uploadProps = {};
    uploadProps.Type = 2u;
    D3D12_RESOURCE_DESC vbDesc = {};
    vbDesc.Dimension = 1u;
    vbDesc.Width = sizeof(verts);
    vbDesc.Height = 1u;
    vbDesc.DepthOrArraySize = 1u;
    vbDesc.MipLevels = 1u;
    vbDesc.SampleCount = 1u;
    if (device->CreateCommittedResource(&uploadProps, 0u, &vbDesc, 0u, nullptr, &dummyGuid, reinterpret_cast<void **>(&vbRes)) != 0u || !vbRes) {
        ExitProcess(26u);
    }
    void *mappedVb = nullptr;
    if (vbRes->Map(0u, nullptr, &mappedVb) != 0u || !mappedVb) {
        ExitProcess(27u);
    }
    Dx12Vertex *dstVerts = static_cast<Dx12Vertex *>(mappedVb);
    dstVerts[0] = verts[0];
    dstVerts[1] = verts[1];
    dstVerts[2] = verts[2];
    vbRes->Unmap(0u, nullptr);

    if (device->CreateCommandList(0u, 0u, alloc, pso, &dummyGuid, reinterpret_cast<void **>(&cmdList)) != 0u || !cmdList) {
        ExitProcess(28u);
    }
    cmdList->SetGraphicsRootSignature(rootSig);
    cmdList->SetPipelineState(pso);
    cmdList->ResourceBarrier(1u, dummyDesc);
    cmdList->OMSetRenderTargets(1u, &rtvHandle, 1, nullptr);

    const float bgRgba[4] = {26.0f / 255.0f, 24.0f / 255.0f, 44.0f / 255.0f, 1.0f};
    cmdList->ClearRenderTargetView(rtvHandle, bgRgba, 0u, nullptr);

    const float barRgba[4] = {43.0f / 255.0f, 54.0f / 255.0f, 82.0f / 255.0f, 1.0f};
    const D3D12_RECT barRect = {12, 12, 224, 34};
    cmdList->ClearRenderTargetView(rtvHandle, barRgba, 1u, &barRect);

    D3D12_VERTEX_BUFFER_VIEW vbView = {};
    vbView.BufferLocation = vbRes->GetGPUVirtualAddress();
    vbView.SizeInBytes = sizeof(verts);
    vbView.StrideInBytes = sizeof(Dx12Vertex);
    cmdList->IASetPrimitiveTopology(4u);
    cmdList->IASetVertexBuffers(0u, 1u, &vbView);
    cmdList->DrawInstanced(3u, 1u, 0u, 0u);
    cmdList->ResourceBarrier(1u, dummyDesc);
    if (cmdList->Close() != 0u) {
        ExitProcess(29u);
    }

    ID3D12GraphicsCommandList *lists[1] = {cmdList};
    queue->ExecuteCommandLists(1u, lists);

    if (device->CreateFence(0ULL, 0u, &dummyGuid, reinterpret_cast<void **>(&fence)) != 0u || !fence) {
        ExitProcess(30u);
    }
    void *hEvent = CreateEventW(nullptr, 0, 0, nullptr);
    if (!hEvent) {
        ExitProcess(31u);
    }
    if (queue->Signal(fence, 1ULL) != 0u ||
        fence->GetCompletedValue() < 1ULL ||
        fence->SetEventOnCompletion(1ULL, hEvent) != 0u ||
        WaitForSingleObject(hEvent, 0xFFFFFFFFu) != 0u) {
        ExitProcess(32u);
    }
    CloseHandle(hEvent);

    if (swap->Present(1u, 0u) != 0u) {
        ExitProcess(33u);
    }

    uint64_t mix = static_cast<uint64_t>(score ^ fwd ^ add1 ^ add2);
    uint64_t digest[2];
    digest[0] = 0x5050435F32315844ULL;
    digest[1] = 0xD312C20000000000ULL | mix;

    void *hOut = CreateFileA("dx12_out.bin", 0x40000000u, 0u, nullptr, 2u, 0x80u, nullptr);
    uint32_t written = 0u;
    if (hOut == reinterpret_cast<void *>(~0ULL) || WriteFile(hOut, digest, 16u, &written, nullptr) == 0 || written != 16u) {
        ExitProcess(34u);
    }
    CloseHandle(hOut);

    void *hStdOut = GetStdHandle(0xFFFFFFF5u);
    void *hStdIn = GetStdHandle(0xFFFFFFF6u);
    WriteFile(hStdOut, digest, 16u, &written, nullptr);

    char quitByte = 0;
    uint32_t rd = 0u;
    ReadFile(hStdIn, &quitByte, 1u, &rd, nullptr);

    fence->Release();
    cmdList->Release();
    vbRes->Release();
    pso->Release();
    rootSig->Release();
    alloc->Release();
    backBuf->Release();
    rtvHeap->Release();
    swap->Release();
    queue->Release();
    device->Release();
    adapter->Release();
    factory->Release();
    DestroyWindow(hwnd);
    ExitProcess(0u);
}
