#include <stdint.h>
#include <stddef.h>

typedef void *HANDLE;
typedef void *HMODULE;
typedef void *HWND;

typedef struct {
    void *Ptr;
} SRWLOCK;

typedef struct {
    int32_t x;
    int32_t y;
    uint32_t bgra;
} Vertex;

typedef struct {
    uint32_t sType;
    uint32_t pad0;
    uint64_t pNext;
    uint32_t flags;
    uint32_t pad1;
    void *hinstance;
    HWND hwnd;
} VkWin32SurfaceCreateInfoKHR;

typedef struct {
    uint32_t sType;
    uint32_t pad0;
    uint64_t pNext;
    uint32_t flags;
    uint32_t pad1;
    uint64_t surface;
    uint32_t minImageCount;
    uint32_t imageFormat;
    uint32_t imageColorSpace;
    uint32_t width;
    uint32_t height;
    uint8_t tail[56];
} VkSwapchainCreateInfoKHR;

typedef struct {
    uint32_t sType;
    uint32_t pad0;
    uint64_t pNext;
    uint64_t imageView;
    uint32_t imageLayout;
    uint32_t resolveMode;
    uint64_t resolveView;
    uint32_t resolveLayout;
    uint32_t loadOp;
    uint32_t storeOp;
    uint32_t clearBgra;
    uint32_t clearPad[4];
} VkRenderingAttachmentInfo;

typedef struct {
    uint32_t sType;
    uint32_t pad0;
    uint64_t pNext;
    uint32_t flags;
    int32_t renderX;
    int32_t renderY;
    uint32_t renderW;
    uint32_t renderH;
    uint32_t layerCount;
    uint32_t viewMask;
    uint32_t colorAttachmentCount;
    const VkRenderingAttachmentInfo *pColorAttachments;
} VkRenderingInfo;

typedef struct {
    uint32_t aspectMask;
    uint32_t colorAttachment;
    uint32_t clearBgra;
    uint32_t pad0;
    uint32_t pad1;
    uint32_t pad2;
} VkClearAttachment;

typedef struct {
    int32_t x;
    int32_t y;
    uint32_t w;
    uint32_t h;
    uint32_t baseArrayLayer;
    uint32_t layerCount;
} VkClearRect;

__declspec(dllimport) uint32_t CloseHandle(HANDLE hObject);
__declspec(dllimport) HANDLE CreateFileA(
    const char *lpFileName,
    uint32_t dwDesiredAccess,
    uint32_t dwShareMode,
    void *lpSecurityAttributes,
    uint32_t dwCreationDisposition,
    uint32_t dwFlagsAndAttributes,
    HANDLE hTemplateFile);
__declspec(dllimport) HANDLE CreateThread(
    void *lpThreadAttributes,
    size_t dwStackSize,
    uint32_t (*lpStartAddress)(void *),
    void *lpParameter,
    uint32_t dwCreationFlags,
    uint32_t *lpThreadId);
__declspec(dllimport) uint32_t DeleteFileA(const char *lpFileName);
__declspec(dllimport) void ExitProcess(uint32_t uExitCode);
__declspec(dllimport) uint32_t GetFileSizeEx(HANDLE hFile, uint64_t *lpFileSize);
__declspec(dllimport) uint32_t GetLastError(void);
__declspec(dllimport) HMODULE GetModuleHandleA(const char *lpModuleName);
__declspec(dllimport) void *GetProcAddress(HMODULE hModule, const char *lpProcName);
__declspec(dllimport) HANDLE GetProcessHeap(void);
__declspec(dllimport) HANDLE GetStdHandle(uint32_t nStdHandle);
__declspec(dllimport) void *HeapAlloc(HANDLE hHeap, uint32_t dwFlags, size_t dwBytes);
__declspec(dllimport) uint32_t HeapFree(HANDLE hHeap, uint32_t dwFlags, void *lpMem);
__declspec(dllimport) void InitializeSRWLock(SRWLOCK *lock);
__declspec(dllimport) void AcquireSRWLockExclusive(SRWLOCK *lock);
__declspec(dllimport) void ReleaseSRWLockExclusive(SRWLOCK *lock);
__declspec(dllimport) uint32_t QueryPerformanceCounter(uint64_t *lpPerformanceCount);
__declspec(dllimport) uint32_t QueryPerformanceFrequency(uint64_t *lpFrequency);
__declspec(dllimport) uint32_t ReadFile(
    HANDLE hFile,
    void *lpBuffer,
    uint32_t nNumberOfBytesToRead,
    uint32_t *lpNumberOfBytesRead,
    void *lpOverlapped);
__declspec(dllimport) uint32_t SetFilePointerEx(
    HANDLE hFile,
    int64_t liDistanceToMove,
    uint64_t *lpNewFilePointer,
    uint32_t dwMoveMethod);
__declspec(dllimport) uint32_t TlsAlloc(void);
__declspec(dllimport) uint32_t TlsFree(uint32_t dwTlsIndex);
__declspec(dllimport) void *TlsGetValue(uint32_t dwTlsIndex);
__declspec(dllimport) uint32_t TlsSetValue(uint32_t dwTlsIndex, void *lpTlsValue);
__declspec(dllimport) uint32_t WaitForSingleObject(HANDLE hHandle, uint32_t dwMilliseconds);
__declspec(dllimport) uint32_t WriteFile(
    HANDLE hFile,
    const void *lpBuffer,
    uint32_t nNumberOfBytesToWrite,
    uint32_t *lpNumberOfBytesWritten,
    void *lpOverlapped);

__declspec(dllimport) HWND CreateWindowExW(
    uint32_t dwExStyle,
    const uint16_t *lpClassName,
    const uint16_t *lpWindowName,
    uint32_t dwStyle,
    int32_t X,
    int32_t Y,
    int32_t nWidth,
    int32_t nHeight,
    HWND hWndParent,
    void *hMenu,
    HMODULE hInstance,
    void *lpParam);
__declspec(dllimport) uint32_t DestroyWindow(HWND hWnd);

__declspec(dllimport) void *malloc(size_t size);
__declspec(dllimport) void *memset(void *dst, int val, size_t size);
__declspec(dllimport) int memcmp(const void *a, const void *b, size_t size);
__declspec(dllimport) void free(void *ptr);

__declspec(dllimport) uint32_t SceneDllGetAttachState(void);
__declspec(dllimport) uint64_t SceneDllComputeDigest(uint32_t seed, uint64_t worker_acc);

__declspec(dllimport) int32_t vkCreateInstance(const void *pCreateInfo, const void *pAllocator, uint64_t *pInstance);
__declspec(dllimport) int32_t vkEnumeratePhysicalDevices(uint64_t instance, uint32_t *pCount, uint64_t *pDevs);
__declspec(dllimport) int32_t vkCreateDevice(uint64_t physDev, const void *pCreateInfo, const void *pAlloc, uint64_t *pDev);
__declspec(dllimport) int32_t vkCreateWin32SurfaceKHR(uint64_t instance, const VkWin32SurfaceCreateInfoKHR *pCi, const void *pAlloc, uint64_t *pSurf);
__declspec(dllimport) int32_t vkCreateSwapchainKHR(uint64_t dev, const VkSwapchainCreateInfoKHR *pCi, const void *pAlloc, uint64_t *pSwap);
__declspec(dllimport) int32_t vkGetSwapchainImagesKHR(uint64_t dev, uint64_t swap, uint32_t *pCount, uint64_t *pImgs);
__declspec(dllimport) int32_t vkAllocateCommandBuffers(uint64_t dev, const void *pAllocInfo, uint64_t *pCmd);
__declspec(dllimport) int32_t vkBeginCommandBuffer(uint64_t cmd, const void *pBeginInfo);
__declspec(dllimport) void vkCmdBeginRendering(uint64_t cmd, const VkRenderingInfo *pRenderInfo);
__declspec(dllimport) void vkCmdClearAttachments(uint64_t cmd, uint32_t attCnt, const VkClearAttachment *pAtts, uint32_t rectCnt, const VkClearRect *pRects);
__declspec(dllimport) void vkCmdBindVertexBuffers(uint64_t cmd, uint32_t first, uint32_t count, const uint64_t *pBufs, const uint64_t *pOffs);
__declspec(dllimport) void vkCmdDraw(uint64_t cmd, uint32_t vertCnt, uint32_t instCnt, uint32_t firstVert, uint32_t firstInst);
__declspec(dllimport) void vkCmdEndRendering(uint64_t cmd);
__declspec(dllimport) int32_t vkEndCommandBuffer(uint64_t cmd);
__declspec(dllimport) int32_t vkQueueSubmit(uint64_t queue, uint32_t submitCnt, const void *pSubmits, uint64_t fence);
__declspec(dllimport) int32_t vkQueuePresentKHR(uint64_t queue, const void *pPresentInfo);

static SRWLOCK g_srw;
static uint32_t g_tls_idx = 0xFFFFFFFFU;
static uint64_t g_win_acc = 0ULL;

static uint32_t win_worker_proc(void *param) {
    uint64_t id = (uint64_t)(uintptr_t)param;
    uint64_t tls_val = 0x7000ULL + (id * 0x111ULL);
    if (TlsSetValue(g_tls_idx, (void *)(uintptr_t)tls_val) == 0U) {
        return 1U;
    }
    uint64_t read_tls = (uint64_t)(uintptr_t)TlsGetValue(g_tls_idx);
    if (read_tls != tls_val) {
        return 2U;
    }
    HANDLE heap = GetProcessHeap();
    uint64_t *slot = (uint64_t *)HeapAlloc(heap, 8U, 64U);
    if (slot == NULL) {
        return 3U;
    }
    slot[0] = id * 0x1010ULL;
    uint64_t contrib = read_tls + slot[0];
    HeapFree(heap, 0U, slot);

    AcquireSRWLockExclusive(&g_srw);
    g_win_acc += contrib;
    ReleaseSRWLockExclusive(&g_srw);
    return 0U;
}

void WinMainCRTStartup(void) {
    if (SceneDllGetAttachState() != 1U) {
        ExitProcess(1U);
    }
    HMODULE h_scene = GetModuleHandleA("SCENEDLL.DLL");
    if (h_scene == NULL || GetProcAddress(h_scene, "SceneDllComputeDigest") == NULL) {
        ExitProcess(2U);
    }

    uint64_t qpc = 0ULL;
    uint64_t qpf = 0ULL;
    if (QueryPerformanceCounter(&qpc) == 0U || QueryPerformanceFrequency(&qpf) == 0U || qpc == 0ULL || qpf == 0ULL) {
        ExitProcess(3U);
    }

    HANDLE denied = CreateFileA("..\\rust\\rust.cfg", 0x80000000U, 1U, NULL, 3U, 0x80U, NULL);
    if (denied != (HANDLE)(intptr_t)-1 || GetLastError() != 5U) {
        ExitProcess(4U);
    }

    HANDLE h_cfg = CreateFileA("winc.cfg", 0x80000000U, 1U, NULL, 3U, 0x80U, NULL);
    if (h_cfg == (HANDLE)(intptr_t)-1) {
        ExitProcess(5U);
    }
    uint64_t cfg_sz = 0ULL;
    if (GetFileSizeEx(h_cfg, &cfg_sz) == 0U || cfg_sz != 16ULL) {
        ExitProcess(6U);
    }
    uint32_t *cfg = (uint32_t *)malloc(16U);
    if (cfg == NULL) {
        ExitProcess(7U);
    }
    uint32_t rw_bytes = 0U;
    if (ReadFile(h_cfg, cfg, 16U, &rw_bytes, NULL) == 0U || rw_bytes != 16U) {
        ExitProcess(8U);
    }
    CloseHandle(h_cfg);

    uint32_t bg_color = cfg[0];
    uint32_t hdr_color = cfg[1];
    uint32_t win_w = cfg[2];
    uint32_t win_h = cfg[3];
    free(cfg);

    g_tls_idx = TlsAlloc();
    if (g_tls_idx == 0xFFFFFFFFU) {
        ExitProcess(9U);
    }
    InitializeSRWLock(&g_srw);

    uint32_t tid1 = 0U;
    uint32_t tid2 = 0U;
    HANDLE th1 = CreateThread(NULL, 0U, win_worker_proc, (void *)(uintptr_t)1, 0U, &tid1);
    HANDLE th2 = CreateThread(NULL, 0U, win_worker_proc, (void *)(uintptr_t)2, 0U, &tid2);
    if (th1 == NULL || th2 == NULL) {
        ExitProcess(10U);
    }
    if (WaitForSingleObject(th1, 0xFFFFFFFFU) != 0U || WaitForSingleObject(th2, 0xFFFFFFFFU) != 0U) {
        ExitProcess(11U);
    }
    CloseHandle(th1);
    CloseHandle(th2);

    uint64_t digest = SceneDllComputeDigest(0x4DU, g_win_acc);

    uint64_t tmp_words[2] = { 0x00504D545F4E4957ULL, digest };
    uint64_t tmp_back[2] = { 0ULL, 0ULL };
    HANDLE h_tmp = CreateFileA("win_tmp.bin", 0xC0000000U, 1U, NULL, 2U, 0x80U, NULL);
    if (h_tmp == (HANDLE)(intptr_t)-1) {
        ExitProcess(12U);
    }
    if (WriteFile(h_tmp, tmp_words, 16U, &rw_bytes, NULL) == 0U || rw_bytes != 16U) {
        ExitProcess(13U);
    }
    if (SetFilePointerEx(h_tmp, 0LL, NULL, 0U) == 0U) {
        ExitProcess(14U);
    }
    if (ReadFile(h_tmp, tmp_back, 16U, &rw_bytes, NULL) == 0U || rw_bytes != 16U) {
        ExitProcess(15U);
    }
    CloseHandle(h_tmp);
    if (memcmp(tmp_words, tmp_back, 16U) != 0) {
        ExitProcess(16U);
    }
    if (DeleteFileA("win_tmp.bin") == 0U) {
        ExitProcess(17U);
    }

    uint64_t out_words[2] = { 0x00435F34364E4957ULL, digest };
    HANDLE h_out = CreateFileA("c_win64.bin", 0xC0000000U, 1U, NULL, 2U, 0x80U, NULL);
    if (h_out == (HANDLE)(intptr_t)-1) {
        ExitProcess(18U);
    }
    if (WriteFile(h_out, out_words, 16U, &rw_bytes, NULL) == 0U || rw_bytes != 16U) {
        ExitProcess(19U);
    }
    CloseHandle(h_out);

    HWND hwnd = CreateWindowExW(0U, NULL, NULL, 0U, 404, 180, (int32_t)win_w, (int32_t)win_h, NULL, NULL, NULL, NULL);
    if (hwnd == NULL) {
        ExitProcess(20U);
    }

    uint64_t vk_inst = 0ULL;
    if (vkCreateInstance(NULL, NULL, &vk_inst) != 0) {
        ExitProcess(21U);
    }
    uint32_t phys_cnt = 1U;
    uint64_t phys_dev = 0ULL;
    if (vkEnumeratePhysicalDevices(vk_inst, &phys_cnt, &phys_dev) != 0) {
        ExitProcess(22U);
    }
    uint64_t vk_dev = 0ULL;
    if (vkCreateDevice(phys_dev, NULL, NULL, &vk_dev) != 0) {
        ExitProcess(23U);
    }
    VkWin32SurfaceCreateInfoKHR w32_ci;
    memset(&w32_ci, 0, sizeof(w32_ci));
    w32_ci.sType = 1000009000U;
    w32_ci.hwnd = hwnd;
    uint64_t vk_surf = 0ULL;
    if (vkCreateWin32SurfaceKHR(vk_inst, &w32_ci, NULL, &vk_surf) != 0) {
        ExitProcess(24U);
    }
    VkSwapchainCreateInfoKHR swap_ci;
    memset(&swap_ci, 0, sizeof(swap_ci));
    swap_ci.sType = 1000001000U;
    swap_ci.surface = vk_surf;
    swap_ci.minImageCount = 1U;
    swap_ci.imageFormat = 44U;
    swap_ci.width = win_w;
    swap_ci.height = win_h;
    uint64_t vk_swap = 0ULL;
    if (vkCreateSwapchainKHR(vk_dev, &swap_ci, NULL, &vk_swap) != 0) {
        ExitProcess(25U);
    }
    uint32_t img_cnt = 1U;
    uint64_t vk_img = 0ULL;
    if (vkGetSwapchainImagesKHR(vk_dev, vk_swap, &img_cnt, &vk_img) != 0) {
        ExitProcess(26U);
    }
    uint64_t vk_cmd = 0ULL;
    if (vkAllocateCommandBuffers(vk_dev, NULL, &vk_cmd) != 0) {
        ExitProcess(27U);
    }

    VkRenderingAttachmentInfo color_att;
    memset(&color_att, 0, sizeof(color_att));
    color_att.sType = 1000044001U;
    color_att.imageView = vk_img;
    color_att.imageLayout = 2U;
    color_att.loadOp = 1U;
    color_att.clearBgra = bg_color;

    VkRenderingInfo render_info;
    memset(&render_info, 0, sizeof(render_info));
    render_info.sType = 1000044000U;
    render_info.renderW = win_w;
    render_info.renderH = win_h;
    render_info.layerCount = 1U;
    render_info.colorAttachmentCount = 1U;
    render_info.pColorAttachments = &color_att;

    VkClearAttachment clear_att;
    memset(&clear_att, 0, sizeof(clear_att));
    clear_att.aspectMask = 1U;
    clear_att.clearBgra = hdr_color;

    VkClearRect clear_rect;
    clear_rect.x = 12;
    clear_rect.y = 12;
    clear_rect.w = 184U;
    clear_rect.h = 22U;
    clear_rect.baseArrayLayer = 0U;
    clear_rect.layerCount = 1U;

    Vertex verts[3] = {
        { 104, 44, 0xFF10B981U },
        { 188, 152, 0xFF06B6D4U },
        { 20, 152, 0xFFFACC15U }
    };
    uint64_t vb_ptr = (uint64_t)(uintptr_t)verts;
    uint64_t vb_off = 0ULL;

    if (vkBeginCommandBuffer(vk_cmd, NULL) != 0) {
        ExitProcess(28U);
    }
    vkCmdBeginRendering(vk_cmd, &render_info);
    vkCmdClearAttachments(vk_cmd, 1U, &clear_att, 1U, &clear_rect);
    vkCmdBindVertexBuffers(vk_cmd, 0U, 1U, &vb_ptr, &vb_off);
    vkCmdDraw(vk_cmd, 3U, 1U, 0U, 0U);
    vkCmdEndRendering(vk_cmd);
    if (vkEndCommandBuffer(vk_cmd) != 0) {
        ExitProcess(29U);
    }
    if (vkQueueSubmit(0ULL, 1U, NULL, 0ULL) != 0) {
        ExitProcess(30U);
    }
    if (vkQueuePresentKHR(0ULL, NULL) != 0) {
        ExitProcess(31U);
    }

    HANDLE h_stdout = GetStdHandle(0xFFFFFFF5U);
    if (WriteFile(h_stdout, out_words, 16U, &rw_bytes, NULL) == 0U || rw_bytes != 16U) {
        ExitProcess(32U);
    }

    uint8_t quit_byte = 0U;
    HANDLE h_stdin = GetStdHandle(0xFFFFFFF6U);
    ReadFile(h_stdin, &quit_byte, 1U, &rw_bytes, NULL);

    DestroyWindow(hwnd);
    TlsFree(g_tls_idx);
    ExitProcess(0U);
}
