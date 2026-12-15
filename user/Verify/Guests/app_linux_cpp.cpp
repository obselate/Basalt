#include <stddef.h>
#include <stdint.h>

struct SceneVertex {
    int32_t x;
    int32_t y;
    uint32_t bgra;
};

extern "C" {
void *dlopen(const char *filename, int flags);
void *dlsym(void *handle, const char *symbol);
int dlclose(void *handle);
uint32_t cpp_engine_ctor_state(void);
uint32_t cpp_engine_build_scene(SceneVertex *out3, uint32_t seed);

void *wl_display_connect(const char *name);
void *wl_compositor_create_surface(void *comp);
int32_t vkCreateInstance(const void *ci, const void *alloc, uint64_t *inst);
int32_t vkEnumeratePhysicalDevices(uint64_t inst, uint32_t *cnt, uint64_t *devs);
int32_t vkCreateDevice(uint64_t phys, const void *ci, const void *alloc, uint64_t *dev);
int32_t vkCreateWaylandSurfaceKHR(uint64_t inst, const void *ci, const void *alloc, uint64_t *surf);
int32_t vkCreateSwapchainKHR(uint64_t dev, const void *ci, const void *alloc, uint64_t *swap);
int32_t vkGetSwapchainImagesKHR(uint64_t dev, uint64_t swap, uint32_t *cnt, uint64_t *imgs);
int32_t vkAllocateCommandBuffers(uint64_t dev, const void *ai, uint64_t *cb);
int32_t vkBeginCommandBuffer(uint64_t cb, const void *bi);
void vkCmdBeginRendering(uint64_t cb, const void *ri);
void vkCmdDispatch(uint64_t cb, uint32_t gx, uint32_t gy, uint32_t gz);
void vkCmdBindVertexBuffers(uint64_t cb, uint32_t first, uint32_t count, const uint64_t *bufs, const uint64_t *offs);
void vkCmdDraw(uint64_t cb, uint32_t vcnt, uint32_t icnt, uint32_t fv, uint32_t fi);
void vkCmdEndRendering(uint64_t cb);
int32_t vkEndCommandBuffer(uint64_t cb);
int32_t vkQueueSubmit(uint64_t q, uint32_t cnt, const void *subs, uint64_t fence);
int32_t vkQueuePresentKHR(uint64_t q, const void *pi);
}

static inline int64_t sys1(uint64_t n, uint64_t a0) {
    int64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a0) : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t sys3(uint64_t n, uint64_t a0, uint64_t a1, uint64_t a2) {
    int64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t sys4(uint64_t n, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    int64_t ret;
    register uint64_t r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}

static uint32_t g_app_ctor_state = 0;

struct AppInitializer {
    AppInitializer() {
        if (cpp_engine_ctor_state() == 0x11B0C200u) {
            g_app_ctor_state = 0xA990C200u;
        }
    }
};

static AppInitializer g_app_init;

struct VkSwapchainCreateInfoRaw {
    uint32_t words[16];
};

struct VkRenderingAttachmentRaw {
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
    uint32_t clearPad[3];
};

struct VkRenderingInfoRaw {
    uint32_t sType;
    uint32_t pad0;
    uint64_t pNext;
    uint32_t flags;
    int32_t x;
    int32_t y;
    uint32_t w;
    uint32_t h;
    uint32_t layerCount;
    uint32_t viewMask;
    uint32_t colorCount;
    const VkRenderingAttachmentRaw *pColor;
};

extern "C" void app_cpp_main(void) {
    if (g_app_ctor_state != 0xA990C200u) {
        sys1(231, 10);
    }

    void *h = dlopen("libcpp.so", 2);
    if (!h) {
        sys1(231, 11);
    }
    using VerFn = uint32_t (*)(void);
    VerFn ver_fn = reinterpret_cast<VerFn>(dlsym(h, "cpp_engine_version"));
    if (!ver_fn || ver_fn() != 0x20200001u) {
        sys1(231, 12);
    }
    dlclose(h);

    SceneVertex verts[3];
    uint32_t score = cpp_engine_build_scene(verts, 37u);
    if (score == 0u) {
        sys1(231, 13);
    }

    void *wl_disp = wl_display_connect(0);
    void *wl_surf = wl_compositor_create_surface(wl_disp);
    if (!wl_disp || !wl_surf) {
        sys1(231, 14);
    }

    uint64_t inst = 0, phys = 0, dev = 0, surf = 0, swap = 0, img = 0, cb = 0;
    uint32_t cnt = 1;
    uint32_t dummy[16] = {};
    VkSwapchainCreateInfoRaw swap_ci = {};
    swap_ci.words[11] = 220u;
    swap_ci.words[12] = 168u;

    if (vkCreateInstance(dummy, 0, &inst) != 0 ||
        vkEnumeratePhysicalDevices(inst, &cnt, &phys) != 0 ||
        vkCreateDevice(phys, dummy, 0, &dev) != 0 ||
        vkCreateWaylandSurfaceKHR(inst, dummy, 0, &surf) != 0 ||
        vkCreateSwapchainKHR(dev, &swap_ci, 0, &swap) != 0 ||
        vkGetSwapchainImagesKHR(dev, swap, &cnt, &img) != 0 ||
        vkAllocateCommandBuffers(dev, dummy, &cb) != 0) {
        sys1(231, 15);
    }

    VkRenderingAttachmentRaw color_att = {};
    color_att.imageView = img;
    color_att.loadOp = 1u;
    color_att.clearBgra = 0xFF142230u;

    VkRenderingInfoRaw render_info = {};
    render_info.w = 220u;
    render_info.h = 168u;
    render_info.layerCount = 1u;
    render_info.colorCount = 1u;
    render_info.pColor = &color_att;

    uint64_t vb_ptr = reinterpret_cast<uint64_t>(&verts[0]);
    uint64_t vb_off = 0;
    vkBeginCommandBuffer(cb, dummy);
    vkCmdBeginRendering(cb, &render_info);
    vkCmdDispatch(cb, (12u << 16) | 92u, (12u << 16) | 92u, 0x4Du);
    vkCmdBindVertexBuffers(cb, 0, 1, &vb_ptr, &vb_off);
    vkCmdDraw(cb, 3u, 1u, 0u, 0u);
    vkCmdEndRendering(cb);
    vkEndCommandBuffer(cb);

    if (vkQueueSubmit(0, 1, dummy, 0) != 0 || vkQueuePresentKHR(0, dummy) != 0) {
        sys1(231, 16);
    }

    uint64_t digest[2];
    digest[0] = 0x004E59445F505043ULL;
    digest[1] = 0xC20D202000000000ULL | static_cast<uint64_t>(score);

    int64_t fd = sys4(257, static_cast<uint64_t>(-100), reinterpret_cast<uint64_t>("cpp_elf.bin"), 0x242u, 0644u);
    if (fd < 0 || sys3(1, static_cast<uint64_t>(fd), reinterpret_cast<uint64_t>(digest), 16u) != 16) {
        sys1(231, 17);
    }
    sys1(3, static_cast<uint64_t>(fd));

    sys3(1, 1, reinterpret_cast<uint64_t>(digest), 16u);
    char quit_byte = 0;
    sys3(0, 0, reinterpret_cast<uint64_t>(&quit_byte), 1u);
    sys1(231, 0);
}

__asm__(
    ".text\n"
    ".globl _start\n"
    "_start:\n"
    "and $-16, %rsp\n"
    "call app_cpp_main\n"
    "ud2\n"
);
