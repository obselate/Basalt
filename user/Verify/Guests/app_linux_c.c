#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

extern void *wl_display_connect(const char *name);
extern void *wl_compositor_create_surface(void *compositor);
extern int32_t vkCreateInstance(const void *pCreateInfo, const void *pAllocator, uint64_t *pInstance);
extern void *vkGetInstanceProcAddr(uint64_t instance, const char *pName);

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
    void *display;
    void *surface;
} VkWaylandSurfaceCreateInfoKHR;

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

typedef int32_t (*pfn_enum_phys_t)(uint64_t, uint32_t *, uint64_t *);
typedef int32_t (*pfn_create_dev_t)(uint64_t, const void *, const void *, uint64_t *);
typedef int32_t (*pfn_create_wl_surf_t)(uint64_t, const VkWaylandSurfaceCreateInfoKHR *, const void *, uint64_t *);
typedef int32_t (*pfn_create_swap_t)(uint64_t, const VkSwapchainCreateInfoKHR *, const void *, uint64_t *);
typedef int32_t (*pfn_get_swap_imgs_t)(uint64_t, uint64_t, uint32_t *, uint64_t *);
typedef int32_t (*pfn_alloc_cmd_t)(uint64_t, const void *, uint64_t *);
typedef int32_t (*pfn_begin_cmd_t)(uint64_t, const void *);
typedef void (*pfn_cmd_begin_rend_t)(uint64_t, const VkRenderingInfo *);
typedef void (*pfn_cmd_dispatch_t)(uint64_t, uint32_t, uint32_t, uint32_t);
typedef void (*pfn_cmd_barrier_t)(uint64_t, uint32_t, uint32_t, uint32_t, uint32_t, const void *, uint32_t, const void *, uint32_t, const void *);
typedef void (*pfn_cmd_bind_vb_t)(uint64_t, uint32_t, uint32_t, const uint64_t *, const uint64_t *);
typedef void (*pfn_cmd_draw_t)(uint64_t, uint32_t, uint32_t, uint32_t, uint32_t);
typedef void (*pfn_cmd_end_rend_t)(uint64_t);
typedef int32_t (*pfn_end_cmd_t)(uint64_t);
typedef int32_t (*pfn_queue_submit_t)(uint64_t, uint32_t, const void *, uint64_t);
typedef int32_t (*pfn_queue_present_t)(uint64_t, const void *);

static __thread uint64_t g_tls_slot = 0ULL;
static pthread_mutex_t g_acc_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_acc_total = 0ULL;
static uint32_t g_seed = 0U;

static void *worker_proc(void *arg) {
    uint64_t id = (uint64_t)(uintptr_t)arg;
    g_tls_slot = 0x434C000000000000ULL | (id * 0x202ULL);
    uint64_t *arr = (uint64_t *)calloc(16, sizeof(uint64_t));
    if (arr == NULL) {
        return (void *)1;
    }
    uint64_t sum = 0ULL;
    for (uint64_t k = 0ULL; k < 16ULL; k++) {
        arr[k] = ((k + id) * 17ULL) + (uint64_t)g_seed;
        sum += arr[k];
    }
    free(arr);

    pthread_mutex_lock(&g_acc_mutex);
    g_acc_total += (sum ^ g_tls_slot);
    pthread_mutex_unlock(&g_acc_mutex);
    return NULL;
}

int main(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 1;
    }

    int cfg_fd = open("linuxc.cfg", O_RDONLY);
    if (cfg_fd < 0) {
        return 2;
    }
    uint32_t cfg[4];
    if (read(cfg_fd, cfg, sizeof(cfg)) != (ssize_t)sizeof(cfg)) {
        return 3;
    }
    close(cfg_fd);
    g_seed = cfg[0];
    uint32_t bg_color = cfg[1];
    uint32_t win_w = cfg[2];
    uint32_t win_h = cfg[3];

    errno = 0;
    int denied_fd = open("../rust/rust.cfg", O_RDONLY);
    if (denied_fd >= 0 || errno != EACCES) {
        return 4;
    }

    pthread_t t1;
    pthread_t t2;
    if (pthread_create(&t1, NULL, worker_proc, (void *)(uintptr_t)1) != 0) {
        return 5;
    }
    if (pthread_create(&t2, NULL, worker_proc, (void *)(uintptr_t)2) != 0) {
        return 6;
    }
    void *ret1 = (void *)1;
    void *ret2 = (void *)1;
    if (pthread_join(t1, &ret1) != 0 || ret1 != NULL) {
        return 7;
    }
    if (pthread_join(t2, &ret2) != 0 || ret2 != NULL) {
        return 8;
    }
    uint64_t digest = g_acc_total;

    uint64_t tmp_words[2] = { 0x00504D545F43ULL, digest };
    uint64_t tmp_back[2] = { 0ULL, 0ULL };
    int tmp_fd = open("c_tmp.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (tmp_fd < 0) {
        return 9;
    }
    if (write(tmp_fd, tmp_words, sizeof(tmp_words)) != (ssize_t)sizeof(tmp_words)) {
        return 10;
    }
    if (lseek(tmp_fd, 0, SEEK_SET) != 0) {
        return 11;
    }
    if (read(tmp_fd, tmp_back, sizeof(tmp_back)) != (ssize_t)sizeof(tmp_back)) {
        return 12;
    }
    close(tmp_fd);
    if (memcmp(tmp_words, tmp_back, sizeof(tmp_words)) != 0) {
        return 13;
    }
    if (unlink("c_tmp.bin") != 0) {
        return 14;
    }

    uint64_t out_words[2] = { 0x00435F474E414C43ULL, digest };
    int out_fd = open("c_linux.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (out_fd < 0) {
        return 15;
    }
    if (write(out_fd, out_words, sizeof(out_words)) != (ssize_t)sizeof(out_words)) {
        return 16;
    }
    if (fsync(out_fd) != 0) {
        return 17;
    }
    close(out_fd);

    DIR *dir = opendir(".");
    if (dir == NULL) {
        return 18;
    }
    int saw_cfg = 0;
    int saw_out = 0;
    int saw_tmp = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, "linuxc.cfg") == 0) {
            saw_cfg = 1;
        } else if (strcmp(de->d_name, "c_linux.bin") == 0) {
            saw_out = 1;
        } else if (strcmp(de->d_name, "c_tmp.bin") == 0) {
            saw_tmp = 1;
        }
    }
    closedir(dir);
    if (!saw_cfg || !saw_out || saw_tmp) {
        return 19;
    }

    void *wl_disp = wl_display_connect(NULL);
    if (wl_disp == NULL) {
        return 20;
    }
    void *wl_surf = wl_compositor_create_surface(wl_disp);
    if (wl_surf == NULL) {
        return 21;
    }

    uint64_t vk_inst = 0ULL;
    if (vkCreateInstance(NULL, NULL, &vk_inst) != 0) {
        return 22;
    }

    pfn_enum_phys_t fn_enum_phys = (pfn_enum_phys_t)vkGetInstanceProcAddr(vk_inst, "vkEnumeratePhysicalDevices");
    pfn_create_dev_t fn_create_dev = (pfn_create_dev_t)vkGetInstanceProcAddr(vk_inst, "vkCreateDevice");
    pfn_create_wl_surf_t fn_create_wl_surf = (pfn_create_wl_surf_t)vkGetInstanceProcAddr(vk_inst, "vkCreateWaylandSurfaceKHR");
    pfn_create_swap_t fn_create_swap = (pfn_create_swap_t)vkGetInstanceProcAddr(vk_inst, "vkCreateSwapchainKHR");
    pfn_get_swap_imgs_t fn_get_swap_imgs = (pfn_get_swap_imgs_t)vkGetInstanceProcAddr(vk_inst, "vkGetSwapchainImagesKHR");
    pfn_alloc_cmd_t fn_alloc_cmd = (pfn_alloc_cmd_t)vkGetInstanceProcAddr(vk_inst, "vkAllocateCommandBuffers");
    pfn_begin_cmd_t fn_begin_cmd = (pfn_begin_cmd_t)vkGetInstanceProcAddr(vk_inst, "vkBeginCommandBuffer");
    pfn_cmd_begin_rend_t fn_begin_rend = (pfn_cmd_begin_rend_t)vkGetInstanceProcAddr(vk_inst, "vkCmdBeginRendering");
    pfn_cmd_dispatch_t fn_dispatch = (pfn_cmd_dispatch_t)vkGetInstanceProcAddr(vk_inst, "vkCmdDispatch");
    pfn_cmd_barrier_t fn_barrier = (pfn_cmd_barrier_t)vkGetInstanceProcAddr(vk_inst, "vkCmdPipelineBarrier");
    pfn_cmd_bind_vb_t fn_bind_vb = (pfn_cmd_bind_vb_t)vkGetInstanceProcAddr(vk_inst, "vkCmdBindVertexBuffers");
    pfn_cmd_draw_t fn_draw = (pfn_cmd_draw_t)vkGetInstanceProcAddr(vk_inst, "vkCmdDraw");
    pfn_cmd_end_rend_t fn_end_rend = (pfn_cmd_end_rend_t)vkGetInstanceProcAddr(vk_inst, "vkCmdEndRendering");
    pfn_end_cmd_t fn_end_cmd = (pfn_end_cmd_t)vkGetInstanceProcAddr(vk_inst, "vkEndCommandBuffer");
    pfn_queue_submit_t fn_submit = (pfn_queue_submit_t)vkGetInstanceProcAddr(vk_inst, "vkQueueSubmit");
    pfn_queue_present_t fn_present = (pfn_queue_present_t)vkGetInstanceProcAddr(vk_inst, "vkQueuePresentKHR");

    uint32_t phys_cnt = 1U;
    uint64_t phys_dev = 0ULL;
    if (fn_enum_phys(vk_inst, &phys_cnt, &phys_dev) != 0) {
        return 23;
    }
    uint64_t vk_dev = 0ULL;
    if (fn_create_dev(phys_dev, NULL, NULL, &vk_dev) != 0) {
        return 24;
    }
    VkWaylandSurfaceCreateInfoKHR wl_ci;
    memset(&wl_ci, 0, sizeof(wl_ci));
    wl_ci.sType = 1000006000U;
    wl_ci.display = wl_disp;
    wl_ci.surface = wl_surf;
    uint64_t vk_surf = 0ULL;
    if (fn_create_wl_surf(vk_inst, &wl_ci, NULL, &vk_surf) != 0) {
        return 25;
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
    if (fn_create_swap(vk_dev, &swap_ci, NULL, &vk_swap) != 0) {
        return 26;
    }
    uint32_t img_cnt = 1U;
    uint64_t vk_img = 0ULL;
    if (fn_get_swap_imgs(vk_dev, vk_swap, &img_cnt, &vk_img) != 0) {
        return 27;
    }
    uint64_t vk_cmd = 0ULL;
    if (fn_alloc_cmd(vk_dev, NULL, &vk_cmd) != 0) {
        return 28;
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

    Vertex verts[3] = {
        { 116, 20, 0xFFF59E0BU },
        { 190, 148, 0xFFEC4899U },
        { 102, 148, 0xFFA855F7U }
    };
    uint64_t vb_ptr = (uint64_t)(uintptr_t)verts;
    uint64_t vb_off = 0ULL;

    if (fn_begin_cmd(vk_cmd, NULL) != 0) {
        return 29;
    }
    fn_begin_rend(vk_cmd, &render_info);
    fn_dispatch(vk_cmd, (12U << 16) | 84U, (12U << 16) | 84U, g_seed);
    fn_barrier(vk_cmd, 1U, 2U, 0U, 0U, NULL, 0U, NULL, 0U, NULL);
    fn_bind_vb(vk_cmd, 0U, 1U, &vb_ptr, &vb_off);
    fn_draw(vk_cmd, 3U, 1U, 0U, 0U);
    fn_end_rend(vk_cmd);
    if (fn_end_cmd(vk_cmd) != 0) {
        return 30;
    }
    if (fn_submit(0ULL, 1U, NULL, 0ULL) != 0) {
        return 31;
    }
    if (fn_present(0ULL, NULL) != 0) {
        return 32;
    }

    if (write(1, out_words, sizeof(out_words)) != (ssize_t)sizeof(out_words)) {
        return 33;
    }

    uint8_t quit_byte = 0U;
    ssize_t _rd = read(0, &quit_byte, 1);
    (void)_rd;
    return 0;
}
