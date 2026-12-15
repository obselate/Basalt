#include <stdint.h>
#include <stddef.h>

__declspec(dllimport) void *malloc(size_t size);
__declspec(dllimport) void *memset(void *dst, int val, size_t size);
__declspec(dllimport) void free(void *ptr);

static uint64_t g_dll_salt = 0x57494E3634444C4CULL;
const uint64_t * volatile g_salt_ptr = &g_dll_salt;
static uint32_t g_dll_attached = 0U;

uint32_t _DllMainCRTStartup(void *hinst, uint32_t reason, void *reserved) {
    (void)hinst;
    (void)reserved;
    if (reason == 1U) {
        g_dll_attached = 1U;
        g_dll_salt ^= 0x000000000000A5A5ULL;
    }
    return 1U;
}

__declspec(dllexport) uint32_t SceneDllGetAttachState(void) {
    return g_dll_attached;
}

__declspec(dllexport) uint64_t SceneDllComputeDigest(uint32_t seed, uint64_t worker_acc) {
    uint8_t *buf = (uint8_t *)malloc(64U);
    if (buf == NULL) {
        return 0ULL;
    }
    memset(buf, (int)(seed & 0xFFU), 64U);
    uint64_t sum = 0ULL;
    for (size_t i = 0U; i < 64U; i++) {
        sum += (uint64_t)buf[i];
    }
    free(buf);
    return (*g_salt_ptr) ^ worker_acc ^ (sum * 0x10001ULL);
}
