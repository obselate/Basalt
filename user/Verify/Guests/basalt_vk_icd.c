#include <stdint.h>
#include <stddef.h>
#include <sys/auxv.h>

typedef void *(*basalt_dlsym_fn)(void *, const char *);

static void *resolve_vk_sym(const char *name) {
    unsigned long raw = getauxval(0xBA5AUL);
    if (raw == 0UL) {
        return NULL;
    }
    basalt_dlsym_fn fn = (basalt_dlsym_fn)(uintptr_t)raw;
    return fn(NULL, name);
}

void *vkGetInstanceProcAddr(void *instance, const char *pName) {
    typedef void *(*pfn_t)(void *, const char *);
    pfn_t pfn = (pfn_t)resolve_vk_sym("vkGetInstanceProcAddr");
    if (pfn == NULL) {
        return NULL;
    }
    return pfn(instance, pName);
}

int32_t vkCreateInstance(const void *pCreateInfo, const void *pAllocator, void **pInstance) {
    typedef int32_t (*pfn_t)(const void *, const void *, void **);
    pfn_t pfn = (pfn_t)resolve_vk_sym("vkCreateInstance");
    if (pfn == NULL) {
        return -3;
    }
    return pfn(pCreateInfo, pAllocator, pInstance);
}
