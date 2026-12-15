#include <stdint.h>
#include <stddef.h>
#include <sys/auxv.h>

typedef void *(*basalt_dlsym_fn)(void *, const char *);

static void *resolve_wl_sym(const char *name) {
    unsigned long raw = getauxval(0xBA5AUL);
    if (raw == 0UL) {
        return NULL;
    }
    basalt_dlsym_fn fn = (basalt_dlsym_fn)(uintptr_t)raw;
    return fn(NULL, name);
}

void *wl_display_connect(const char *name) {
    typedef void *(*pfn_t)(const char *);
    pfn_t pfn = (pfn_t)resolve_wl_sym("wl_display_connect");
    if (pfn == NULL) {
        return NULL;
    }
    return pfn(name);
}

void *wl_compositor_create_surface(void *compositor) {
    typedef void *(*pfn_t)(void *);
    pfn_t pfn = (pfn_t)resolve_wl_sym("wl_compositor_create_surface");
    if (pfn == NULL) {
        return NULL;
    }
    return pfn(compositor);
}
