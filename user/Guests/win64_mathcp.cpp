#include <stdint.h>

typedef void (*InitFn)(void);

#pragma section(".CRT$XCA", read)
#pragma section(".CRT$XCU", read)
#pragma section(".CRT$XCZ", read)
__declspec(allocate(".CRT$XCA")) static InitFn g_crt_xca[1] = {nullptr};
__declspec(allocate(".CRT$XCZ")) static InitFn g_crt_xcz[1] = {nullptr};

static uint32_t g_init_seq = 0;
static uint32_t g_math_init_stamp = 0;
static uint32_t g_detach_count = 0;

struct MathCtor {
    MathCtor() {
        g_init_seq += 1u;
        g_math_init_stamp = g_init_seq;
    }
};

static MathCtor g_math_ctor;

extern "C" {

int __stdcall _DllMainCRTStartup(void *hinst, uint32_t reason, void *reserved) {
    (void)hinst;
    (void)reserved;
    if (reason == 1u) {
        for (InitFn *fn = g_crt_xca + 1; fn < g_crt_xcz; ++fn) {
            if (*fn) {
                (*fn)();
            }
        }
    }
    return 1;
}

uint32_t MathGetInitOrder(void) {
    return g_math_init_stamp;
}

uint32_t MathScaleValue(uint32_t x) {
    return (x * 7u) + 19u;
}

void MathRecordDetach(void) {
    g_detach_count += 1u;
}

uint32_t MathGetDetachCount(void) {
    return g_detach_count;
}

}
