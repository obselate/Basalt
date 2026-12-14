#include <stdint.h>

extern "C" {
__declspec(dllimport) uint32_t MathScaleValue(uint32_t x);
__declspec(dllimport) void MathRecordDetach(void);
}

static uint32_t g_addon_attached = 0;

extern "C" {

int __stdcall _DllMainCRTStartup(void *hinst, uint32_t reason, void *reserved) {
    (void)hinst;
    (void)reserved;
    if (reason == 1u) {
        g_addon_attached = 1u;
    } else if (reason == 0u) {
        g_addon_attached = 0u;
        MathRecordDetach();
    }
    return 1;
}

uint32_t AddonTransform(uint32_t x) {
    return g_addon_attached ? (MathScaleValue(x) + 3u) : 0u;
}

uint32_t AddonOrdinalMix(uint32_t x) {
    return g_addon_attached ? (x ^ 0x1055u) : 0u;
}

}
