#include <stdint.h>

typedef void (*InitFn)(void);

#pragma section(".CRT$XCA", read)
#pragma section(".CRT$XCU", read)
#pragma section(".CRT$XCZ", read)
__declspec(allocate(".CRT$XCA")) static InitFn g_crt_xca[1] = {nullptr};
__declspec(allocate(".CRT$XCZ")) static InitFn g_crt_xcz[1] = {nullptr};

extern "C" {
__declspec(dllimport) uint32_t MathGetInitOrder(void);
__declspec(dllimport) uint32_t MathScaleValue(uint32_t x);
}

struct Dx12Vertex {
    int32_t x;
    int32_t y;
    uint32_t bgra;
};

class MeshGenerator {
public:
    virtual uint32_t Emit(Dx12Vertex *out3, uint32_t seed) const = 0;
};

class GradientMeshGenerator final : public MeshGenerator {
public:
    uint32_t Emit(Dx12Vertex *out3, uint32_t seed) const override {
        out3[0] = {118, 46, 0xFFF59E0Bu};
        out3[1] = {212, 156, 0xFFEC4899u};
        out3[2] = {24, 156, 0xFF22D3EEu};
        return MathScaleValue(seed) ^ 0x4200u;
    }
};

static uint32_t g_engine_init_stamp = 0;
static GradientMeshGenerator g_mesh_gen;

struct EngineCtor {
    EngineCtor() {
        uint32_t math_stamp = MathGetInitOrder();
        if (math_stamp == 1u) {
            g_engine_init_stamp = 2u;
        }
    }
};

static EngineCtor g_engine_ctor;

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

uint32_t EngineGetInitOrder(void) {
    return g_engine_init_stamp;
}

uint32_t EngineBuildDx12Triangle(Dx12Vertex *out3, uint32_t seed) {
    const MeshGenerator *gen = &g_mesh_gen;
    return gen->Emit(out3, seed);
}

}
