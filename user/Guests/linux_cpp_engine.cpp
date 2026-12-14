#include <stddef.h>
#include <stdint.h>

void *operator new(size_t sz);
void operator delete(void *p) noexcept;
void operator delete(void *p, size_t) noexcept;

namespace basalt_cpp {

struct SceneVertex {
    int32_t x;
    int32_t y;
    uint32_t bgra;
};

template <uint32_t Mul, uint32_t Add>
struct LinearMix {
    static constexpr uint32_t Eval(uint32_t v) { return (v * Mul) + Add; }
};

class SceneNode {
public:
    virtual ~SceneNode() = default;
    virtual uint32_t Evaluate(uint32_t seed) const = 0;
    virtual void EmitTriangle(SceneVertex *out3) const = 0;
};

class TriangleNode final : public SceneNode {
public:
    explicit TriangleNode(uint32_t bias) : _bias(bias) {}

    uint32_t Evaluate(uint32_t seed) const override {
        return LinearMix<17u, 0x105u>::Eval(seed ^ _bias);
    }

    void EmitTriangle(SceneVertex *out3) const override {
        out3[0] = {118, 20, 0xFF38BDF8u};
        out3[1] = {204, 152, 0xFF34D399u};
        out3[2] = {108, 152, 0xFFA78BFAu};
    }

private:
    uint32_t _bias;
};

static uint32_t g_lib_ctor_state = 0;

struct LibInitializer {
    LibInitializer() { g_lib_ctor_state = 0x11B0C200u; }
};

static LibInitializer g_lib_init;

}

extern "C" {

__attribute__((visibility("default")))
uint32_t cpp_engine_ctor_state(void) {
    return basalt_cpp::g_lib_ctor_state;
}

__attribute__((visibility("default")))
uint32_t cpp_engine_version(void) {
    return 0x20200001u;
}

__attribute__((visibility("default")))
uint32_t cpp_engine_build_scene(basalt_cpp::SceneVertex *out3, uint32_t seed) {
    basalt_cpp::SceneNode *node = new basalt_cpp::TriangleNode(0x5Au);
    uint32_t score = node->Evaluate(seed);
    node->EmitTriangle(out3);
    delete node;
    return score;
}

}
