#include <stddef.h>
#include <stdint.h>

typedef struct {
    unsigned char e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} Elf64_Phdr;

typedef struct {
    int64_t d_tag;
    uint64_t d_val;
} Elf64_Dyn;

typedef struct {
    uint32_t st_name;
    unsigned char st_info;
    unsigned char st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
} Elf64_Sym;

typedef struct {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t r_addend;
} Elf64_Rela;

enum {
    PT_LOAD = 1,
    PT_DYNAMIC = 2,
    PT_PHDR = 6,
    PT_GNU_RELRO = 0x6474e552u,
    PF_X = 1,
    PF_W = 2,
    PF_R = 4,
    DT_NULL = 0,
    DT_NEEDED = 1,
    DT_PLTRELSZ = 2,
    DT_HASH = 4,
    DT_STRTAB = 5,
    DT_SYMTAB = 6,
    DT_RELA = 7,
    DT_RELASZ = 8,
    DT_INIT = 12,
    DT_JMPREL = 23,
    DT_INIT_ARRAY = 25,
    DT_INIT_ARRAYSZ = 27,
    R_X86_64_64 = 1,
    R_X86_64_GLOB_DAT = 6,
    R_X86_64_JUMP_SLOT = 7,
    R_X86_64_RELATIVE = 8,
    AT_NULL = 0,
    AT_PHDR = 3,
    AT_PHENT = 4,
    AT_PHNUM = 5,
    AT_BASE = 7,
    AT_ENTRY = 9,
    AT_BASALT_DLSYM = 0xBA5A,
    MAX_LOADED_OBJS = 16
};

typedef uint64_t (*BasaltDlsymFn)(void *, const char *);

typedef struct {
    int used;
    int relocated;
    int initialized;
    char name[32];
    uint64_t base;
    const Elf64_Dyn *dyn;
    const char *strtab;
    const Elf64_Sym *symtab;
    const uint32_t *hash;
    const Elf64_Rela *rela;
    uint64_t relasz;
    const Elf64_Rela *jmprel;
    uint64_t pltrelsz;
    uint64_t init_fn;
    uint64_t init_array;
    uint64_t init_arraysz;
    uint64_t relro_start;
    uint64_t relro_len;
} LoadedObject;

extern Elf64_Dyn _DYNAMIC[] __attribute__((visibility("hidden")));

static LoadedObject g_objs[MAX_LOADED_OBJS];
static int g_obj_count = 0;
static BasaltDlsymFn g_basalt_dlsym = 0;
static uint8_t g_heap_arena[131072] __attribute__((aligned(16)));
static size_t g_heap_pos = 0;

static inline int64_t dl_sys1(uint64_t n, uint64_t a0) {
    int64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a0) : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t dl_sys3(uint64_t n, uint64_t a0, uint64_t a1, uint64_t a2) {
    int64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t dl_sys4(uint64_t n, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    int64_t ret;
    register uint64_t r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t dl_sys6(
    uint64_t n,
    uint64_t a0,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5
) {
    int64_t ret;
    register uint64_t r10 __asm__("r10") = a3;
    register uint64_t r8 __asm__("r8") = a4;
    register uint64_t r9 __asm__("r9") = a5;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static void dl_die(int code) {
    dl_sys1(231, (uint64_t)code);
    for (;;) {
    }
}

static int dl_streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == *b;
}

static uint32_t dl_sysv_hash(const char *name) {
    uint32_t h = 0;
    while (*name) {
        h = (h << 4) + (unsigned char)*name++;
        uint32_t g = h & 0xF0000000u;
        if (g != 0) {
            h ^= g >> 24;
        }
        h &= ~g;
    }
    return h;
}

void *dl_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

void *dl_memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) {
        d[i] = (uint8_t)c;
    }
    return dst;
}

void *dl_memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) {
            d[i] = s[i];
        }
    } else if (d > s) {
        for (size_t i = n; i > 0; i--) {
            d[i - 1] = s[i - 1];
        }
    }
    return dst;
}

int dl_memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}

size_t dl_strlen(const char *s) {
    size_t n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

int dl_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

void *dl_malloc(size_t sz) {
    size_t aligned = (sz + 15u) & ~(size_t)15u;
    if (aligned == 0) {
        aligned = 16;
    }
    if (g_heap_pos + aligned > sizeof(g_heap_arena)) {
        return 0;
    }
    void *p = &g_heap_arena[g_heap_pos];
    g_heap_pos += aligned;
    dl_memset(p, 0, aligned);
    return p;
}

void *dl_calloc(size_t nmemb, size_t sz) {
    return dl_malloc(nmemb * sz);
}

void dl_free(void *p) {
    (void)p;
}

int dl_cxa_atexit(void (*fn)(void *), void *arg, void *dso) {
    (void)fn;
    (void)arg;
    (void)dso;
    return 0;
}

void dl_cxa_pure_virtual(void) {
    dl_die(99);
}

static void parse_dynamic(LoadedObject *obj) {
    if (!obj->dyn) {
        return;
    }
    for (const Elf64_Dyn *d = obj->dyn; d->d_tag != DT_NULL; d++) {
        uint64_t ptr = d->d_val;
        if (ptr < obj->base && ptr != 0) {
            ptr += obj->base;
        }
        switch (d->d_tag) {
            case DT_STRTAB:
                obj->strtab = (const char *)ptr;
                break;
            case DT_SYMTAB:
                obj->symtab = (const Elf64_Sym *)ptr;
                break;
            case DT_HASH:
                obj->hash = (const uint32_t *)ptr;
                break;
            case DT_RELA:
                obj->rela = (const Elf64_Rela *)ptr;
                break;
            case DT_RELASZ:
                obj->relasz = d->d_val;
                break;
            case DT_JMPREL:
                obj->jmprel = (const Elf64_Rela *)ptr;
                break;
            case DT_PLTRELSZ:
                obj->pltrelsz = d->d_val;
                break;
            case DT_INIT:
                obj->init_fn = ptr;
                break;
            case DT_INIT_ARRAY:
                obj->init_array = ptr;
                break;
            case DT_INIT_ARRAYSZ:
                obj->init_arraysz = d->d_val;
                break;
            default:
                break;
        }
    }
}

static uint64_t lookup_in_object(const LoadedObject *obj, const char *name) {
    if (!obj->used || !obj->symtab || !obj->strtab || !obj->hash) {
        return 0;
    }
    uint32_t nbucket = obj->hash[0];
    uint32_t nchain = obj->hash[1];
    if (nbucket == 0 || nchain == 0) {
        return 0;
    }
    const uint32_t *buckets = &obj->hash[2];
    const uint32_t *chains = &obj->hash[2 + nbucket];
    uint32_t h = dl_sysv_hash(name);
    for (uint32_t idx = buckets[h % nbucket]; idx != 0 && idx < nchain; idx = chains[idx]) {
        const Elf64_Sym *sym = &obj->symtab[idx];
        if (sym->st_shndx != 0 && dl_streq(obj->strtab + sym->st_name, name)) {
            return obj->base + sym->st_value;
        }
    }
    return 0;
}

static LoadedObject *load_shared_object(const char *soname);
static void relocate_object(LoadedObject *obj);
static void run_object_inits(LoadedObject *obj);

void *dl_dlopen(const char *filename, int flags) {
    (void)flags;
    if (!filename || !filename[0]) {
        return &g_objs[0];
    }
    LoadedObject *obj = load_shared_object(filename);
    if (!obj) {
        return 0;
    }
    for (int i = 1; i < g_obj_count; i++) {
        relocate_object(&g_objs[i]);
    }
    for (int i = 1; i < g_obj_count; i++) {
        run_object_inits(&g_objs[i]);
    }
    return obj;
}

void *dl_dlsym(void *handle, const char *symbol) {
    if (!symbol) {
        return 0;
    }
    if (handle != 0) {
        uint64_t addr = lookup_in_object((const LoadedObject *)handle, symbol);
        if (addr != 0) {
            return (void *)addr;
        }
    }
    for (int i = 1; i < g_obj_count; i++) {
        uint64_t addr = lookup_in_object(&g_objs[i], symbol);
        if (addr != 0) {
            return (void *)addr;
        }
    }
    if (g_basalt_dlsym) {
        return (void *)g_basalt_dlsym(handle, symbol);
    }
    return 0;
}

int dl_dlclose(void *handle) {
    return handle != 0 ? 0 : -1;
}

static uint64_t lookup_builtin_symbol(const char *name) {
    if (dl_streq(name, "dlopen")) return (uint64_t)&dl_dlopen;
    if (dl_streq(name, "dlsym")) return (uint64_t)&dl_dlsym;
    if (dl_streq(name, "dlclose")) return (uint64_t)&dl_dlclose;
    if (dl_streq(name, "__cxa_atexit")) return (uint64_t)&dl_cxa_atexit;
    if (dl_streq(name, "__cxa_pure_virtual")) return (uint64_t)&dl_cxa_pure_virtual;
    if (dl_streq(name, "memcpy")) return (uint64_t)&dl_memcpy;
    if (dl_streq(name, "memset")) return (uint64_t)&dl_memset;
    if (dl_streq(name, "memmove")) return (uint64_t)&dl_memmove;
    if (dl_streq(name, "memcmp")) return (uint64_t)&dl_memcmp;
    if (dl_streq(name, "strlen")) return (uint64_t)&dl_strlen;
    if (dl_streq(name, "strcmp")) return (uint64_t)&dl_strcmp;
    if (dl_streq(name, "malloc")) return (uint64_t)&dl_malloc;
    if (dl_streq(name, "calloc")) return (uint64_t)&dl_calloc;
    if (dl_streq(name, "free")) return (uint64_t)&dl_free;
    if (dl_streq(name, "_Znwm")) return (uint64_t)&dl_malloc;
    if (dl_streq(name, "_Znam")) return (uint64_t)&dl_malloc;
    if (dl_streq(name, "_ZdlPv")) return (uint64_t)&dl_free;
    if (dl_streq(name, "_ZdlPvm")) return (uint64_t)&dl_free;
    if (dl_streq(name, "_ZdaPv")) return (uint64_t)&dl_free;
    if (dl_streq(name, "_ZdaPvm")) return (uint64_t)&dl_free;
    return 0;
}

static uint64_t resolve_symbol_global(const char *name) {
    uint64_t builtin = lookup_builtin_symbol(name);
    if (builtin != 0) {
        return builtin;
    }
    for (int i = 0; i < g_obj_count; i++) {
        uint64_t addr = lookup_in_object(&g_objs[i], name);
        if (addr != 0) {
            return addr;
        }
    }
    if (g_basalt_dlsym) {
        uint64_t ext = g_basalt_dlsym(0, name);
        if (ext != 0) {
            return ext;
        }
    }
    return 0;
}

static LoadedObject *load_shared_object(const char *soname) {
    const char *leaf = soname;
    for (const char *p = soname; *p; p++) {
        if (*p == '/' && p[1] != '\0') {
            leaf = p + 1;
        }
    }

    for (int i = 1; i < g_obj_count; i++) {
        if (g_objs[i].used && dl_streq(g_objs[i].name, leaf)) {
            return &g_objs[i];
        }
    }
    if (g_obj_count >= MAX_LOADED_OBJS) {
        return 0;
    }

    char path[64];
    path[0] = '/';
    path[1] = 'l';
    path[2] = 'i';
    path[3] = 'b';
    path[4] = '/';
    size_t k = 5;
    for (size_t i = 0; leaf[i] && k < 62; i++) {
        path[k++] = leaf[i];
    }
    path[k] = '\0';

    int64_t fd = dl_sys4(257, (uint64_t)-100, (uint64_t)path, 0, 0);
    if (fd < 0) {
        return 0;
    }

    Elf64_Ehdr eh;
    if (dl_sys3(0, (uint64_t)fd, (uint64_t)&eh, sizeof(eh)) != (int64_t)sizeof(eh)) {
        dl_sys1(3, (uint64_t)fd);
        return 0;
    }
    if (eh.e_ident[0] != 0x7F || eh.e_ident[1] != 'E' || eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F' ||
        eh.e_phnum == 0 || eh.e_phnum > 16) {
        dl_sys1(3, (uint64_t)fd);
        return 0;
    }

    Elf64_Phdr phdrs[16];
    uint64_t ph_bytes = (uint64_t)eh.e_phnum * sizeof(Elf64_Phdr);
    if (dl_sys3(8, (uint64_t)fd, eh.e_phoff, 0) < 0 ||
        dl_sys3(0, (uint64_t)fd, (uint64_t)phdrs, ph_bytes) != (int64_t)ph_bytes) {
        dl_sys1(3, (uint64_t)fd);
        return 0;
    }

    uint64_t min_vaddr = ~0ULL;
    uint64_t max_vaddr = 0;
    uint64_t dyn_vaddr = 0;
    uint64_t relro_vaddr = 0;
    uint64_t relro_sz = 0;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (phdrs[i].p_type == PT_LOAD) {
            uint64_t lo = phdrs[i].p_vaddr & ~4095ULL;
            uint64_t hi = (phdrs[i].p_vaddr + phdrs[i].p_memsz + 4095ULL) & ~4095ULL;
            if (lo < min_vaddr) min_vaddr = lo;
            if (hi > max_vaddr) max_vaddr = hi;
        } else if (phdrs[i].p_type == PT_DYNAMIC) {
            dyn_vaddr = phdrs[i].p_vaddr;
        } else if (phdrs[i].p_type == PT_GNU_RELRO) {
            relro_vaddr = phdrs[i].p_vaddr;
            relro_sz = phdrs[i].p_memsz;
        }
    }
    if (min_vaddr >= max_vaddr) {
        dl_sys1(3, (uint64_t)fd);
        return 0;
    }

    uint64_t span = max_vaddr - min_vaddr;
    int64_t reserve = dl_sys6(9, 0, span, 0, 0x22, (uint64_t)-1, 0);
    if (reserve < 0) {
        dl_sys1(3, (uint64_t)fd);
        return 0;
    }
    uint64_t base = (uint64_t)reserve - min_vaddr;

    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0) {
            continue;
        }
        uint64_t page_v = phdrs[i].p_vaddr & ~4095ULL;
        uint64_t pad = phdrs[i].p_vaddr - page_v;
        uint64_t page_off = phdrs[i].p_offset & ~4095ULL;
        uint64_t map_len = (pad + phdrs[i].p_memsz + 4095ULL) & ~4095ULL;
        uint64_t prot = 0;
        if (phdrs[i].p_flags & PF_R) prot |= 1;
        if (phdrs[i].p_flags & PF_W) prot |= 2;
        if (phdrs[i].p_flags & PF_X) prot |= 4;
        int64_t seg = dl_sys6(9, base + page_v, map_len, prot, 0x12, (uint64_t)fd, page_off);
        if (seg < 0) {
            dl_sys1(3, (uint64_t)fd);
            return 0;
        }
        if ((phdrs[i].p_flags & PF_W) && phdrs[i].p_memsz > phdrs[i].p_filesz) {
            dl_memset(
                (void *)(base + phdrs[i].p_vaddr + phdrs[i].p_filesz),
                0,
                (size_t)(phdrs[i].p_memsz - phdrs[i].p_filesz)
            );
        }
    }
    dl_sys1(3, (uint64_t)fd);

    const Elf64_Dyn *dyn_ptr = dyn_vaddr ? (const Elf64_Dyn *)(base + dyn_vaddr) : 0;
    if (dyn_ptr) {
        const char *tmp_str = 0;
        for (const Elf64_Dyn *d = dyn_ptr; d->d_tag != DT_NULL; d++) {
            if (d->d_tag == DT_STRTAB) {
                tmp_str = (const char *)(d->d_val < base ? base + d->d_val : d->d_val);
                break;
            }
        }
        if (tmp_str) {
            for (const Elf64_Dyn *d = dyn_ptr; d->d_tag != DT_NULL; d++) {
                if (d->d_tag == DT_NEEDED) {
                    const char *dep = tmp_str + d->d_val;
                    if (!dl_streq(dep, "ldbasalt.so")) {
                        if (!load_shared_object(dep)) {
                            return 0;
                        }
                    }
                }
            }
        }
    }

    int slot = g_obj_count++;
    LoadedObject *obj = &g_objs[slot];
    dl_memset(obj, 0, sizeof(*obj));
    obj->used = 1;
    obj->base = base;
    obj->dyn = dyn_ptr;
    obj->relro_start = relro_vaddr ? (base + relro_vaddr) : 0;
    obj->relro_len = relro_sz;
    for (size_t i = 0; leaf[i] && i < 31; i++) {
        obj->name[i] = leaf[i];
    }
    parse_dynamic(obj);
    return obj;
}

static void apply_rela_table(const LoadedObject *obj, const Elf64_Rela *table, uint64_t byte_len) {
    if (!table || byte_len == 0) {
        return;
    }
    uint64_t count = byte_len / sizeof(Elf64_Rela);
    for (uint64_t i = 0; i < count; i++) {
        uint32_t r_type = (uint32_t)(table[i].r_info & 0xFFFFFFFFu);
        uint32_t r_sym = (uint32_t)(table[i].r_info >> 32);
        uint64_t *target = (uint64_t *)(obj->base + table[i].r_offset);
        if (r_type == R_X86_64_RELATIVE) {
            *target = obj->base + (uint64_t)table[i].r_addend;
        } else if (r_type == R_X86_64_64 || r_type == R_X86_64_GLOB_DAT || r_type == R_X86_64_JUMP_SLOT) {
            const char *sym_name = (obj->symtab && obj->strtab) ? (obj->strtab + obj->symtab[r_sym].st_name) : "";
            uint64_t addr = resolve_symbol_global(sym_name);
            if (addr == 0) {
                dl_die(77);
            }
            if (r_type == R_X86_64_64) {
                *target = addr + (uint64_t)table[i].r_addend;
            } else {
                *target = addr;
            }
        }
    }
}

static void relocate_object(LoadedObject *obj) {
    if (!obj->used || obj->relocated) {
        return;
    }
    apply_rela_table(obj, obj->rela, obj->relasz);
    apply_rela_table(obj, obj->jmprel, obj->pltrelsz);
    obj->relocated = 1;
    if (obj->relro_start != 0 && obj->relro_len != 0) {
        uint64_t start = obj->relro_start & ~4095ULL;
        uint64_t end = (obj->relro_start + obj->relro_len) & ~4095ULL;
        if (end > start) {
            dl_sys3(10, start, end - start, 1);
        }
    }
}

static void run_object_inits(LoadedObject *obj) {
    if (!obj->used || obj->initialized) {
        return;
    }
    obj->initialized = 1;
    if (obj->init_fn != 0) {
        ((void (*)(void))obj->init_fn)();
    }
    if (obj->init_array != 0 && obj->init_arraysz != 0) {
        uint64_t count = obj->init_arraysz / sizeof(uint64_t);
        const uint64_t *fns = (const uint64_t *)obj->init_array;
        for (uint64_t i = 0; i < count; i++) {
            if (fns[i] != 0 && fns[i] != ~0ULL) {
                ((void (*)(void))fns[i])();
            }
        }
    }
}

static void self_relocate(uint64_t ld_base) {
    const Elf64_Rela *rela = 0;
    uint64_t relasz = 0;
    for (const Elf64_Dyn *d = _DYNAMIC; d->d_tag != DT_NULL; d++) {
        if (d->d_tag == DT_RELA) {
            rela = (const Elf64_Rela *)(ld_base + d->d_val);
        } else if (d->d_tag == DT_RELASZ) {
            relasz = d->d_val;
        }
    }
    if (rela && relasz) {
        uint64_t n = relasz / sizeof(Elf64_Rela);
        for (uint64_t i = 0; i < n; i++) {
            if ((rela[i].r_info & 0xFFFFFFFFu) == R_X86_64_RELATIVE) {
                *(uint64_t *)(ld_base + rela[i].r_offset) = ld_base + (uint64_t)rela[i].r_addend;
            }
        }
    }
}

uint64_t _dl_start_c(uint64_t *init_sp) {
    uint64_t argc = init_sp[0];
    uint64_t *p = &init_sp[1 + argc + 1];
    while (*p != 0) {
        p++;
    }
    p++;

    uint64_t at_phdr = 0;
    uint64_t at_phent = 0;
    uint64_t at_phnum = 0;
    uint64_t at_base = 0;
    uint64_t at_entry = 0;
    uint64_t at_dlsym = 0;
    for (; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_PHDR) at_phdr = p[1];
        else if (p[0] == AT_PHENT) at_phent = p[1];
        else if (p[0] == AT_PHNUM) at_phnum = p[1];
        else if (p[0] == AT_BASE) at_base = p[1];
        else if (p[0] == AT_ENTRY) at_entry = p[1];
        else if (p[0] == AT_BASALT_DLSYM) at_dlsym = p[1];
    }

    self_relocate(at_base);
    g_basalt_dlsym = (BasaltDlsymFn)at_dlsym;
    g_obj_count = 1;

    uint64_t main_base = 0;
    uint64_t main_dyn_vaddr = 0;
    uint64_t main_relro_vaddr = 0;
    uint64_t main_relro_sz = 0;
    for (uint64_t i = 0; i < at_phnum; i++) {
        const Elf64_Phdr *ph = (const Elf64_Phdr *)(at_phdr + i * at_phent);
        if (ph->p_type == PT_PHDR) {
            main_base = at_phdr - ph->p_vaddr;
        } else if (ph->p_type == PT_DYNAMIC) {
            main_dyn_vaddr = ph->p_vaddr;
        } else if (ph->p_type == PT_GNU_RELRO) {
            main_relro_vaddr = ph->p_vaddr;
            main_relro_sz = ph->p_memsz;
        }
    }

    LoadedObject *main_obj = &g_objs[0];
    dl_memset(main_obj, 0, sizeof(*main_obj));
    main_obj->used = 1;
    main_obj->name[0] = 'm';
    main_obj->name[1] = 'a';
    main_obj->name[2] = 'i';
    main_obj->name[3] = 'n';
    main_obj->base = main_base;
    main_obj->dyn = main_dyn_vaddr ? (const Elf64_Dyn *)(main_base + main_dyn_vaddr) : 0;
    main_obj->relro_start = main_relro_vaddr ? (main_base + main_relro_vaddr) : 0;
    main_obj->relro_len = main_relro_sz;
    parse_dynamic(main_obj);

    if (main_obj->dyn && main_obj->strtab) {
        for (const Elf64_Dyn *d = main_obj->dyn; d->d_tag != DT_NULL; d++) {
            if (d->d_tag == DT_NEEDED) {
                const char *dep = main_obj->strtab + d->d_val;
                if (!dl_streq(dep, "ldbasalt.so")) {
                    if (!load_shared_object(dep)) {
                        dl_die(71);
                    }
                }
            }
        }
    }

    for (int i = 1; i < g_obj_count; i++) {
        relocate_object(&g_objs[i]);
    }
    relocate_object(main_obj);

    for (int i = 1; i < g_obj_count; i++) {
        run_object_inits(&g_objs[i]);
    }
    run_object_inits(main_obj);

    return at_entry;
}

__asm__(
    ".text\n"
    ".globl _dl_entry\n"
    "_dl_entry:\n"
    "mov %rsp, %rbx\n"
    "mov %rsp, %rdi\n"
    "and $-16, %rsp\n"
    "call _dl_start_c\n"
    "mov %rbx, %rsp\n"
    "xor %edx, %edx\n"
    "jmp *%rax\n"
);
