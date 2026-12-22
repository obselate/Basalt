#include "basalt_pal_internal.h"

#define PAL_MAX_REGIONS 128U
#define PAL_MAX_COMMITS 512U
#define PAL_HEAP_CHUNK_BYTES (1024ULL * 1024ULL)

typedef struct pal_va_region {
    uint64_t base;
    uint64_t size;
    uint32_t active;
    uint32_t initial_protect;
} pal_va_region_t;

typedef struct pal_commit_chunk {
    uint64_t base;
    uint64_t size;
    basalt_handle_t vmo;
    uint32_t protect;
    uint32_t active;
} pal_commit_chunk_t;

typedef struct pal_memory_basic_info {
    void *base_address;
    void *allocation_base;
    uint32_t allocation_protect;
    uint16_t partition_id;
    uint16_t pad0;
    size_t region_size;
    uint32_t state;
    uint32_t protect;
    uint32_t type;
    uint32_t pad1;
} pal_memory_basic_info_t;

typedef struct pal_system_info {
    uint16_t processor_arch;
    uint16_t reserved;
    uint32_t page_size;
    void *min_app_addr;
    void *max_app_addr;
    uintptr_t active_proc_mask;
    uint32_t num_processors;
    uint32_t processor_type;
    uint32_t alloc_granularity;
    uint16_t processor_level;
    uint16_t processor_revision;
} pal_system_info_t;

typedef struct pal_memory_status_ex {
    uint32_t length;
    uint32_t memory_load;
    uint64_t total_phys;
    uint64_t avail_phys;
    uint64_t total_page_file;
    uint64_t avail_page_file;
    uint64_t total_virtual;
    uint64_t avail_virtual;
    uint64_t avail_extended_virtual;
} pal_memory_status_ex_t;

typedef struct pal_process_memory_counters {
    uint32_t cb;
    uint32_t page_fault_count;
    size_t peak_working_set_size;
    size_t working_set_size;
    size_t quota_peak_paged_pool_usage;
    size_t quota_paged_pool_usage;
    size_t quota_peak_non_paged_pool_usage;
    size_t quota_non_paged_pool_usage;
    size_t pagefile_usage;
    size_t peak_pagefile_usage;
} pal_process_memory_counters_t;

typedef struct pal_heap_hdr {
    size_t size;
    uint32_t is_free;
    uint32_t magic;
    struct pal_heap_hdr *next;
} pal_heap_hdr_t;

static volatile uint32_t g_mem_lock = 0;
static volatile uint32_t g_heap_lock = 0;
static uint64_t g_va_cursor = PAL_VA_START;
static pal_va_region_t g_regions[PAL_MAX_REGIONS];
static pal_commit_chunk_t g_commits[PAL_MAX_COMMITS];
static uint64_t g_committed_bytes = 0;
static pal_heap_hdr_t *g_heap_head = NULL;

void basalt_pal_spin_lock(volatile uint32_t *lock) {
    while (__atomic_exchange_n(lock, 1U, __ATOMIC_ACQUIRE) != 0U) {
        SipSpinPause();
    }
}

void basalt_pal_spin_unlock(volatile uint32_t *lock) {
    __atomic_store_n(lock, 0U, __ATOMIC_RELEASE);
}

static int try_align_up(uint64_t val, uint64_t align, uint64_t *out_val) {
    if (align == 0ULL || (align & (align - 1ULL)) != 0ULL) {
        return 0;
    }
    if (val > UINT64_MAX - (align - 1ULL)) {
        return 0;
    }
    *out_val = (val + align - 1ULL) & ~(align - 1ULL);
    return 1;
}

static uint64_t align_down(uint64_t val, uint64_t align) {
    return val & ~(align - 1ULL);
}

static int is_allowed_win_prot(uint32_t protect) {
    uint32_t base = protect & 0xFFU;
    if (base == PAL_PAGE_EXECUTE_READWRITE || base == 0x80U) {
        return 0;
    }
    return base == PAL_PAGE_NOACCESS ||
           base == PAL_PAGE_READONLY ||
           base == PAL_PAGE_READWRITE ||
           base == PAL_PAGE_WRITECOPY ||
           base == PAL_PAGE_EXECUTE ||
           base == PAL_PAGE_EXECUTE_READ;
}

static uint64_t win_prot_to_basalt(uint32_t protect) {
    uint32_t base = protect & 0xFFU;
    if (base == PAL_PAGE_NOACCESS) {
        return BASALT_PROT_READ;
    }
    if (base == PAL_PAGE_READONLY) {
        return BASALT_PROT_READ;
    }
    if (base == PAL_PAGE_EXECUTE || base == PAL_PAGE_EXECUTE_READ) {
        return BASALT_PROT_READ_EXEC;
    }
    return BASALT_PROT_READ_WRITE;
}

static void release_region_and_commits_locked(uint64_t base) {
    uint64_t r0 = base;
    uint64_t r1 = base;
    for (uint32_t i = 0; i < PAL_MAX_REGIONS; i++) {
        if (g_regions[i].active && g_regions[i].base == base) {
            r0 = g_regions[i].base;
            r1 = r0 + g_regions[i].size;
            g_regions[i].active = 0U;
            break;
        }
    }
    if (r1 <= r0) {
        return;
    }
    for (uint32_t i = 0; i < PAL_MAX_COMMITS; i++) {
        if (!g_commits[i].active) {
            continue;
        }
        if (g_commits[i].base >= r0 && g_commits[i].base + g_commits[i].size <= r1) {
            basalt_vmo_unmap(0ULL, g_commits[i].vmo, g_commits[i].base, 0ULL, g_commits[i].size);
            basalt_cap_revoke(g_commits[i].vmo, 1ULL);
            if (g_committed_bytes >= g_commits[i].size) {
                g_committed_bytes -= g_commits[i].size;
            }
            g_commits[i].active = 0U;
        }
    }
}

void basalt_pal_mem_init(void) {
    g_va_cursor = PAL_VA_START;
    g_committed_bytes = 0;
    g_heap_head = NULL;
}

static uint64_t reserve_va_locked(uint64_t req_addr, uint64_t size, uint32_t protect) {
    uint64_t aligned_size = 0ULL;
    if (size == 0ULL || !try_align_up(size, PAL_ALLOC_GRANULARITY, &aligned_size) ||
        aligned_size == 0ULL || aligned_size > (PAL_VA_END - PAL_VA_START)) {
        return 0ULL;
    }
    uint64_t candidate = req_addr != 0ULL ? align_down(req_addr, PAL_ALLOC_GRANULARITY) : g_va_cursor;
    if (candidate < PAL_VA_START || candidate + aligned_size > PAL_VA_END || candidate + aligned_size < candidate) {
        if (req_addr != 0ULL) {
            return 0ULL;
        }
        candidate = g_va_cursor;
        if (candidate < PAL_VA_START || candidate + aligned_size > PAL_VA_END || candidate + aligned_size < candidate) {
            candidate = PAL_VA_START;
        }
    }
    for (uint32_t pass = 0; pass < 2U; pass++) {
        bool clash = false;
        for (uint32_t i = 0; i < PAL_MAX_REGIONS; i++) {
            if (!g_regions[i].active) {
                continue;
            }
            uint64_t r0 = g_regions[i].base;
            uint64_t r1 = r0 + g_regions[i].size;
            if (candidate < r1 && candidate + aligned_size > r0) {
                clash = true;
                if (!try_align_up(r1, PAL_ALLOC_GRANULARITY, &candidate)) {
                    return 0ULL;
                }
                break;
            }
        }
        if (!clash && candidate + aligned_size >= candidate && candidate + aligned_size <= PAL_VA_END) {
            for (uint32_t i = 0; i < PAL_MAX_REGIONS; i++) {
                if (!g_regions[i].active) {
                    g_regions[i].base = candidate;
                    g_regions[i].size = aligned_size;
                    g_regions[i].active = 1U;
                    g_regions[i].initial_protect = protect;
                    if (candidate + aligned_size > g_va_cursor) {
                        g_va_cursor = candidate + aligned_size;
                    }
                    return candidate;
                }
            }
            return 0ULL;
        }
        if (req_addr != 0ULL) {
            return 0ULL;
        }
    }
    return 0ULL;
}

static int commit_range_locked(uint64_t start, uint64_t end, uint32_t protect) {
    uint64_t cursor = start;
    uint64_t bprot = win_prot_to_basalt(protect);

    while (cursor < end) {
        uint64_t next_stop = end;
        bool already_committed = false;

        for (uint32_t i = 0; i < PAL_MAX_COMMITS; i++) {
            if (!g_commits[i].active) {
                continue;
            }
            uint64_t c0 = g_commits[i].base;
            uint64_t c1 = c0 + g_commits[i].size;
            if (cursor >= c0 && cursor < c1) {
                cursor = c1 < end ? c1 : end;
                already_committed = true;
                break;
            }
            if (c0 > cursor && c0 < next_stop) {
                next_stop = c0;
            }
        }
        if (already_committed) {
            continue;
        }

        uint64_t gap_len = next_stop - cursor;
        int slot = -1;
        for (uint32_t i = 0; i < PAL_MAX_COMMITS; i++) {
            if (!g_commits[i].active) {
                slot = (int)i;
                break;
            }
        }
        if (slot < 0) {
            return 0;
        }

        basalt_handle_t vmo = 0ULL;
        if (basalt_vmo_create(gap_len, &vmo) != BASALT_STATUS_OK || vmo == 0ULL) {
            return 0;
        }
        uint64_t mapped = 0ULL;
        if (basalt_vmo_map(0ULL, vmo, cursor, 0ULL, gap_len, bprot, &mapped) != BASALT_STATUS_OK) {
            basalt_cap_revoke(vmo, 1ULL);
            return 0;
        }

        g_commits[slot].base = cursor;
        g_commits[slot].size = gap_len;
        g_commits[slot].vmo = vmo;
        g_commits[slot].protect = protect;
        g_commits[slot].active = 1U;
        g_committed_bytes += gap_len;
        cursor = next_stop;
    }
    return 1;
}

void *basalt_pal_alloc_raw_pages(uint64_t byte_len, basalt_handle_t *out_vmo) {
    uint64_t len = 0ULL;
    if (!try_align_up(byte_len == 0ULL ? PAL_PAGE_SIZE : byte_len, PAL_PAGE_SIZE, &len) ||
        len == 0ULL || len > (PAL_VA_END - PAL_VA_START)) {
        return NULL;
    }
    basalt_pal_spin_lock(&g_mem_lock);
    uint64_t va = reserve_va_locked(0ULL, len, PAL_PAGE_READWRITE);
    basalt_pal_spin_unlock(&g_mem_lock);
    if (va == 0ULL) {
        return NULL;
    }
    basalt_handle_t vmo = 0ULL;
    if (basalt_vmo_create(len, &vmo) != BASALT_STATUS_OK) {
        basalt_pal_spin_lock(&g_mem_lock);
        release_region_and_commits_locked(va);
        basalt_pal_spin_unlock(&g_mem_lock);
        return NULL;
    }
    uint64_t mapped = 0ULL;
    if (basalt_vmo_map(0ULL, vmo, va, 0ULL, len, BASALT_PROT_READ_WRITE, &mapped) != BASALT_STATUS_OK) {
        basalt_cap_revoke(vmo, 1ULL);
        basalt_pal_spin_lock(&g_mem_lock);
        release_region_and_commits_locked(va);
        basalt_pal_spin_unlock(&g_mem_lock);
        return NULL;
    }
    if (out_vmo != NULL) {
        *out_vmo = vmo;
    }
    return (void *)(uintptr_t)mapped;
}

void basalt_pal_free_raw_pages(void *ptr, uint64_t byte_len, basalt_handle_t vmo) {
    if (ptr == NULL || vmo == 0ULL) {
        return;
    }
    uint64_t len = 0ULL;
    if (!try_align_up(byte_len == 0ULL ? PAL_PAGE_SIZE : byte_len, PAL_PAGE_SIZE, &len) || len == 0ULL) {
        return;
    }
    uint64_t va = (uint64_t)(uintptr_t)ptr;
    basalt_vmo_unmap(0ULL, vmo, va, 0ULL, len);
    basalt_cap_revoke(vmo, 1ULL);
    basalt_pal_spin_lock(&g_mem_lock);
    release_region_and_commits_locked(va);
    basalt_pal_spin_unlock(&g_mem_lock);
}

void *VirtualAlloc(void *addr, size_t size, uint32_t alloc_type, uint32_t protect) {
    if (size == 0 || !is_allowed_win_prot(protect)) {
        return NULL;
    }
    if ((uint64_t)size > (PAL_VA_END - PAL_VA_START)) {
        return NULL;
    }
    basalt_pal_spin_lock(&g_mem_lock);
    uint64_t req = (uint64_t)(uintptr_t)addr;
    uint64_t base = req;
    bool reserved_now = false;

    if ((alloc_type & PAL_MEM_RESERVE) != 0U || req == 0ULL) {
        base = reserve_va_locked(req, (uint64_t)size, protect);
        if (base == 0ULL) {
            basalt_pal_spin_unlock(&g_mem_lock);
            return NULL;
        }
        reserved_now = true;
    }

    if ((alloc_type & PAL_MEM_COMMIT) != 0U) {
        uint64_t cstart = align_down(base, PAL_PAGE_SIZE);
        uint64_t end_raw = base + (uint64_t)size;
        uint64_t cend = 0ULL;
        if (end_raw < base || !try_align_up(end_raw, PAL_PAGE_SIZE, &cend) ||
            cend <= cstart || cstart < PAL_VA_START || cend > PAL_VA_END ||
            !commit_range_locked(cstart, cend, protect)) {
            if (reserved_now) {
                release_region_and_commits_locked(base);
            }
            basalt_pal_spin_unlock(&g_mem_lock);
            return NULL;
        }
    }

    basalt_pal_spin_unlock(&g_mem_lock);
    return (void *)(uintptr_t)base;
}
PAL_IAT_ALIAS(VirtualAlloc);

void *VirtualAllocExNuma(void *proc, void *addr, size_t size, uint32_t alloc_type, uint32_t protect, uint32_t node) {
    (void)proc;
    (void)node;
    return VirtualAlloc(addr, size, alloc_type, protect);
}
PAL_IAT_ALIAS(VirtualAllocExNuma);

int VirtualFree(void *addr, size_t size, uint32_t free_type) {
    if (addr == NULL) {
        return 0;
    }
    uint64_t target = (uint64_t)(uintptr_t)addr;
    basalt_pal_spin_lock(&g_mem_lock);

    if ((free_type & PAL_MEM_RELEASE) != 0U) {
        uint64_t r0 = target;
        uint64_t r1 = target;
        for (uint32_t i = 0; i < PAL_MAX_REGIONS; i++) {
            if (g_regions[i].active && g_regions[i].base == target) {
                r0 = g_regions[i].base;
                r1 = r0 + g_regions[i].size;
                g_regions[i].active = 0U;
                break;
            }
        }
        for (uint32_t i = 0; i < PAL_MAX_COMMITS; i++) {
            if (!g_commits[i].active) {
                continue;
            }
            if (g_commits[i].base >= r0 && g_commits[i].base + g_commits[i].size <= r1) {
                basalt_vmo_unmap(0ULL, g_commits[i].vmo, g_commits[i].base, 0ULL, g_commits[i].size);
                basalt_cap_revoke(g_commits[i].vmo, 1ULL);
                if (g_committed_bytes >= g_commits[i].size) {
                    g_committed_bytes -= g_commits[i].size;
                }
                g_commits[i].active = 0U;
            }
        }
        basalt_pal_spin_unlock(&g_mem_lock);
        return 1;
    }

    if ((free_type & PAL_MEM_DECOMMIT) != 0U && size > 0) {
        uint64_t d0 = align_down(target, PAL_PAGE_SIZE);
        uint64_t end_raw = target + (uint64_t)size;
        uint64_t d1 = 0ULL;
        if (end_raw < target || !try_align_up(end_raw, PAL_PAGE_SIZE, &d1) || d1 <= d0) {
            basalt_pal_spin_unlock(&g_mem_lock);
            return 0;
        }
        for (uint32_t i = 0; i < PAL_MAX_COMMITS; i++) {
            if (!g_commits[i].active) {
                continue;
            }
            uint64_t c0 = g_commits[i].base;
            uint64_t c1 = c0 + g_commits[i].size;
            if (c0 >= d0 && c1 <= d1) {
                basalt_vmo_unmap(0ULL, g_commits[i].vmo, c0, 0ULL, g_commits[i].size);
                basalt_cap_revoke(g_commits[i].vmo, 1ULL);
                if (g_committed_bytes >= g_commits[i].size) {
                    g_committed_bytes -= g_commits[i].size;
                }
                g_commits[i].active = 0U;
            }
        }
    }

    basalt_pal_spin_unlock(&g_mem_lock);
    return 1;
}
PAL_IAT_ALIAS(VirtualFree);

int VirtualProtect(void *addr, size_t size, uint32_t new_protect, uint32_t *old_protect) {
    if (old_protect != NULL) {
        *old_protect = PAL_PAGE_READWRITE;
    }
    if (addr == NULL || size == 0 || !is_allowed_win_prot(new_protect)) {
        return 0;
    }
    uint64_t target = (uint64_t)(uintptr_t)addr;
    uint64_t end_raw = target + (uint64_t)size;
    uint64_t p0 = align_down(target, PAL_PAGE_SIZE);
    uint64_t p1 = 0ULL;
    if (end_raw < target || !try_align_up(end_raw, PAL_PAGE_SIZE, &p1) || p1 <= p0) {
        return 0;
    }
    uint64_t bprot = win_prot_to_basalt(new_protect);

    basalt_pal_spin_lock(&g_mem_lock);
    for (uint32_t i = 0; i < PAL_MAX_COMMITS; i++) {
        if (!g_commits[i].active) {
            continue;
        }
        uint64_t c0 = g_commits[i].base;
        uint64_t c1 = c0 + g_commits[i].size;
        uint64_t o0 = p0 > c0 ? p0 : c0;
        uint64_t o1 = p1 < c1 ? p1 : c1;
        if (o0 < o1) {
            if (old_protect != NULL) {
                *old_protect = g_commits[i].protect;
            }
            uint64_t ignored = 0ULL;
            if (basalt_vmo_map(0ULL, g_commits[i].vmo, o0, o0 - c0, o1 - o0, bprot | BASALT_PROT_REPLACE, &ignored) != BASALT_STATUS_OK) {
                basalt_pal_spin_unlock(&g_mem_lock);
                return 0;
            }
            if (o0 == c0 && o1 == c1) {
                g_commits[i].protect = new_protect;
            }
        }
    }
    basalt_pal_spin_unlock(&g_mem_lock);
    return 1;
}
PAL_IAT_ALIAS(VirtualProtect);

size_t VirtualQuery(const void *addr, pal_memory_basic_info_t *buf, size_t len) {
    if (buf == NULL || len < sizeof(pal_memory_basic_info_t)) {
        return 0;
    }
    SipMemZero((uint64_t)(uintptr_t)buf, sizeof(pal_memory_basic_info_t));
    uint64_t q = align_down((uint64_t)(uintptr_t)addr, PAL_PAGE_SIZE);

    basalt_pal_spin_lock(&g_mem_lock);
    for (uint32_t i = 0; i < PAL_MAX_COMMITS; i++) {
        if (g_commits[i].active && q >= g_commits[i].base && q < g_commits[i].base + g_commits[i].size) {
            buf->base_address = (void *)(uintptr_t)q;
            buf->allocation_base = (void *)(uintptr_t)g_commits[i].base;
            buf->allocation_protect = g_commits[i].protect;
            buf->region_size = (size_t)((g_commits[i].base + g_commits[i].size) - q);
            buf->state = PAL_MEM_COMMIT;
            buf->protect = g_commits[i].protect;
            buf->type = PAL_MEM_PRIVATE;
            basalt_pal_spin_unlock(&g_mem_lock);
            return sizeof(pal_memory_basic_info_t);
        }
    }
    for (uint32_t i = 0; i < PAL_MAX_REGIONS; i++) {
        if (g_regions[i].active && q >= g_regions[i].base && q < g_regions[i].base + g_regions[i].size) {
            buf->base_address = (void *)(uintptr_t)q;
            buf->allocation_base = (void *)(uintptr_t)g_regions[i].base;
            buf->allocation_protect = g_regions[i].initial_protect;
            buf->region_size = (size_t)((g_regions[i].base + g_regions[i].size) - q);
            buf->state = PAL_MEM_RESERVE;
            buf->protect = PAL_PAGE_NOACCESS;
            buf->type = PAL_MEM_PRIVATE;
            basalt_pal_spin_unlock(&g_mem_lock);
            return sizeof(pal_memory_basic_info_t);
        }
    }
    basalt_pal_spin_unlock(&g_mem_lock);

    buf->base_address = (void *)(uintptr_t)q;
    buf->allocation_base = (void *)(uintptr_t)q;
    buf->region_size = PAL_PAGE_SIZE;
    buf->state = PAL_MEM_FREE;
    buf->protect = PAL_PAGE_NOACCESS;
    return sizeof(pal_memory_basic_info_t);
}
PAL_IAT_ALIAS(VirtualQuery);

int VirtualUnlock(void *addr, size_t size) {
    (void)addr;
    (void)size;
    return 1;
}
PAL_IAT_ALIAS(VirtualUnlock);

uint32_t GetWriteWatch(uint32_t flags, void *base, size_t size, void **addrs, uintptr_t *count, uint32_t *granularity) {
    (void)flags;
    (void)base;
    (void)size;
    (void)addrs;
    if (count != NULL) {
        *count = 0;
    }
    if (granularity != NULL) {
        *granularity = (uint32_t)PAL_PAGE_SIZE;
    }
    return 0U;
}
PAL_IAT_ALIAS(GetWriteWatch);

uint32_t ResetWriteWatch(void *base, size_t size) {
    (void)base;
    (void)size;
    return 0U;
}
PAL_IAT_ALIAS(ResetWriteWatch);

void GetSystemInfo(pal_system_info_t *info) {
    if (info == NULL) {
        return;
    }
    SipMemZero((uint64_t)(uintptr_t)info, sizeof(pal_system_info_t));
#if defined(__aarch64__) || defined(_M_ARM64)
    info->processor_arch = 12U;
#else
    info->processor_arch = 9U;
#endif
    info->page_size = (uint32_t)PAL_PAGE_SIZE;
    info->min_app_addr = (void *)(uintptr_t)0x00010000ULL;
    info->max_app_addr = (void *)(uintptr_t)0x00007FFFFFFEFFFFULL;
    info->active_proc_mask = 1U;
    info->num_processors = 1U;
    info->alloc_granularity = (uint32_t)PAL_ALLOC_GRANULARITY;
}
PAL_IAT_ALIAS(GetSystemInfo);

size_t GetLargePageMinimum(void) {
    return 0;
}
PAL_IAT_ALIAS(GetLargePageMinimum);

int GlobalMemoryStatusEx(pal_memory_status_ex_t *st) {
    if (st == NULL || st->length < sizeof(pal_memory_status_ex_t)) {
        return 0;
    }
    uint64_t budget = 32ULL * 1024ULL * 1024ULL;
    uint64_t used = g_committed_bytes;
    uint64_t avail = used < budget ? (budget - used) : (1024ULL * 1024ULL);
    st->memory_load = (uint32_t)((used * 100ULL) / budget);
    st->total_phys = budget;
    st->avail_phys = avail;
    st->total_page_file = budget;
    st->avail_page_file = avail;
    st->total_virtual = PAL_VA_END - PAL_VA_START;
    st->avail_virtual = (PAL_VA_END - PAL_VA_START) - used;
    st->avail_extended_virtual = 0ULL;
    return 1;
}
PAL_IAT_ALIAS(GlobalMemoryStatusEx);

int K32GetProcessMemoryInfo(void *proc, pal_process_memory_counters_t *pmc, uint32_t cb) {
    (void)proc;
    if (pmc == NULL || cb < sizeof(pal_process_memory_counters_t)) {
        return 0;
    }
    SipMemZero((uint64_t)(uintptr_t)pmc, sizeof(pal_process_memory_counters_t));
    pmc->cb = sizeof(pal_process_memory_counters_t);
    pmc->working_set_size = (size_t)g_committed_bytes;
    pmc->peak_working_set_size = (size_t)g_committed_bytes;
    pmc->pagefile_usage = (size_t)g_committed_bytes;
    pmc->peak_pagefile_usage = (size_t)g_committed_bytes;
    return 1;
}
PAL_IAT_ALIAS(K32GetProcessMemoryInfo);

void *CreateMemoryResourceNotification(uint32_t type) {
    (void)type;
    return NULL;
}
PAL_IAT_ALIAS(CreateMemoryResourceNotification);

void *malloc(size_t size) {
    uint64_t req64 = 0ULL;
    if (!try_align_up(size == 0 ? 16ULL : (uint64_t)size, 16ULL, &req64) ||
        req64 == 0ULL || req64 > (PAL_VA_END - PAL_VA_START) - sizeof(pal_heap_hdr_t)) {
        return NULL;
    }
    size_t req = (size_t)req64;
    basalt_pal_spin_lock(&g_heap_lock);

    pal_heap_hdr_t *cur = g_heap_head;
    while (cur != NULL) {
        if (cur->is_free && cur->size >= req) {
            if (cur->size >= req + sizeof(pal_heap_hdr_t) + 32ULL) {
                pal_heap_hdr_t *split = (pal_heap_hdr_t *)((uint8_t *)(cur + 1) + req);
                split->size = cur->size - req - sizeof(pal_heap_hdr_t);
                split->is_free = 1U;
                split->magic = 0xB45A1701U;
                split->next = cur->next;
                cur->size = req;
                cur->next = split;
            }
            cur->is_free = 0U;
            basalt_pal_spin_unlock(&g_heap_lock);
            return (void *)(cur + 1);
        }
        cur = cur->next;
    }

    uint64_t total_needed = sizeof(pal_heap_hdr_t) + req64;
    uint64_t slab_bytes = PAL_HEAP_CHUNK_BYTES;
    if (total_needed > PAL_HEAP_CHUNK_BYTES && !try_align_up(total_needed, PAL_PAGE_SIZE, &slab_bytes)) {
        basalt_pal_spin_unlock(&g_heap_lock);
        return NULL;
    }
    basalt_pal_spin_unlock(&g_heap_lock);

    basalt_handle_t slab_vmo = 0ULL;
    void *slab = basalt_pal_alloc_raw_pages(slab_bytes, &slab_vmo);
    if (slab == NULL) {
        return NULL;
    }

    basalt_pal_spin_lock(&g_heap_lock);
    pal_heap_hdr_t *hdr = (pal_heap_hdr_t *)slab;
    hdr->size = (size_t)(slab_bytes - sizeof(pal_heap_hdr_t));
    hdr->is_free = 0U;
    hdr->magic = 0xB45A1701U;
    hdr->next = g_heap_head;
    if (hdr->size >= req + sizeof(pal_heap_hdr_t) + 32ULL) {
        pal_heap_hdr_t *rem = (pal_heap_hdr_t *)((uint8_t *)(hdr + 1) + req);
        rem->size = hdr->size - req - sizeof(pal_heap_hdr_t);
        rem->is_free = 1U;
        rem->magic = 0xB45A1701U;
        rem->next = hdr->next;
        hdr->size = req;
        hdr->next = rem;
    }
    g_heap_head = hdr;
    basalt_pal_spin_unlock(&g_heap_lock);
    return (void *)(hdr + 1);
}

void free(void *ptr) {
    if (ptr == NULL) {
        return;
    }
    basalt_pal_spin_lock(&g_heap_lock);
    pal_heap_hdr_t *hdr = ((pal_heap_hdr_t *)ptr) - 1;
    if (hdr->magic == 0xB45A1701U) {
        hdr->is_free = 1U;
    }
    basalt_pal_spin_unlock(&g_heap_lock);
}

void *LocalFree(void *ptr) {
    free(ptr);
    return NULL;
}
PAL_IAT_ALIAS(LocalFree);

const uint8_t pal_std_nothrow __asm__("?nothrow@std@@3Unothrow_t@1@B") = 0;

void *pal_op_new_nothrow(size_t size, const void *nt) __asm__("??2@YAPEAX_KAEBUnothrow_t@std@@@Z");
void *pal_op_new_nothrow(size_t size, const void *nt) {
    (void)nt;
    return malloc(size);
}

void *pal_op_new_arr_nothrow(size_t size, const void *nt) __asm__("??_U@YAPEAX_KAEBUnothrow_t@std@@@Z");
void *pal_op_new_arr_nothrow(size_t size, const void *nt) {
    (void)nt;
    return malloc(size);
}

void pal_op_delete_sized(void *ptr, size_t size) __asm__("??3@YAXPEAX_K@Z");
void pal_op_delete_sized(void *ptr, size_t size) {
    (void)size;
    free(ptr);
}

void pal_op_delete_arr(void *ptr) __asm__("??_V@YAXPEAX@Z");
void pal_op_delete_arr(void *ptr) {
    free(ptr);
}
