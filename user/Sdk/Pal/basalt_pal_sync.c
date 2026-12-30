#include "basalt_pal_internal.h"

#define PAL_MAX_EVENTS 128U
#define PAL_HANDLE_EVENT_BASE 0x10000U
#define PAL_HANDLE_THREAD_BASE 0x20000U

typedef struct pal_event_obj {
    volatile uint32_t signaled;
    uint32_t manual_reset;
    uint32_t active;
} pal_event_obj_t;

typedef struct pal_critical_section {
    void *debug_info;
    int32_t lock_count;
    int32_t recursion_count;
    void *owning_thread;
    void *lock_semaphore;
    uintptr_t spin_count;
} pal_critical_section_t;

typedef struct pal_filetime {
    uint32_t low;
    uint32_t high;
} pal_filetime_t;

typedef struct pal_processor_number {
    uint16_t group;
    uint8_t number;
    uint8_t reserved;
} pal_processor_number_t;

typedef struct pal_group_affinity {
    uintptr_t mask;
    uint16_t group;
    uint16_t reserved[3];
} pal_group_affinity_t;

#pragma section(".tls$AAA", read, write)
#pragma section(".tls$ZZZ", read, write)
__declspec(allocate(".tls$AAA")) uint8_t _tls_start = 0;
__declspec(allocate(".tls$ZZZ")) uint8_t _tls_end = 0;

uint32_t _tls_index = 0U;
uint32_t __tls_guard = 0U;
int _fltused = 0;
uint64_t __security_cookie = 0x2B992DDFA232ULL;

extern void PalGuardCheckIcall(void);
extern void PalGuardDispatchIcall(void);
void *__guard_check_icall_fptr = (void *)(uintptr_t)&PalGuardCheckIcall;
void *__guard_dispatch_icall_fptr = (void *)(uintptr_t)&PalGuardDispatchIcall;

static uint64_t g_ctrl_ep = 0ULL;
static volatile uint64_t g_stdio_vaddr = 0ULL;
static uint32_t g_stdin_cursor = 0U;
static uint64_t g_tsc_hz = 2000000000ULL;
static uint64_t g_boot_utc_sec = 0ULL;
static uint64_t g_boot_utc_tsc = 0ULL;
static uint64_t g_rng_state = 0x9E3779B97F4A7C15ULL;

typedef struct pal_list_entry {
    struct pal_list_entry *flink;
    struct pal_list_entry *blink;
} pal_list_entry_t;

typedef struct pal_ldr_entry {
    pal_list_entry_t in_mem_links;
    pal_list_entry_t in_init_links;
    void *dll_base;
    void *entry_point;
    uint32_t size_of_image;
    uint32_t pad0;
    uint16_t full_name_len;
    uint16_t full_name_max;
    uint32_t pad1;
    uint16_t *full_name_buf;
} pal_ldr_entry_t;

typedef struct pal_peb_ldr_data {
    uint8_t pad0[0x20];
    pal_list_entry_t in_mem_order_list;
} pal_peb_ldr_data_t;

typedef struct pal_peb {
    uint8_t pad0[0x18];
    pal_peb_ldr_data_t *ldr;
} pal_peb_t;

static uint16_t g_peb_app_name[] = { 'a', 'p', 'p', '.', 'e', 'x', 'e', 0 };
static pal_ldr_entry_t g_peb_ldr_entry;
static pal_peb_ldr_data_t g_peb_ldr;
static pal_peb_t g_peb;

static pal_teb_t g_main_teb;
static uint8_t g_main_tls[8192];
static volatile uint32_t g_sync_lock = 0;
static volatile uint32_t g_pal_wait_seq = 0U;
static volatile uint32_t g_pal_multi_waiters = 0U;
static pal_event_obj_t g_events[PAL_MAX_EVENTS];
static pal_thread_start_ctx_t g_threads[PAL_MAX_THREADS];
static pal_teb_t g_worker_tebs[PAL_MAX_THREADS];
static uint32_t g_next_fls = 1U;
static uint32_t g_next_tid = 2U;

uint64_t SipGetBootstrapEndpoint(void) {
    return g_ctrl_ep;
}

void SipSetStdioAddress(uint64_t stdio_vaddr) {
    __atomic_store_n(&g_stdio_vaddr, stdio_vaddr, __ATOMIC_RELEASE);
    g_stdin_cursor = 0U;
    if (stdio_vaddr != 0ULL) {
        uint64_t raw_tsc = SipVolatileReadU64(stdio_vaddr + 0x28ULL);
        if (raw_tsc >= 1000000ULL) {
            g_tsc_hz = raw_tsc;
        }
        uint64_t utc_sec = SipVolatileReadU64(stdio_vaddr + 0x30ULL);
        uint64_t utc_tsc = SipVolatileReadU64(stdio_vaddr + 0x38ULL);
        if (utc_sec > 0ULL) {
            g_boot_utc_sec = utc_sec;
            g_boot_utc_tsc = utc_tsc;
        }
    }
}

void SipHeapReleaseRaw(uint64_t addr) {
    (void)addr;
}

uint64_t basalt_pal_tls_template_size(void) {
    uintptr_t s0 = (uintptr_t)&_tls_start;
    uintptr_t s1 = (uintptr_t)&_tls_end;
    if (s1 <= s0) {
        return 4096ULL;
    }
    uint64_t len = (uint64_t)(s1 - s0);
    return len < 4096ULL ? 4096ULL : len;
}

void basalt_pal_setup_thread_tls(pal_teb_t *teb, void *tls_buf, uint64_t tls_size) {
    SipMemZero((uint64_t)(uintptr_t)tls_buf, tls_size);
    uintptr_t s0 = (uintptr_t)&_tls_start;
    uintptr_t s1 = (uintptr_t)&_tls_end;
    if (s1 > s0) {
        uint64_t copy_len = (uint64_t)(s1 - s0);
        if (copy_len > tls_size) {
            copy_len = tls_size;
        }
        SipMemCopy((uint64_t)(uintptr_t)tls_buf, (uint64_t)s0, copy_len);
    }
    teb->tls_slot0 = tls_buf;
    teb->tls_pointer = &teb->tls_slot0;
}

uint64_t basalt_pal_tsc_hz(void) {
    return g_tsc_hz;
}

static void pal_append_stdio_byte(uint8_t b) {
    uint64_t stdio = __atomic_load_n(&g_stdio_vaddr, __ATOMIC_ACQUIRE);
    if (stdio == 0ULL) {
        return;
    }
    uint32_t cur = SipVolatileReadU32(stdio + 0x14ULL);
    if (cur < 5120U) {
        SipVolatileWriteU8(stdio + 0xC00ULL + (uint64_t)cur, b);
        SipVolatileWriteU32(stdio + 0x14ULL, cur + 1U);
    }
}

void basalt_pal_sync_init(uint64_t ctrl_ep, uint64_t arg1, uint64_t stack_base, uint64_t stack_limit) {
    g_ctrl_ep = ctrl_ep;
    (void)arg1;
    g_rng_state ^= SipRdtsc() ^ (ctrl_ep << 17);

    SipMemZero((uint64_t)(uintptr_t)&g_peb_ldr_entry, sizeof(g_peb_ldr_entry));
    SipMemZero((uint64_t)(uintptr_t)&g_peb_ldr, sizeof(g_peb_ldr));
    SipMemZero((uint64_t)(uintptr_t)&g_peb, sizeof(g_peb));
    g_peb_ldr_entry.in_mem_links.flink = &g_peb_ldr.in_mem_order_list;
    g_peb_ldr_entry.in_mem_links.blink = &g_peb_ldr.in_mem_order_list;
    g_peb_ldr_entry.dll_base = (void *)__ImageBase;
    g_peb_ldr_entry.full_name_len = 14U;
    g_peb_ldr_entry.full_name_max = 16U;
    g_peb_ldr_entry.full_name_buf = g_peb_app_name;
    g_peb_ldr.in_mem_order_list.flink = &g_peb_ldr_entry.in_mem_links;
    g_peb_ldr.in_mem_order_list.blink = &g_peb_ldr_entry.in_mem_links;
    g_peb.ldr = &g_peb_ldr;

    SipMemZero((uint64_t)(uintptr_t)&g_main_teb, sizeof(g_main_teb));
    g_main_teb.stack_base = (void *)(uintptr_t)stack_base;
    g_main_teb.stack_limit = (void *)(uintptr_t)stack_limit;
    g_main_teb.self = &g_main_teb;
    g_main_teb.peb = &g_peb;
    g_main_teb.process_id = 1ULL;
    g_main_teb.thread_id = 1ULL;
    basalt_pal_setup_thread_tls(&g_main_teb, g_main_tls, sizeof(g_main_tls));
    PalSetTeb(&g_main_teb);
}

void basalt_pal_exit_process(int exit_code) {
    uint64_t stdio = __atomic_load_n(&g_stdio_vaddr, __ATOMIC_ACQUIRE);
    if (stdio != 0ULL) {
        uint32_t flags = SipVolatileReadU32(stdio + 0x1CULL);
        if ((flags & 1U) == 0U) {
            SipVolatileWriteU32(stdio + 0x18ULL, (uint32_t)exit_code);
            SipVolatileWriteU32(stdio + 0x1CULL, flags | 1U);
            SipMemoryFence();
        }
    }
    uint64_t o0 = 0ULL;
    uint64_t o1 = 0ULL;
    SipSyscall6(BASALT_SYS_THREAD_YIELD, BASALT_THREAD_EXIT_MAGIC, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, &o0, &o1);
    for (;;) {
        SipSpinPause();
    }
}

int basalt_pal_main(uint64_t ctrl_ep, uint64_t arg1, uint64_t stack_base, uint64_t stack_limit) {
    basalt_pal_mem_init();
    basalt_pal_sync_init(ctrl_ep, arg1, stack_base, stack_limit);
    static uint16_t prog_name[] = { 'a', 'p', 'p', 0 };
    static uint16_t *argv[2] = { prog_name, NULL };
    return wmain(1, argv);
}

static void pal_notify_multi_waiters(void) {
    SipMemoryFence();
    if (__atomic_load_n(&g_pal_multi_waiters, __ATOMIC_ACQUIRE) != 0U) {
        uint64_t ignored = 0ULL;
        __atomic_fetch_add(&g_pal_wait_seq, 1U, __ATOMIC_RELEASE);
        basalt_futex_wake((uint64_t)(uintptr_t)&g_pal_wait_seq, 0xFFFFFFFFU, &ignored);
    }
}

void basalt_pal_thread_entry_c(pal_thread_start_ctx_t *ctx) {
    PalSetTeb(ctx->teb);
    while (__atomic_load_n(&ctx->suspended, __ATOMIC_ACQUIRE) != 0U) {
        basalt_futex_wait((uint64_t)(uintptr_t)&ctx->suspended, 1U, BASALT_NO_DEADLINE);
    }
    uint32_t rc = ctx->start_routine != NULL ? ctx->start_routine(ctx->param) : 0U;
    ctx->exit_code = rc;
    uint64_t ignored = 0ULL;
    __atomic_store_n(&ctx->exited, 1U, __ATOMIC_RELEASE);
    basalt_futex_wake((uint64_t)(uintptr_t)&ctx->exited, 0xFFFFFFFFU, &ignored);
    pal_notify_multi_waiters();
}

static void pal_wait_ticks(uint64_t ticks) {
    if (ticks == 0ULL) {
        return;
    }
    uint64_t o0 = 0ULL;
    uint64_t o1 = 0ULL;
    SipSyscall6(BASALT_SYS_WAIT_SET_WAIT, 0ULL, 0ULL, 0ULL, BASALT_WAIT_ANY, ticks, 0ULL, &o0, &o1);
}

uint32_t GetLastError(void) {
    pal_teb_t *teb = PalGetTeb();
    return teb != NULL ? teb->last_error : 0U;
}
PAL_IAT_ALIAS(GetLastError);

void SetLastError(uint32_t err) {
    pal_teb_t *teb = PalGetTeb();
    if (teb != NULL) {
        teb->last_error = err;
    }
}
PAL_IAT_ALIAS(SetLastError);

void *GetCurrentProcess(void) {
    return (void *)(intptr_t)-1;
}
PAL_IAT_ALIAS(GetCurrentProcess);

uint32_t GetCurrentProcessId(void) {
    return 1U;
}
PAL_IAT_ALIAS(GetCurrentProcessId);

void *GetCurrentThread(void) {
    return (void *)(intptr_t)-2;
}
PAL_IAT_ALIAS(GetCurrentThread);

uint32_t GetCurrentThreadId(void) {
    pal_teb_t *teb = PalGetTeb();
    return teb != NULL ? (uint32_t)teb->thread_id : 1U;
}
PAL_IAT_ALIAS(GetCurrentThreadId);

void GetCurrentProcessorNumberEx(pal_processor_number_t *proc_num) {
    if (proc_num != NULL) {
        proc_num->group = 0U;
        proc_num->number = 0U;
        proc_num->reserved = 0U;
    }
}
PAL_IAT_ALIAS(GetCurrentProcessorNumberEx);

int GetThreadPriority(void *thread) {
    (void)thread;
    return 0;
}
PAL_IAT_ALIAS(GetThreadPriority);

int SetThreadPriority(void *thread, int priority) {
    (void)thread;
    (void)priority;
    return 1;
}
PAL_IAT_ALIAS(SetThreadPriority);

uintptr_t SetThreadAffinityMask(void *thread, uintptr_t mask) {
    (void)thread;
    return mask != 0 ? mask : 1U;
}
PAL_IAT_ALIAS(SetThreadAffinityMask);

int SetThreadGroupAffinity(void *thread, const pal_group_affinity_t *affinity, pal_group_affinity_t *prev) {
    (void)thread;
    (void)affinity;
    if (prev != NULL) {
        SipMemZero((uint64_t)(uintptr_t)prev, sizeof(*prev));
        prev->mask = 1U;
    }
    return 1;
}
PAL_IAT_ALIAS(SetThreadGroupAffinity);

int GetThreadIdealProcessorEx(void *thread, pal_processor_number_t *proc_num) {
    (void)thread;
    GetCurrentProcessorNumberEx(proc_num);
    return 1;
}
PAL_IAT_ALIAS(GetThreadIdealProcessorEx);

int SetThreadIdealProcessorEx(void *thread, pal_processor_number_t *ideal, pal_processor_number_t *prev) {
    (void)thread;
    (void)ideal;
    if (prev != NULL) {
        GetCurrentProcessorNumberEx(prev);
    }
    return 1;
}
PAL_IAT_ALIAS(SetThreadIdealProcessorEx);

int GetProcessAffinityMask(void *proc, uintptr_t *proc_mask, uintptr_t *sys_mask) {
    (void)proc;
    if (proc_mask != NULL) {
        *proc_mask = 1U;
    }
    if (sys_mask != NULL) {
        *sys_mask = 1U;
    }
    return 1;
}
PAL_IAT_ALIAS(GetProcessAffinityMask);

int GetProcessGroupAffinity(void *proc, uint16_t *group_count, uint16_t *group_array) {
    (void)proc;
    if (group_count == NULL) {
        return 0;
    }
    if (*group_count == 0U) {
        *group_count = 1U;
        return 0;
    }
    if (group_array != NULL) {
        group_array[0] = 0U;
    }
    *group_count = 1U;
    return 1;
}
PAL_IAT_ALIAS(GetProcessGroupAffinity);

void *CreateThread(
    void *sec,
    size_t stack_size,
    uint32_t (*start_routine)(void *),
    void *param,
    uint32_t flags,
    uint32_t *out_tid) {
    (void)sec;
    uint64_t stk_len = stack_size >= PAL_STACK_SIZE ? ((stack_size + PAL_PAGE_SIZE - 1ULL) & ~(PAL_PAGE_SIZE - 1ULL)) : PAL_STACK_SIZE;

    basalt_pal_spin_lock(&g_sync_lock);
    int slot = -1;
    for (uint32_t i = 0; i < PAL_MAX_THREADS; i++) {
        if (g_threads[i].thread_id == 0U) {
            slot = (int)i;
            g_threads[i].thread_id = g_next_tid++;
            break;
        }
    }
    basalt_pal_spin_unlock(&g_sync_lock);
    if (slot < 0) {
        return NULL;
    }

    basalt_handle_t stk_vmo = 0ULL;
    void *stk = basalt_pal_alloc_raw_pages(stk_len, &stk_vmo);
    if (stk == NULL) {
        g_threads[slot].thread_id = 0U;
        return NULL;
    }
    uint64_t tls_sz = basalt_pal_tls_template_size();
    basalt_handle_t tls_vmo = 0ULL;
    void *tls_buf = basalt_pal_alloc_raw_pages(tls_sz, &tls_vmo);
    if (tls_buf == NULL) {
        basalt_pal_free_raw_pages(stk, stk_len, stk_vmo);
        g_threads[slot].thread_id = 0U;
        return NULL;
    }

    pal_teb_t *teb = &g_worker_tebs[slot];
    SipMemZero((uint64_t)(uintptr_t)teb, sizeof(*teb));
    uint64_t stk_limit = (uint64_t)(uintptr_t)stk;
    uint64_t stk_base = stk_limit + stk_len;
    teb->stack_base = (void *)(uintptr_t)stk_base;
    teb->stack_limit = (void *)(uintptr_t)stk_limit;
    teb->self = teb;
    teb->peb = &g_peb;
    teb->process_id = 1ULL;
    teb->thread_id = (uint64_t)g_threads[slot].thread_id;
    basalt_pal_setup_thread_tls(teb, tls_buf, tls_sz);

    g_threads[slot].start_routine = start_routine;
    g_threads[slot].param = param;
    g_threads[slot].suspended = (flags & 0x4U) != 0U ? 1U : 0U;
    g_threads[slot].exited = 0U;
    g_threads[slot].exit_code = 0U;
    g_threads[slot].stack_base = stk_base;
    g_threads[slot].stack_limit = stk_limit;
    g_threads[slot].stack_vmo = stk_vmo;
    g_threads[slot].teb = teb;
    g_threads[slot].tls_block = tls_buf;

    uint64_t kth = 0ULL;
    uint64_t ignored = 0ULL;
    basalt_status_t st = SipSyscall6(
        BASALT_SYS_THREAD_SPAWN,
        0ULL,
        (uint64_t)(uintptr_t)&PalThreadTrampoline,
        0ULL,
        (uint64_t)(uintptr_t)&g_threads[slot],
        0ULL,
        0ULL,
        &kth,
        &ignored);
    if (st != BASALT_STATUS_OK) {
        g_threads[slot].thread_id = 0U;
        return NULL;
    }
    g_threads[slot].kernel_thread = kth;
    if (out_tid != NULL) {
        *out_tid = g_threads[slot].thread_id;
    }
    return (void *)(uintptr_t)(PAL_HANDLE_THREAD_BASE + (uint32_t)slot);
}
PAL_IAT_ALIAS(CreateThread);

uint32_t ResumeThread(void *thread) {
    uintptr_t h = (uintptr_t)thread;
    if (h >= PAL_HANDLE_THREAD_BASE && h < PAL_HANDLE_THREAD_BASE + PAL_MAX_THREADS) {
        uint32_t idx = (uint32_t)(h - PAL_HANDLE_THREAD_BASE);
        uint32_t prev = __atomic_exchange_n(&g_threads[idx].suspended, 0U, __ATOMIC_RELEASE);
        if (prev != 0U) {
            uint64_t ignored = 0ULL;
            basalt_futex_wake((uint64_t)(uintptr_t)&g_threads[idx].suspended, 0xFFFFFFFFU, &ignored);
        }
        return prev;
    }
    return 0U;
}
PAL_IAT_ALIAS(ResumeThread);

uint32_t SuspendThread(void *thread) {
    (void)thread;
    return 0U;
}
PAL_IAT_ALIAS(SuspendThread);

int GetThreadContext(void *thread, void *ctx) {
    (void)thread;
    (void)ctx;
    return 0;
}
PAL_IAT_ALIAS(GetThreadContext);

int SetThreadContext(void *thread, const void *ctx) {
    (void)thread;
    (void)ctx;
    return 0;
}
PAL_IAT_ALIAS(SetThreadContext);

int SwitchToThread(void) {
    uint64_t o0 = 0ULL;
    uint64_t o1 = 0ULL;
    SipSyscall6(BASALT_SYS_THREAD_YIELD, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, &o0, &o1);
    return 1;
}
PAL_IAT_ALIAS(SwitchToThread);

void Sleep(uint32_t ms) {
    if (ms == 0U) {
        SwitchToThread();
        return;
    }
    uint64_t ticks = (g_tsc_hz / 1000ULL) * (uint64_t)ms;
    pal_wait_ticks(ticks);
}
PAL_IAT_ALIAS(Sleep);

uint32_t SleepEx(uint32_t ms, int alertable) {
    (void)alertable;
    Sleep(ms);
    return 0U;
}
PAL_IAT_ALIAS(SleepEx);

void *CreateEventW(void *sec, int manual_reset, int initial_state, const uint16_t *name) {
    (void)sec;
    (void)name;
    basalt_pal_spin_lock(&g_sync_lock);
    for (uint32_t i = 0; i < PAL_MAX_EVENTS; i++) {
        if (!g_events[i].active) {
            g_events[i].active = 1U;
            g_events[i].manual_reset = manual_reset != 0 ? 1U : 0U;
            g_events[i].signaled = initial_state != 0 ? 1U : 0U;
            basalt_pal_spin_unlock(&g_sync_lock);
            return (void *)(uintptr_t)(PAL_HANDLE_EVENT_BASE + i);
        }
    }
    basalt_pal_spin_unlock(&g_sync_lock);
    return NULL;
}
PAL_IAT_ALIAS(CreateEventW);

void *CreateEventExW(void *sec, const uint16_t *name, uint32_t flags, uint32_t access) {
    (void)access;
    return CreateEventW(sec, (flags & 1U) != 0U ? 1 : 0, (flags & 2U) != 0U ? 1 : 0, name);
}
PAL_IAT_ALIAS(CreateEventExW);

int SetEvent(void *handle) {
    uintptr_t h = (uintptr_t)handle;
    if (h >= PAL_HANDLE_EVENT_BASE && h < PAL_HANDLE_EVENT_BASE + PAL_MAX_EVENTS) {
        uint32_t idx = (uint32_t)(h - PAL_HANDLE_EVENT_BASE);
        uint64_t ignored = 0ULL;
        __atomic_store_n(&g_events[idx].signaled, 1U, __ATOMIC_RELEASE);
        basalt_futex_wake(
            (uint64_t)(uintptr_t)&g_events[idx].signaled,
            g_events[idx].manual_reset != 0U ? 0xFFFFFFFFU : 1U,
            &ignored);
        pal_notify_multi_waiters();
        return 1;
    }
    return 0;
}
PAL_IAT_ALIAS(SetEvent);

int ResetEvent(void *handle) {
    uintptr_t h = (uintptr_t)handle;
    if (h >= PAL_HANDLE_EVENT_BASE && h < PAL_HANDLE_EVENT_BASE + PAL_MAX_EVENTS) {
        uint32_t idx = (uint32_t)(h - PAL_HANDLE_EVENT_BASE);
        __atomic_store_n(&g_events[idx].signaled, 0U, __ATOMIC_RELEASE);
        return 1;
    }
    return 0;
}
PAL_IAT_ALIAS(ResetEvent);

static bool pal_try_consume_handle(void *handle) {
    uintptr_t h = (uintptr_t)handle;
    if (h >= PAL_HANDLE_EVENT_BASE && h < PAL_HANDLE_EVENT_BASE + PAL_MAX_EVENTS) {
        uint32_t idx = (uint32_t)(h - PAL_HANDLE_EVENT_BASE);
        if (g_events[idx].manual_reset != 0U) {
            return __atomic_load_n(&g_events[idx].signaled, __ATOMIC_ACQUIRE) != 0U;
        }
        uint32_t expected = 1U;
        return __atomic_compare_exchange_n(&g_events[idx].signaled, &expected, 0U, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
    if (h >= PAL_HANDLE_THREAD_BASE && h < PAL_HANDLE_THREAD_BASE + PAL_MAX_THREADS) {
        uint32_t idx = (uint32_t)(h - PAL_HANDLE_THREAD_BASE);
        return __atomic_load_n(&g_threads[idx].exited, __ATOMIC_ACQUIRE) != 0U;
    }
    return true;
}

static bool pal_handle_is_signaled(void *handle) {
    uintptr_t h = (uintptr_t)handle;
    if (h >= PAL_HANDLE_EVENT_BASE && h < PAL_HANDLE_EVENT_BASE + PAL_MAX_EVENTS) {
        uint32_t idx = (uint32_t)(h - PAL_HANDLE_EVENT_BASE);
        return __atomic_load_n(&g_events[idx].signaled, __ATOMIC_ACQUIRE) != 0U;
    }
    if (h >= PAL_HANDLE_THREAD_BASE && h < PAL_HANDLE_THREAD_BASE + PAL_MAX_THREADS) {
        uint32_t idx = (uint32_t)(h - PAL_HANDLE_THREAD_BASE);
        return __atomic_load_n(&g_threads[idx].exited, __ATOMIC_ACQUIRE) != 0U;
    }
    return true;
}

static bool pal_try_consume_all(uint32_t count, void *const *handles) {
    basalt_pal_spin_lock(&g_sync_lock);
    for (uint32_t i = 0; i < count; i++) {
        if (!pal_handle_is_signaled(handles[i])) {
            basalt_pal_spin_unlock(&g_sync_lock);
            return false;
        }
    }
    for (uint32_t i = 0; i < count; i++) {
        uintptr_t h = (uintptr_t)handles[i];
        if (h >= PAL_HANDLE_EVENT_BASE && h < PAL_HANDLE_EVENT_BASE + PAL_MAX_EVENTS) {
            uint32_t idx = (uint32_t)(h - PAL_HANDLE_EVENT_BASE);
            if (g_events[idx].manual_reset == 0U) {
                __atomic_store_n(&g_events[idx].signaled, 0U, __ATOMIC_RELEASE);
            }
        }
    }
    basalt_pal_spin_unlock(&g_sync_lock);
    return true;
}

static volatile uint32_t *pal_handle_wait_word(void *handle) {
    uintptr_t h = (uintptr_t)handle;
    if (h >= PAL_HANDLE_EVENT_BASE && h < PAL_HANDLE_EVENT_BASE + PAL_MAX_EVENTS) {
        uint32_t idx = (uint32_t)(h - PAL_HANDLE_EVENT_BASE);
        return &g_events[idx].signaled;
    }
    if (h >= PAL_HANDLE_THREAD_BASE && h < PAL_HANDLE_THREAD_BASE + PAL_MAX_THREADS) {
        uint32_t idx = (uint32_t)(h - PAL_HANDLE_THREAD_BASE);
        return &g_threads[idx].exited;
    }
    return NULL;
}

uint32_t WaitForMultipleObjectsEx(uint32_t count, void *const *handles, int wait_all, uint32_t timeout_ms, int alertable) {
    (void)alertable;
    if (count == 0U || handles == NULL) {
        return PAL_WAIT_FAILED;
    }
    uint64_t start = SipRdtsc();
    uint64_t limit = timeout_ms == PAL_INFINITE ? BASALT_NO_DEADLINE : ((g_tsc_hz / 1000ULL) * (uint64_t)timeout_ms);
    bool is_multi = count > 1U;
    if (is_multi) {
        __atomic_fetch_add(&g_pal_multi_waiters, 1U, __ATOMIC_SEQ_CST);
    }

    uint32_t result = PAL_WAIT_TIMEOUT;
    for (;;) {
        uint32_t seq = is_multi ? __atomic_load_n(&g_pal_wait_seq, __ATOMIC_ACQUIRE) : 0U;
        if (wait_all != 0) {
            if (pal_try_consume_all(count, handles)) {
                result = PAL_WAIT_OBJECT_0;
                break;
            }
        } else {
            bool found = false;
            for (uint32_t i = 0; i < count; i++) {
                if (pal_try_consume_handle(handles[i])) {
                    result = PAL_WAIT_OBJECT_0 + i;
                    found = true;
                    break;
                }
            }
            if (found) {
                break;
            }
        }
        if (timeout_ms == 0U) {
            result = PAL_WAIT_TIMEOUT;
            break;
        }
        uint64_t rem = BASALT_NO_DEADLINE;
        if (limit != BASALT_NO_DEADLINE) {
            uint64_t elapsed = SipRdtsc() - start;
            if (elapsed >= limit) {
                result = PAL_WAIT_TIMEOUT;
                break;
            }
            rem = limit - elapsed;
        }
        if (is_multi) {
            basalt_futex_wait((uint64_t)(uintptr_t)&g_pal_wait_seq, seq, rem);
        } else {
            volatile uint32_t *word = pal_handle_wait_word(handles[0]);
            if (word != NULL) {
                basalt_futex_wait((uint64_t)(uintptr_t)word, 0U, rem);
            } else {
                pal_wait_ticks(rem);
            }
        }
    }

    if (is_multi) {
        __atomic_fetch_sub(&g_pal_multi_waiters, 1U, __ATOMIC_RELEASE);
    }
    return result;
}
PAL_IAT_ALIAS(WaitForMultipleObjectsEx);

uint32_t WaitForSingleObjectEx(void *handle, uint32_t timeout_ms, int alertable) {
    void *arr[1] = { handle };
    return WaitForMultipleObjectsEx(1U, arr, 0, timeout_ms, alertable);
}
PAL_IAT_ALIAS(WaitForSingleObjectEx);

uint32_t WaitForSingleObject(void *handle, uint32_t timeout_ms) {
    return WaitForSingleObjectEx(handle, timeout_ms, 0);
}
PAL_IAT_ALIAS(WaitForSingleObject);

int CloseHandle(void *handle) {
    uintptr_t h = (uintptr_t)handle;
    if (h >= PAL_HANDLE_EVENT_BASE && h < PAL_HANDLE_EVENT_BASE + PAL_MAX_EVENTS) {
        uint32_t idx = (uint32_t)(h - PAL_HANDLE_EVENT_BASE);
        uint64_t ignored = 0ULL;
        basalt_pal_spin_lock(&g_sync_lock);
        g_events[idx].active = 0U;
        g_events[idx].signaled = 0U;
        basalt_pal_spin_unlock(&g_sync_lock);
        basalt_futex_wake((uint64_t)(uintptr_t)&g_events[idx].signaled, 0xFFFFFFFFU, &ignored);
        pal_notify_multi_waiters();
        return 1;
    }
    return 1;
}
PAL_IAT_ALIAS(CloseHandle);

int DuplicateHandle(void *sp, void *sh, void *tp, void **th, uint32_t access, int inherit, uint32_t opts) {
    (void)sp;
    (void)tp;
    (void)access;
    (void)inherit;
    (void)opts;
    if (th != NULL) {
        *th = sh;
    }
    return 1;
}
PAL_IAT_ALIAS(DuplicateHandle);

void InitializeCriticalSection(pal_critical_section_t *cs) {
    if (cs == NULL) {
        return;
    }
    SipMemZero((uint64_t)(uintptr_t)cs, sizeof(*cs));
}
PAL_IAT_ALIAS(InitializeCriticalSection);

void DeleteCriticalSection(pal_critical_section_t *cs) {
    (void)cs;
}
PAL_IAT_ALIAS(DeleteCriticalSection);

void EnterCriticalSection(pal_critical_section_t *cs) {
    if (cs == NULL) {
        return;
    }
    void *tid = (void *)(uintptr_t)GetCurrentThreadId();
    if (cs->owning_thread == tid) {
        cs->recursion_count++;
        return;
    }
    volatile uint32_t *lock_word = (volatile uint32_t *)&cs->lock_count;
    uint32_t expected = 0U;
    if (!__atomic_compare_exchange_n(lock_word, &expected, 1U, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        if (expected != 2U) {
            expected = __atomic_exchange_n(lock_word, 2U, __ATOMIC_ACQUIRE);
        }
        while (expected != 0U) {
            basalt_futex_wait((uint64_t)(uintptr_t)lock_word, 2U, BASALT_NO_DEADLINE);
            expected = __atomic_exchange_n(lock_word, 2U, __ATOMIC_ACQUIRE);
        }
    }
    cs->owning_thread = tid;
    cs->recursion_count = 1;
}
PAL_IAT_ALIAS(EnterCriticalSection);

void LeaveCriticalSection(pal_critical_section_t *cs) {
    if (cs == NULL) {
        return;
    }
    if (cs->recursion_count > 1) {
        cs->recursion_count--;
        return;
    }
    cs->recursion_count = 0;
    cs->owning_thread = NULL;
    volatile uint32_t *lock_word = (volatile uint32_t *)&cs->lock_count;
    if (__atomic_fetch_sub(lock_word, 1U, __ATOMIC_RELEASE) != 1U) {
        uint64_t ignored = 0ULL;
        __atomic_store_n(lock_word, 0U, __ATOMIC_RELEASE);
        basalt_futex_wake((uint64_t)(uintptr_t)lock_word, 1U, &ignored);
    }
}
PAL_IAT_ALIAS(LeaveCriticalSection);

uint32_t FlsAlloc(void (*cb)(void *)) {
    (void)cb;
    basalt_pal_spin_lock(&g_sync_lock);
    uint32_t idx = g_next_fls < PAL_MAX_FLS_SLOTS ? g_next_fls++ : 0xFFFFFFFFU;
    basalt_pal_spin_unlock(&g_sync_lock);
    return idx;
}
PAL_IAT_ALIAS(FlsAlloc);

void *FlsGetValue(uint32_t idx) {
    pal_teb_t *teb = PalGetTeb();
    if (teb == NULL || idx >= PAL_MAX_FLS_SLOTS) {
        return NULL;
    }
    return teb->fls_slots[idx];
}
PAL_IAT_ALIAS(FlsGetValue);

int FlsSetValue(uint32_t idx, void *val) {
    pal_teb_t *teb = PalGetTeb();
    if (teb == NULL || idx >= PAL_MAX_FLS_SLOTS) {
        return 0;
    }
    teb->fls_slots[idx] = val;
    return 1;
}
PAL_IAT_ALIAS(FlsSetValue);

int QueryPerformanceCounter(int64_t *counter) {
    if (counter != NULL) {
        *counter = (int64_t)SipRdtsc();
    }
    return 1;
}
PAL_IAT_ALIAS(QueryPerformanceCounter);

int QueryPerformanceFrequency(int64_t *freq) {
    if (freq != NULL) {
        *freq = (int64_t)g_tsc_hz;
    }
    return 1;
}
PAL_IAT_ALIAS(QueryPerformanceFrequency);

int QueryUnbiasedInterruptTime(uint64_t *time100ns) {
    if (time100ns != NULL) {
        uint64_t ticks = SipRdtsc();
        uint64_t hz = g_tsc_hz != 0ULL ? g_tsc_hz : 2000000000ULL;
        *time100ns = (ticks / (hz / 1000000ULL)) * 10ULL;
    }
    return 1;
}
PAL_IAT_ALIAS(QueryUnbiasedInterruptTime);

void GetSystemTimeAsFileTime(pal_filetime_t *ft) {
    if (ft == NULL) {
        return;
    }
    uint64_t filetime = 0ULL;
    if (g_boot_utc_sec > 0ULL) {
        uint64_t now_tsc = SipRdtsc();
        uint64_t hz = g_tsc_hz != 0ULL ? g_tsc_hz : 2000000000ULL;
        uint64_t elapsed_ticks = now_tsc >= g_boot_utc_tsc ? (now_tsc - g_boot_utc_tsc) : 0ULL;
        uint64_t elapsed_sec = elapsed_ticks / hz;
        uint64_t rem_ticks = elapsed_ticks % hz;
        uint64_t elapsed_100ns = (elapsed_sec * 10000000ULL) + ((rem_ticks * 10000000ULL) / hz);
        filetime = ((g_boot_utc_sec + 11644473600ULL) * 10000000ULL) + elapsed_100ns;
    } else {
        uint64_t ticks = 0ULL;
        QueryUnbiasedInterruptTime(&ticks);
        filetime = 134100000000000000ULL + ticks;
    }
    ft->low = (uint32_t)(filetime & 0xFFFFFFFFULL);
    ft->high = (uint32_t)(filetime >> 32);
}
PAL_IAT_ALIAS(GetSystemTimeAsFileTime);

uint32_t QueueUserAPC(void *pfn_apc, void *thread_handle, uintptr_t data) {
    (void)pfn_apc;
    (void)thread_handle;
    (void)data;
    return 0U;
}
PAL_IAT_ALIAS(QueueUserAPC);

int32_t BCryptGenRandom(void *alg, uint8_t *buf, uint32_t len, uint32_t flags) {
    (void)alg;
    (void)flags;
    if (buf == NULL) {
        return -1;
    }
    uint32_t pos = 0U;
    while (pos < len) {
        uint64_t rnd = 0ULL;
        if (SipTryCpuRandom64(6ULL, &rnd) == 0ULL) {
            g_rng_state += 0x9E3779B97F4A7C15ULL ^ SipRdtsc();
            uint64_t z = g_rng_state;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
            rnd = z ^ (z >> 31);
        }
        for (uint32_t b = 0U; b < 8U && pos < len; b++) {
            buf[pos++] = (uint8_t)(rnd >> (b * 8U));
        }
    }
    return 0;
}
PAL_IAT_ALIAS(BCryptGenRandom);

void *GetStdHandle(uint32_t std_handle) {
    return (void *)(intptr_t)(int32_t)std_handle;
}
PAL_IAT_ALIAS(GetStdHandle);

uint32_t GetFileType(void *handle) {
    if (handle == PAL_STD_INPUT_HANDLE || handle == PAL_STD_OUTPUT_HANDLE || handle == PAL_STD_ERROR_HANDLE) {
        return 3U;
    }
    return 0U;
}
PAL_IAT_ALIAS(GetFileType);

int GetConsoleMode(void *handle, uint32_t *mode) {
    (void)handle;
    (void)mode;
    return 0;
}
PAL_IAT_ALIAS(GetConsoleMode);

uint32_t GetConsoleOutputCP(void) {
    return 65001U;
}
PAL_IAT_ALIAS(GetConsoleOutputCP);

int WriteFile(void *handle, const void *buf, uint32_t to_write, uint32_t *written, void *overlapped) {
    (void)overlapped;
    if (written != NULL) {
        *written = to_write;
    }
    if ((handle == PAL_STD_OUTPUT_HANDLE || handle == PAL_STD_ERROR_HANDLE) && buf != NULL) {
        const uint8_t *bytes = (const uint8_t *)buf;
        for (uint32_t i = 0U; i < to_write; i++) {
            if (bytes[i] != '\r') {
                pal_append_stdio_byte(bytes[i]);
            }
        }
    }
    return 1;
}
PAL_IAT_ALIAS(WriteFile);

int WriteConsoleW(void *handle, const uint16_t *buf, uint32_t to_write, uint32_t *written, void *reserved) {
    (void)handle;
    (void)reserved;
    if (written != NULL) {
        *written = to_write;
    }
    if (buf != NULL) {
        for (uint32_t i = 0U; i < to_write; i++) {
            uint16_t ch = buf[i];
            if (ch < 0x80U && ch != '\r') {
                pal_append_stdio_byte((uint8_t)ch);
            } else if (ch >= 0x80U) {
                pal_append_stdio_byte('?');
            }
        }
    }
    return 1;
}
PAL_IAT_ALIAS(WriteConsoleW);

int MultiByteToWideChar(uint32_t cp, uint32_t flags, const char *src, int src_len, uint16_t *dst, int dst_len) {
    (void)cp;
    (void)flags;
    if (src == NULL) {
        return 0;
    }
    int len = src_len;
    if (len < 0) {
        len = 0;
        while (src[len] != '\0') {
            len++;
        }
        len++;
    }
    int out_count = 0;
    int i = 0;
    while (i < len) {
        uint8_t c = (uint8_t)src[i++];
        uint32_t u = c;
        if ((c & 0xE0U) == 0xC0U && i < len) {
            u = ((uint32_t)(c & 0x1FU) << 6) | (uint32_t)((uint8_t)src[i++] & 0x3FU);
        } else if ((c & 0xF0U) == 0xE0U && i + 1 < len) {
            uint32_t c1 = (uint8_t)src[i++] & 0x3FU;
            uint32_t c2 = (uint8_t)src[i++] & 0x3FU;
            u = ((uint32_t)(c & 0x0FU) << 12) | (c1 << 6) | c2;
        }
        if (dst != NULL && dst_len > 0) {
            if (out_count >= dst_len) {
                SetLastError(122U);
                return 0;
            }
            dst[out_count] = (uint16_t)u;
        }
        out_count++;
    }
    return out_count;
}
PAL_IAT_ALIAS(MultiByteToWideChar);

int WideCharToMultiByte(
    uint32_t cp,
    uint32_t flags,
    const uint16_t *src,
    int src_len,
    char *dst,
    int dst_len,
    const char *def_ch,
    int *used_def) {
    (void)cp;
    (void)flags;
    (void)def_ch;
    if (used_def != NULL) {
        *used_def = 0;
    }
    if (src == NULL) {
        return 0;
    }
    int len = src_len;
    if (len < 0) {
        len = 0;
        while (src[len] != 0U) {
            len++;
        }
        len++;
    }
    int out_count = 0;
    for (int i = 0; i < len; i++) {
        uint16_t u = src[i];
        if (u < 0x80U) {
            if (dst != NULL && dst_len > 0) {
                if (out_count >= dst_len) {
                    SetLastError(122U);
                    return 0;
                }
                dst[out_count] = (char)u;
            }
            out_count += 1;
        } else if (u < 0x800U) {
            if (dst != NULL && dst_len > 0) {
                if (out_count + 1 >= dst_len) {
                    SetLastError(122U);
                    return 0;
                }
                dst[out_count] = (char)(0xC0U | (u >> 6));
                dst[out_count + 1] = (char)(0x80U | (u & 0x3FU));
            }
            out_count += 2;
        } else {
            if (dst != NULL && dst_len > 0) {
                if (out_count + 2 >= dst_len) {
                    SetLastError(122U);
                    return 0;
                }
                dst[out_count] = (char)(0xE0U | (u >> 12));
                dst[out_count + 1] = (char)(0x80U | ((u >> 6) & 0x3FU));
                dst[out_count + 2] = (char)(0x80U | (u & 0x3FU));
            }
            out_count += 3;
        }
    }
    return out_count;
}
PAL_IAT_ALIAS(WideCharToMultiByte);

static int pal_wstr_ieq_ascii(const uint16_t *w, const char *a) {
    if (w == NULL || a == NULL) {
        return 0;
    }
    while (*w != 0U && *a != '\0') {
        uint16_t wc = *w++;
        unsigned char ac = (unsigned char)*a++;
        if (wc >= 'A' && wc <= 'Z') {
            wc = (uint16_t)(wc + ('a' - 'A'));
        }
        if (ac >= 'A' && ac <= 'Z') {
            ac = (unsigned char)(ac + ('a' - 'A'));
        }
        if (wc != (uint16_t)ac) {
            return 0;
        }
    }
    return (*w == 0U && *a == '\0') ? 1 : 0;
}

static int pal_str_eq(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return 0;
    }
    while (*a != '\0' && *b != '\0') {
        if (*a++ != *b++) {
            return 0;
        }
    }
    return (*a == '\0' && *b == '\0') ? 1 : 0;
}

static int pal_is_known_sys_dll(const uint16_t *name) {
    return pal_wstr_ieq_ascii(name, "kernel32.dll") ||
           pal_wstr_ieq_ascii(name, "kernel32") ||
           pal_wstr_ieq_ascii(name, "kernelbase.dll") ||
           pal_wstr_ieq_ascii(name, "api-ms-win-core-sysinfo-l1-2-0.dll") ||
           pal_wstr_ieq_ascii(name, "ntdll.dll");
}

void *GetModuleHandleW(const uint16_t *name) {
    if (name == NULL || pal_is_known_sys_dll(name)) {
        return (void *)__ImageBase;
    }
    return NULL;
}
PAL_IAT_ALIAS(GetModuleHandleW);

int GetModuleHandleExW(uint32_t flags, const uint16_t *name, void **out_mod) {
    (void)flags;
    (void)name;
    if (out_mod != NULL) {
        *out_mod = (void *)__ImageBase;
    }
    return 1;
}
PAL_IAT_ALIAS(GetModuleHandleExW);

uint32_t GetModuleFileNameW(void *mod, uint16_t *buf, uint32_t size) {
    (void)mod;
    static const uint16_t path[] = { 'a', 'p', 'p', '.', 'e', 'x', 'e', 0 };
    if (buf == NULL || size == 0U) {
        return 0U;
    }
    uint32_t i = 0U;
    while (i + 1U < size && path[i] != 0U) {
        buf[i] = path[i];
        i++;
    }
    buf[i] = 0U;
    return i;
}
PAL_IAT_ALIAS(GetModuleFileNameW);

void *LoadLibraryExW(const uint16_t *name, void *file, uint32_t flags) {
    (void)file;
    (void)flags;
    if (pal_is_known_sys_dll(name)) {
        return (void *)__ImageBase;
    }
    return NULL;
}
PAL_IAT_ALIAS(LoadLibraryExW);

int FreeLibrary(void *mod) {
    (void)mod;
    return 1;
}
PAL_IAT_ALIAS(FreeLibrary);

struct pal_systemtime;
void GetSystemTime(struct pal_systemtime *st);

int32_t NtQuerySystemInformation(uint32_t info_class, void *info, uint32_t info_len, uint32_t *return_len) {
    (void)info_class;
    (void)info;
    (void)info_len;
    if (return_len != NULL) {
        *return_len = 0U;
    }
    return (int32_t)0xC0000002U;
}
PAL_IAT_ALIAS(NtQuerySystemInformation);

uint8_t RtlDllShutdownInProgress(void) {
    return 0U;
}
PAL_IAT_ALIAS(RtlDllShutdownInProgress);

int32_t SetThreadDescription(void *thread_handle, const uint16_t *desc) {
    (void)thread_handle;
    (void)desc;
    return 0;
}
PAL_IAT_ALIAS(SetThreadDescription);

void *GetProcAddress(void *mod, const char *name) {
    if (mod == NULL || name == NULL) {
        return NULL;
    }
    if (pal_str_eq(name, "GetSystemTimePreciseAsFileTime") ||
        pal_str_eq(name, "GetSystemTimeAsFileTime")) {
        return (void *)(uintptr_t)&GetSystemTimeAsFileTime;
    }
    if (pal_str_eq(name, "GetSystemTime")) {
        return (void *)(uintptr_t)&GetSystemTime;
    }
    if (pal_str_eq(name, "QueryUnbiasedInterruptTime")) {
        return (void *)(uintptr_t)&QueryUnbiasedInterruptTime;
    }
    if (pal_str_eq(name, "QueueUserAPC")) {
        return (void *)(uintptr_t)&QueueUserAPC;
    }
    if (pal_str_eq(name, "NtQuerySystemInformation")) {
        return (void *)(uintptr_t)&NtQuerySystemInformation;
    }
    if (pal_str_eq(name, "RtlDllShutdownInProgress")) {
        return (void *)(uintptr_t)&RtlDllShutdownInProgress;
    }
    if (pal_str_eq(name, "SetThreadDescription")) {
        return (void *)(uintptr_t)&SetThreadDescription;
    }
    return NULL;
}
PAL_IAT_ALIAS(GetProcAddress);

uint32_t GetEnvironmentVariableW(const uint16_t *name, uint16_t *buf, uint32_t size) {
    (void)name;
    (void)buf;
    (void)size;
    SetLastError(203U);
    return 0U;
}
PAL_IAT_ALIAS(GetEnvironmentVariableW);

uint32_t FormatMessageW(uint32_t f, const void *s, uint32_t id, uint32_t lang, uint16_t *buf, uint32_t sz, void *va) {
    (void)f;
    (void)s;
    (void)id;
    (void)lang;
    (void)buf;
    (void)sz;
    (void)va;
    return 0U;
}
PAL_IAT_ALIAS(FormatMessageW);

int GetLogicalProcessorInformation(void *buf, uint32_t *len) {
    (void)buf;
    if (len != NULL) {
        *len = 0U;
    }
    return 0;
}
PAL_IAT_ALIAS(GetLogicalProcessorInformation);

int GetLogicalProcessorInformationEx(uint32_t rel, void *buf, uint32_t *len) {
    (void)rel;
    (void)buf;
    if (len != NULL) {
        *len = 0U;
    }
    return 0;
}
PAL_IAT_ALIAS(GetLogicalProcessorInformationEx);

uint16_t GetMaximumProcessorGroupCount(void) {
    return 1U;
}
PAL_IAT_ALIAS(GetMaximumProcessorGroupCount);

int GetNumaHighestNodeNumber(uint32_t *highest) {
    if (highest != NULL) {
        *highest = 0U;
    }
    return 1;
}
PAL_IAT_ALIAS(GetNumaHighestNodeNumber);

int GetNumaNodeProcessorMaskEx(uint16_t node, pal_group_affinity_t *mask) {
    (void)node;
    if (mask != NULL) {
        SipMemZero((uint64_t)(uintptr_t)mask, sizeof(*mask));
        mask->mask = 1U;
    }
    return 1;
}
PAL_IAT_ALIAS(GetNumaNodeProcessorMaskEx);

int GetNumaProcessorNodeEx(pal_processor_number_t *proc, uint16_t *node) {
    (void)proc;
    if (node != NULL) {
        *node = 0U;
    }
    return 1;
}
PAL_IAT_ALIAS(GetNumaProcessorNodeEx);

uint64_t GetEnabledXStateFeatures(void) {
    return 3ULL;
}
PAL_IAT_ALIAS(GetEnabledXStateFeatures);

int InitializeContext(void *buf, uint32_t flags, void **ctx, uint32_t *len) {
    (void)buf;
    (void)flags;
    (void)ctx;
    if (len != NULL) {
        *len = 0U;
    }
    return 0;
}
PAL_IAT_ALIAS(InitializeContext);

void *LocateXStateFeature(void *ctx, uint32_t id, uint32_t *len) {
    (void)ctx;
    (void)id;
    if (len != NULL) {
        *len = 0U;
    }
    return NULL;
}
PAL_IAT_ALIAS(LocateXStateFeature);

int SetXStateFeaturesMask(void *ctx, uint64_t mask) {
    (void)ctx;
    (void)mask;
    return 0;
}
PAL_IAT_ALIAS(SetXStateFeaturesMask);

int IsDebuggerPresent(void) {
    return 0;
}
PAL_IAT_ALIAS(IsDebuggerPresent);

int IsProcessInJob(void *proc, void *job, int *res) {
    (void)proc;
    (void)job;
    if (res != NULL) {
        *res = 0;
    }
    return 1;
}
PAL_IAT_ALIAS(IsProcessInJob);

int QueryInformationJobObject(void *job, uint32_t cls, void *info, uint32_t len, uint32_t *ret) {
    (void)job;
    (void)cls;
    (void)info;
    (void)len;
    if (ret != NULL) {
        *ret = 0U;
    }
    return 0;
}
PAL_IAT_ALIAS(QueryInformationJobObject);

int IsProcessorFeaturePresent(uint32_t feat) {
    (void)feat;
    return 0;
}
PAL_IAT_ALIAS(IsProcessorFeaturePresent);

int OpenProcessToken(void *proc, uint32_t access, void **tok) {
    (void)proc;
    (void)access;
    (void)tok;
    return 0;
}
PAL_IAT_ALIAS(OpenProcessToken);

int LookupPrivilegeValueW(const uint16_t *sys, const uint16_t *name, void *luid) {
    (void)sys;
    (void)name;
    (void)luid;
    return 0;
}
PAL_IAT_ALIAS(LookupPrivilegeValueW);

int AdjustTokenPrivileges(void *tok, int dis, void *ns, uint32_t blen, void *ps, uint32_t *rlen) {
    (void)tok;
    (void)dis;
    (void)ns;
    (void)blen;
    (void)ps;
    (void)rlen;
    return 0;
}
PAL_IAT_ALIAS(AdjustTokenPrivileges);

uint64_t VerSetConditionMask(uint64_t mask, uint32_t type_mask, uint8_t cond) {
    (void)type_mask;
    (void)cond;
    return mask;
}
PAL_IAT_ALIAS(VerSetConditionMask);

int VerifyVersionInfoW(void *info, uint32_t type_mask, uint64_t cond_mask) {
    (void)info;
    (void)type_mask;
    (void)cond_mask;
    return 1;
}
PAL_IAT_ALIAS(VerifyVersionInfoW);

int FlushInstructionCache(void *proc, const void *base, size_t size) {
    (void)proc;
    (void)base;
    (void)size;
    SipMemoryFence();
    return 1;
}
PAL_IAT_ALIAS(FlushInstructionCache);

void FlushProcessWriteBuffers(void) {
    SipMemoryFence();
}
PAL_IAT_ALIAS(FlushProcessWriteBuffers);

void *AddVectoredExceptionHandler(uint32_t first, void *handler) {
    (void)first;
    return handler;
}
PAL_IAT_ALIAS(AddVectoredExceptionHandler);

void RaiseException(uint32_t code, uint32_t flags, uint32_t nargs, const uintptr_t *args) {
    (void)code;
    (void)flags;
    (void)nargs;
    (void)args;
    basalt_pal_exit_process(-1073741819);
}
PAL_IAT_ALIAS(RaiseException);

void RaiseFailFastException(void *rec, void *ctx, uint32_t flags) {
    (void)rec;
    (void)ctx;
    (void)flags;
    basalt_pal_exit_process(-1073740791);
}
PAL_IAT_ALIAS(RaiseFailFastException);

void DebugBreak(void) {
    basalt_pal_exit_process(-2147483645);
}
PAL_IAT_ALIAS(DebugBreak);

typedef struct pal_runtime_function {
    uint32_t begin_addr;
    uint32_t end_addr;
    uint32_t unwind_data;
} pal_runtime_function_t;

typedef struct pal_nv_context_ptrs {
    void *floating_ctx[16];
    uint64_t *integer_ctx[16];
} pal_nv_context_ptrs_t;

void *RtlVirtualUnwind(
    uint32_t htype,
    uint64_t img_base,
    uint64_t ctrl_pc,
    void *func_entry,
    void *ctx,
    void **hdata,
    uint64_t *establisher,
    void *nv_ptrs) {
    if (hdata != NULL) {
        *hdata = NULL;
    }
    if (establisher != NULL) {
        *establisher = 0ULL;
    }
    if (ctx == NULL) {
        return NULL;
    }
#if defined(__x86_64__) || defined(_M_X64)
    uint64_t *regs = (uint64_t *)((uint8_t *)ctx + 0x78);
    uint8_t *xmms = (uint8_t *)ctx + 0x1A0;
    pal_nv_context_ptrs_t *nv = (pal_nv_context_ptrs_t *)nv_ptrs;

    if (func_entry == NULL) {
        uint64_t ret_ip = *(uint64_t *)(uintptr_t)regs[4];
        regs[4] += 8ULL;
        regs[16] = ret_ip;
        if (establisher != NULL) {
            *establisher = regs[4];
        }
        return NULL;
    }

    const pal_runtime_function_t *rf = (const pal_runtime_function_t *)func_entry;
    uint64_t rva = ctrl_pc - img_base;
    uint64_t orig_frame_base = 0ULL;
    bool has_orig_frame_reg = false;
    bool handled_machframe = false;
    void *handler_fn = NULL;

    for (uint32_t chain_depth = 0U; chain_depth < 16U; chain_depth++) {
        const uint8_t *ui = (const uint8_t *)(uintptr_t)(img_base + (uint64_t)rf->unwind_data);
        uint8_t flags = (uint8_t)(ui[0] >> 3);
        uint8_t prolog_size = ui[1];
        uint8_t count = ui[2];
        uint8_t frame_reg = (uint8_t)(ui[3] & 0x0FU);
        uint8_t frame_off = (uint8_t)(ui[3] >> 4);
        const uint16_t *codes = (const uint16_t *)(ui + 4);

        uint64_t prolog_off = (chain_depth == 0U && rva >= rf->begin_addr) ? (rva - rf->begin_addr) : 0xFFULL;
        if (chain_depth == 0U && frame_reg != 0U && prolog_off >= prolog_size) {
            orig_frame_base = regs[frame_reg] - ((uint64_t)frame_off * 16ULL);
            has_orig_frame_reg = true;
        }
        uint64_t save_base = (frame_reg != 0U) ? (regs[frame_reg] - ((uint64_t)frame_off * 16ULL)) : regs[4];

        uint32_t idx = 0U;
        while (idx < count) {
            uint16_t cw = codes[idx];
            uint8_t code_off = (uint8_t)(cw & 0xFFU);
            uint8_t op = (uint8_t)((cw >> 8) & 0x0FU);
            uint8_t info = (uint8_t)((cw >> 12) & 0x0FU);

            uint32_t slots = 1U;
            if (op == 1U) {
                slots = (info == 0U) ? 2U : 3U;
            } else if (op == 4U || op == 8U) {
                slots = 2U;
            } else if (op == 5U || op == 9U) {
                slots = 3U;
            } else if (op == 6U) {
                slots = 1U;
            }

            bool active = (chain_depth > 0U) || (prolog_off >= (uint64_t)code_off);
            if (active) {
                if (op == 0U) {
                    uint64_t *slot = (uint64_t *)(uintptr_t)regs[4];
                    regs[info] = *slot;
                    if (nv != NULL) {
                        nv->integer_ctx[info] = slot;
                    }
                    regs[4] += 8ULL;
                } else if (op == 1U) {
                    uint64_t alloc_sz = 0ULL;
                    if (info == 0U && idx + 1U < count) {
                        alloc_sz = (uint64_t)codes[idx + 1U] * 8ULL;
                    } else if (info == 1U && idx + 2U < count) {
                        alloc_sz = (uint64_t)codes[idx + 1U] | ((uint64_t)codes[idx + 2U] << 16);
                    }
                    regs[4] += alloc_sz;
                } else if (op == 2U) {
                    regs[4] += ((uint64_t)info * 8ULL) + 8ULL;
                } else if (op == 3U) {
                    if (frame_reg != 0U) {
                        regs[4] = regs[frame_reg] - ((uint64_t)frame_off * 16ULL);
                    }
                } else if (op == 4U && idx + 1U < count) {
                    uint64_t off = (uint64_t)codes[idx + 1U] * 8ULL;
                    uint64_t *slot = (uint64_t *)(uintptr_t)(save_base + off);
                    regs[info] = *slot;
                    if (nv != NULL) {
                        nv->integer_ctx[info] = slot;
                    }
                } else if (op == 5U && idx + 2U < count) {
                    uint64_t off = (uint64_t)codes[idx + 1U] | ((uint64_t)codes[idx + 2U] << 16);
                    uint64_t *slot = (uint64_t *)(uintptr_t)(save_base + off);
                    regs[info] = *slot;
                    if (nv != NULL) {
                        nv->integer_ctx[info] = slot;
                    }
                } else if (op == 8U && idx + 1U < count) {
                    uint64_t off = (uint64_t)codes[idx + 1U] * 16ULL;
                    uint8_t *slot = (uint8_t *)(uintptr_t)(save_base + off);
                    SipMemCopy((uint64_t)(uintptr_t)(xmms + ((uint64_t)info * 16ULL)), (uint64_t)(uintptr_t)slot, 16ULL);
                    if (nv != NULL) {
                        nv->floating_ctx[info] = slot;
                    }
                } else if (op == 9U && idx + 2U < count) {
                    uint64_t off = (uint64_t)codes[idx + 1U] | ((uint64_t)codes[idx + 2U] << 16);
                    uint8_t *slot = (uint8_t *)(uintptr_t)(save_base + off);
                    SipMemCopy((uint64_t)(uintptr_t)(xmms + ((uint64_t)info * 16ULL)), (uint64_t)(uintptr_t)slot, 16ULL);
                    if (nv != NULL) {
                        nv->floating_ctx[info] = slot;
                    }
                } else if (op == 10U) {
                    uint64_t mf = regs[4] + (info != 0U ? 8ULL : 0ULL);
                    regs[16] = *(uint64_t *)(uintptr_t)mf;
                    regs[4] = *(uint64_t *)(uintptr_t)(mf + 24ULL);
                    handled_machframe = true;
                }
            }
            idx += slots;
        }

        uint32_t aligned_codes = ((uint32_t)count + 1U) & ~1U;
        const uint8_t *tail = (const uint8_t *)(codes + aligned_codes);
        if ((flags & 4U) != 0U) {
            rf = (const pal_runtime_function_t *)tail;
            continue;
        }
        if (chain_depth == 0U && htype != 0U && ((flags & htype) != 0U)) {
            uint32_t hrva = *(const uint32_t *)tail;
            if (hrva != 0U) {
                handler_fn = (void *)(uintptr_t)(img_base + (uint64_t)hrva);
                if (hdata != NULL) {
                    *hdata = (void *)(tail + 4);
                }
            }
        }
        break;
    }

    if (!handled_machframe) {
        uint64_t ret_ip = *(uint64_t *)(uintptr_t)regs[4];
        regs[4] += 8ULL;
        regs[16] = ret_ip;
    }
    if (establisher != NULL) {
        *establisher = has_orig_frame_reg ? orig_frame_base : regs[4];
    }
    return handler_fn;
#else
    (void)htype;
    (void)img_base;
    (void)ctrl_pc;
    (void)func_entry;
    (void)nv_ptrs;
    return NULL;
#endif
}
PAL_IAT_ALIAS(RtlVirtualUnwind);

uint16_t RtlCaptureStackBackTrace(uint32_t skip, uint32_t capture, void **trace, uint32_t *hash) {
    (void)skip;
    (void)capture;
    (void)trace;
    if (hash != NULL) {
        *hash = 0U;
    }
    return 0U;
}
PAL_IAT_ALIAS(RtlCaptureStackBackTrace);

int32_t CoInitializeEx(void *res, uint32_t coinit) {
    (void)res;
    (void)coinit;
    return 0;
}
PAL_IAT_ALIAS(CoInitializeEx);

void CoUninitialize(void) {}
PAL_IAT_ALIAS(CoUninitialize);

int32_t CoGetApartmentType(int32_t *apt, int32_t *qual) {
    if (apt != NULL) {
        *apt = 1;
    }
    if (qual != NULL) {
        *qual = 0;
    }
    return 0;
}
PAL_IAT_ALIAS(CoGetApartmentType);

int32_t CoWaitForMultipleHandles(uint32_t flags, uint32_t timeout, uint32_t count, void *const *handles, uint32_t *idx) {
    (void)flags;
    uint32_t r = WaitForMultipleObjectsEx(count, handles, 0, timeout, 0);
    if (idx != NULL) {
        *idx = r;
    }
    return r == PAL_WAIT_TIMEOUT ? (int32_t)0x8001011FL : 0;
}
PAL_IAT_ALIAS(CoWaitForMultipleHandles);

void *RegisterEventSourceW(const uint16_t *unc, const uint16_t *src) {
    (void)unc;
    (void)src;
    return NULL;
}
PAL_IAT_ALIAS(RegisterEventSourceW);

int ReportEventW(void *h, uint16_t t, uint16_t cat, uint32_t id, void *sid, uint16_t ns, uint32_t ds, const uint16_t **s, void *d) {
    (void)h;
    (void)t;
    (void)cat;
    (void)id;
    (void)sid;
    (void)ns;
    (void)ds;
    (void)s;
    (void)d;
    return 0;
}
PAL_IAT_ALIAS(ReportEventW);

int DeregisterEventSource(void *h) {
    (void)h;
    return 1;
}
PAL_IAT_ALIAS(DeregisterEventSource);

int SetThreadErrorMode(uint32_t new_mode, uint32_t *old_mode) {
    (void)new_mode;
    if (old_mode != NULL) {
        *old_mode = 0U;
    }
    return 1;
}
PAL_IAT_ALIAS(SetThreadErrorMode);

int ReadFile(void *handle, void *buf, uint32_t to_read, uint32_t *bytes_read, void *overlapped) {
    (void)overlapped;
    if (bytes_read != NULL) {
        *bytes_read = 0U;
    }
    if (handle != PAL_STD_INPUT_HANDLE || buf == NULL || to_read == 0U) {
        return 1;
    }
    uint64_t stdio = __atomic_load_n(&g_stdio_vaddr, __ATOMIC_ACQUIRE);
    if (stdio == 0ULL) {
        return 1;
    }
    uint32_t total = SipVolatileReadU32(stdio + 0x10ULL);
    if (total > 1792U) {
        total = 1792U;
    }
    uint8_t *dst = (uint8_t *)buf;
    uint32_t n = 0U;
    while (n < to_read && g_stdin_cursor < total) {
        dst[n++] = SipVolatileReadU8(stdio + 0x500ULL + (uint64_t)g_stdin_cursor);
        g_stdin_cursor++;
    }
    if (bytes_read != NULL) {
        *bytes_read = n;
    }
    return 1;
}
PAL_IAT_ALIAS(ReadFile);

int ReadConsoleW(void *handle, uint16_t *buf, uint32_t to_read, uint32_t *chars_read, void *ctrl) {
    (void)ctrl;
    if (chars_read != NULL) {
        *chars_read = 0U;
    }
    if (handle != PAL_STD_INPUT_HANDLE || buf == NULL || to_read == 0U) {
        return 1;
    }
    uint64_t stdio = __atomic_load_n(&g_stdio_vaddr, __ATOMIC_ACQUIRE);
    if (stdio == 0ULL) {
        return 1;
    }
    uint32_t total = SipVolatileReadU32(stdio + 0x10ULL);
    if (total > 1792U) {
        total = 1792U;
    }
    uint32_t n = 0U;
    while (n < to_read && g_stdin_cursor < total) {
        buf[n++] = (uint16_t)SipVolatileReadU8(stdio + 0x500ULL + (uint64_t)g_stdin_cursor);
        g_stdin_cursor++;
    }
    if (chars_read != NULL) {
        *chars_read = n;
    }
    return 1;
}
PAL_IAT_ALIAS(ReadConsoleW);

typedef struct pal_systemtime {
    uint16_t year;
    uint16_t month;
    uint16_t day_of_week;
    uint16_t day;
    uint16_t hour;
    uint16_t minute;
    uint16_t second;
    uint16_t millisecond;
} pal_systemtime_t;

void GetSystemTime(pal_systemtime_t *st) {
    if (st == NULL) {
        return;
    }
    st->year = 2026U;
    st->month = 1U;
    st->day_of_week = 4U;
    st->day = 1U;
    st->hour = 0U;
    st->minute = 0U;
    st->second = 0U;
    st->millisecond = 0U;
}
PAL_IAT_ALIAS(GetSystemTime);

int FileTimeToSystemTime(const pal_filetime_t *ft, pal_systemtime_t *st) {
    (void)ft;
    GetSystemTime(st);
    return 1;
}
PAL_IAT_ALIAS(FileTimeToSystemTime);

int SystemTimeToFileTime(const pal_systemtime_t *st, pal_filetime_t *ft) {
    (void)st;
    GetSystemTimeAsFileTime(ft);
    return 1;
}
PAL_IAT_ALIAS(SystemTimeToFileTime);

uint32_t GetDynamicTimeZoneInformation(void *dtzi) {
    if (dtzi != NULL) {
        SipMemZero((uint64_t)(uintptr_t)dtzi, 432ULL);
    }
    return 0U;
}
PAL_IAT_ALIAS(GetDynamicTimeZoneInformation);

int TzSpecificLocalTimeToSystemTime(const void *tz, const pal_systemtime_t *local_t, pal_systemtime_t *utc_t) {
    (void)tz;
    if (local_t != NULL && utc_t != NULL) {
        *utc_t = *local_t;
    }
    return 1;
}
PAL_IAT_ALIAS(TzSpecificLocalTimeToSystemTime);

uint32_t ExpandEnvironmentStringsW(const uint16_t *src, uint16_t *dst, uint32_t size) {
    if (src == NULL) {
        return 0U;
    }
    uint32_t len = 0U;
    while (src[len] != 0U) {
        len++;
    }
    if (dst != NULL && size > len) {
        for (uint32_t i = 0U; i <= len; i++) {
            dst[i] = src[i];
        }
    }
    return len + 1U;
}
PAL_IAT_ALIAS(ExpandEnvironmentStringsW);

int GetCPInfoExW(uint32_t cp, uint32_t flags, void *info) {
    (void)cp;
    (void)flags;
    if (info != NULL) {
        SipMemZero((uint64_t)(uintptr_t)info, 544ULL);
        *(uint32_t *)info = 1U;
    }
    return 1;
}
PAL_IAT_ALIAS(GetCPInfoExW);

uint32_t GetFullPathNameW(const uint16_t *fn, uint32_t buf_len, uint16_t *buf, uint16_t **part) {
    if (part != NULL) {
        *part = NULL;
    }
    return ExpandEnvironmentStringsW(fn, buf, buf_len);
}
PAL_IAT_ALIAS(GetFullPathNameW);

uint32_t GetLongPathNameW(const uint16_t *s, uint16_t *l, uint32_t sz) {
    return ExpandEnvironmentStringsW(s, l, sz);
}
PAL_IAT_ALIAS(GetLongPathNameW);

uint32_t GetSystemDirectoryW(uint16_t *buf, uint32_t size) {
    if (buf != NULL && size >= 2U) {
        buf[0] = '/';
        buf[1] = 0U;
        return 1U;
    }
    return 2U;
}
PAL_IAT_ALIAS(GetSystemDirectoryW);

void *FindFirstFileExW(const uint16_t *fn, uint32_t lvl, void *data, uint32_t op, void *flt, uint32_t flags) {
    (void)fn;
    (void)lvl;
    (void)data;
    (void)op;
    (void)flt;
    (void)flags;
    SetLastError(2U);
    return PAL_INVALID_HANDLE;
}
PAL_IAT_ALIAS(FindFirstFileExW);

int FindClose(void *h) {
    (void)h;
    return 1;
}
PAL_IAT_ALIAS(FindClose);

int GetFileAttributesExW(const uint16_t *fn, uint32_t lvl, void *info) {
    (void)fn;
    (void)lvl;
    (void)info;
    SetLastError(2U);
    return 0;
}
PAL_IAT_ALIAS(GetFileAttributesExW);

int LoadStringW(void *inst, uint32_t id, uint16_t *buf, int max_chars) {
    (void)inst;
    (void)id;
    if (buf != NULL && max_chars > 0) {
        buf[0] = 0U;
    }
    return 0;
}
PAL_IAT_ALIAS(LoadStringW);

int32_t RegOpenKeyExW(void *k, const uint16_t *sub, uint32_t opt, uint32_t sam, void **res) {
    (void)k;
    (void)sub;
    (void)opt;
    (void)sam;
    if (res != NULL) {
        *res = NULL;
    }
    return 2;
}
PAL_IAT_ALIAS(RegOpenKeyExW);

int32_t RegQueryValueExW(void *k, const uint16_t *name, uint32_t *res, uint32_t *type, uint8_t *data, uint32_t *cb) {
    (void)k;
    (void)name;
    (void)res;
    (void)type;
    (void)data;
    (void)cb;
    return 2;
}
PAL_IAT_ALIAS(RegQueryValueExW);

int32_t RegEnumKeyExW(void *k, uint32_t idx, uint16_t *name, uint32_t *cb, uint32_t *res, uint16_t *cls, uint32_t *cc, void *ft) {
    (void)k;
    (void)idx;
    (void)name;
    (void)cb;
    (void)res;
    (void)cls;
    (void)cc;
    (void)ft;
    return 259;
}
PAL_IAT_ALIAS(RegEnumKeyExW);

int32_t RegCloseKey(void *k) {
    (void)k;
    return 0;
}
PAL_IAT_ALIAS(RegCloseKey);

double fmod(double x, double y) {
    if (y == 0.0) {
        return 0.0;
    }
    int64_t q = (int64_t)(x / y);
    return x - ((double)q * y);
}

float fmodf(float x, float y) {
    if (y == 0.0f) {
        return 0.0f;
    }
    int64_t q = (int64_t)(x / y);
    return x - ((float)q * y);
}

void *memcpy(void *dst, const void *src, size_t n) {
    SipMemCopy((uint64_t)(uintptr_t)dst, (uint64_t)(uintptr_t)src, (uint64_t)n);
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s || d >= s + n) {
        SipMemCopy((uint64_t)(uintptr_t)dst, (uint64_t)(uintptr_t)src, (uint64_t)n);
    } else {
        for (size_t i = n; i > 0; i--) {
            d[i - 1] = s[i - 1];
        }
    }
    return dst;
}

void *memset(void *dst, int val, size_t n) {
    SipMemSet((uint64_t)(uintptr_t)dst, (uint8_t)val, (uint64_t)n);
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    return (int)SipMemCompare((uint64_t)(uintptr_t)a, (uint64_t)(uintptr_t)b, (uint64_t)n);
}

size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

size_t strnlen(const char *s, size_t max_len) {
    size_t n = 0;
    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

int strcmp(const char *a, const char *b) {
    while (*a != '\0' && *a == *b) {
        a++;
        b++;
    }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

char *strcpy(char *dst, const char *src) {
    char *r = dst;
    while ((*dst++ = *src++) != '\0') {}
    return r;
}

int _stricmp(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        uint8_t ca = (uint8_t)*a++;
        uint8_t cb = (uint8_t)*b++;
        if (ca >= 'A' && ca <= 'Z') {
            ca = (uint8_t)(ca + ('a' - 'A'));
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (uint8_t)(cb + ('a' - 'A'));
        }
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
    }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

const char *strstr(const char *haystack, const char *needle) {
    if (*needle == '\0') {
        return haystack;
    }
    for (const char *h = haystack; *h != '\0'; h++) {
        const char *a = h;
        const char *b = needle;
        while (*a != '\0' && *b != '\0' && *a == *b) {
            a++;
            b++;
        }
        if (*b == '\0') {
            return h;
        }
    }
    return NULL;
}

unsigned long long strtoull(const char *s, char **endptr, int base) {
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') {
        s++;
    }
    if (base == 0) {
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
            base = 16;
            s += 2;
        } else {
            base = 10;
        }
    } else if (base == 16 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    unsigned long long acc = 0ULL;
    for (;;) {
        uint8_t c = (uint8_t)*s;
        int d = -1;
        if (c >= '0' && c <= '9') {
            d = (int)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            d = 10 + (int)(c - 'a');
        } else if (c >= 'A' && c <= 'F') {
            d = 10 + (int)(c - 'A');
        }
        if (d < 0 || d >= base) {
            break;
        }
        acc = (acc * (unsigned long long)base) + (unsigned long long)d;
        s++;
    }
    if (endptr != NULL) {
        *endptr = (char *)s;
    }
    return acc;
}

unsigned long strtoul(const char *s, char **endptr, int base) {
    return (unsigned long)strtoull(s, endptr, base);
}

int __stdio_common_vsnprintf_s(
    uint64_t opts,
    char *buf,
    size_t buf_count,
    size_t max_count,
    const char *fmt,
    void *locale,
    va_list args) {
    (void)opts;
    (void)locale;
    (void)args;
    if (buf == NULL || buf_count == 0) {
        return 0;
    }
    size_t lim = max_count < buf_count - 1 ? max_count : buf_count - 1;
    size_t i = 0;
    while (fmt != NULL && fmt[i] != '\0' && i < lim) {
        buf[i] = fmt[i];
        i++;
    }
    buf[i] = '\0';
    return (int)i;
}

double log(double x) {
    if (x <= 0.0) {
        return 0.0;
    }
    double y = (x - 1.0) / (x + 1.0);
    double y2 = y * y;
    double sum = y;
    double term = y;
    for (int k = 3; k <= 15; k += 2) {
        term *= y2;
        sum += term / (double)k;
    }
    return 2.0 * sum;
}

int atexit(void (*fn)(void)) {
    (void)fn;
    return 0;
}

int _purecall(void) {
    basalt_pal_exit_process(-1073741819);
    return 0;
}

void __dyn_tls_init(void *dll, uint32_t reason, void *reserved) {
    (void)dll;
    (void)reason;
    (void)reserved;
}

void __dyn_tls_on_demand_init(void) {}

void __report_rangecheckfailure(void) {
    basalt_pal_exit_process(-1073740791);
}

#if defined(__aarch64__) || defined(_M_ARM64)
int32_t pal_il_and(volatile int32_t *dst, int32_t val) __asm__("_InterlockedAnd");
int32_t pal_il_and(volatile int32_t *dst, int32_t val) {
    return __atomic_fetch_and(dst, val, __ATOMIC_SEQ_CST);
}

int32_t pal_il_or(volatile int32_t *dst, int32_t val) __asm__("_InterlockedOr");
int32_t pal_il_or(volatile int32_t *dst, int32_t val) {
    return __atomic_fetch_or(dst, val, __ATOMIC_SEQ_CST);
}

int32_t pal_il_inc(volatile int32_t *dst) __asm__("_InterlockedIncrement");
int32_t pal_il_inc(volatile int32_t *dst) {
    return __atomic_add_fetch(dst, 1, __ATOMIC_SEQ_CST);
}

int64_t pal_il_inc64(volatile int64_t *dst) __asm__("_InterlockedIncrement64");
int64_t pal_il_inc64(volatile int64_t *dst) {
    return __atomic_add_fetch(dst, 1LL, __ATOMIC_SEQ_CST);
}

int32_t pal_il_dec(volatile int32_t *dst) __asm__("_InterlockedDecrement");
int32_t pal_il_dec(volatile int32_t *dst) {
    return __atomic_sub_fetch(dst, 1, __ATOMIC_SEQ_CST);
}

int32_t pal_il_xchg(volatile int32_t *dst, int32_t val) __asm__("_InterlockedExchange");
int32_t pal_il_xchg(volatile int32_t *dst, int32_t val) {
    return __atomic_exchange_n(dst, val, __ATOMIC_SEQ_CST);
}

void *pal_il_xchgp(void *volatile *dst, void *val) __asm__("_InterlockedExchangePointer");
void *pal_il_xchgp(void *volatile *dst, void *val) {
    return __atomic_exchange_n(dst, val, __ATOMIC_SEQ_CST);
}

int32_t pal_il_cmpxchg(volatile int32_t *dst, int32_t exch, int32_t comp) __asm__("_InterlockedCompareExchange");
int32_t pal_il_cmpxchg(volatile int32_t *dst, int32_t exch, int32_t comp) {
    __atomic_compare_exchange_n(dst, &comp, exch, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return comp;
}

int64_t pal_il_cmpxchg64(volatile int64_t *dst, int64_t exch, int64_t comp) __asm__("_InterlockedCompareExchange64");
int64_t pal_il_cmpxchg64(volatile int64_t *dst, int64_t exch, int64_t comp) {
    __atomic_compare_exchange_n(dst, &comp, exch, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return comp;
}

void *pal_il_cmpxchgp(void *volatile *dst, void *exch, void *comp) __asm__("_InterlockedCompareExchangePointer");
void *pal_il_cmpxchgp(void *volatile *dst, void *exch, void *comp) {
    __atomic_compare_exchange_n(dst, &comp, exch, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return comp;
}
#endif
