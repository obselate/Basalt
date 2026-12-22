#ifndef BASALT_PAL_INTERNAL_H
#define BASALT_PAL_INTERNAL_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include "../Include/basalt_abi.h"

#define PAL_PAGE_SIZE 4096ULL
#define PAL_ALLOC_GRANULARITY 65536ULL
#define PAL_VA_START 0x0000020000000000ULL
#define PAL_VA_END   0x0000060000000000ULL
#define PAL_MAX_FLS_SLOTS 64U
#define PAL_MAX_THREADS 16U
#define PAL_STACK_SIZE 262144ULL

#define PAL_MEM_COMMIT      0x00001000U
#define PAL_MEM_RESERVE     0x00002000U
#define PAL_MEM_DECOMMIT    0x00004000U
#define PAL_MEM_RELEASE     0x00008000U
#define PAL_MEM_FREE        0x00010000U
#define PAL_MEM_PRIVATE     0x00020000U
#define PAL_MEM_WRITE_WATCH 0x00200000U
#define PAL_MEM_TOP_DOWN    0x00100000U

#define PAL_PAGE_NOACCESS          0x01U
#define PAL_PAGE_READONLY          0x02U
#define PAL_PAGE_READWRITE         0x04U
#define PAL_PAGE_WRITECOPY         0x08U
#define PAL_PAGE_EXECUTE           0x10U
#define PAL_PAGE_EXECUTE_READ      0x20U
#define PAL_PAGE_EXECUTE_READWRITE 0x40U
#define PAL_PAGE_GUARD             0x100U

#define PAL_WAIT_OBJECT_0  0x00000000U
#define PAL_WAIT_TIMEOUT   0x00000102U
#define PAL_WAIT_FAILED    0xFFFFFFFFU
#define PAL_INFINITE       0xFFFFFFFFU

#define PAL_STD_INPUT_HANDLE  ((void *)(intptr_t)-10)
#define PAL_STD_OUTPUT_HANDLE ((void *)(intptr_t)-11)
#define PAL_STD_ERROR_HANDLE  ((void *)(intptr_t)-12)
#define PAL_INVALID_HANDLE    ((void *)(intptr_t)-1)

#define PAL_IAT_ALIAS(name) void *const __imp_##name = (void *)(uintptr_t)&name

typedef struct pal_teb {
    void *exception_list;
    void *stack_base;
    void *stack_limit;
    void *subsystem_tib;
    void *fiber_data;
    void *arbitrary_user_ptr;
    struct pal_teb *self;
    void *env_ptr;
    uint64_t process_id;
    uint64_t thread_id;
    void *active_rpc_handle;
    void **tls_pointer;
    void *peb;
    uint32_t last_error;
    uint32_t count_owned_locks;
    uint8_t pad_to_100[0x100 - 0x70];
    void *tls_slot0;
    void *fls_slots[PAL_MAX_FLS_SLOTS];
} pal_teb_t;

typedef struct pal_thread_start_ctx {
    uint32_t (*start_routine)(void *);
    void *param;
    uint32_t thread_id;
    uint32_t suspended;
    uint32_t exited;
    uint32_t exit_code;
    uint64_t stack_base;
    uint64_t stack_limit;
    basalt_handle_t stack_vmo;
    basalt_handle_t kernel_thread;
    pal_teb_t *teb;
    void *tls_block;
} pal_thread_start_ctx_t;

extern char __ImageBase[];
extern int wmain(int argc, uint16_t **argv);

extern uint64_t SipTryCpuRandom64(uint64_t cpu_flags, uint64_t *out_val);
extern uint32_t SipAes128EncryptBlockHw(uint64_t cpu_flags, void *rk0, void *in0, void *out0);
extern void SipZeroVectorRegs(uint64_t cpu_flags);
extern void SipFillU32(uint64_t dst, uint32_t val, uint64_t count);
extern int64_t SipMemCompare(uint64_t a, uint64_t b, uint64_t byte_len);
extern void PalSetTeb(pal_teb_t *teb);
extern pal_teb_t *PalGetTeb(void);
extern void PalThreadTrampoline(uint64_t ctx_addr, uint64_t unused);

void basalt_pal_spin_lock(volatile uint32_t *lock);
void basalt_pal_spin_unlock(volatile uint32_t *lock);
void basalt_pal_mem_init(void);
void *basalt_pal_alloc_raw_pages(uint64_t byte_len, basalt_handle_t *out_vmo);
void basalt_pal_free_raw_pages(void *ptr, uint64_t byte_len, basalt_handle_t vmo);
void basalt_pal_sync_init(uint64_t ctrl_ep, uint64_t arg1, uint64_t stack_base, uint64_t stack_limit);
void basalt_pal_setup_thread_tls(pal_teb_t *teb, void *tls_buf, uint64_t tls_size);
uint64_t basalt_pal_tls_template_size(void);
uint64_t basalt_pal_tsc_hz(void);
void basalt_pal_exit_process(int exit_code);
void basalt_pal_thread_entry_c(pal_thread_start_ctx_t *ctx);
int basalt_pal_main(uint64_t ctrl_ep, uint64_t arg1, uint64_t stack_base, uint64_t stack_limit);

void *VirtualAlloc(void *addr, size_t size, uint32_t alloc_type, uint32_t protect);
int VirtualFree(void *addr, size_t size, uint32_t free_type);
int VirtualProtect(void *addr, size_t size, uint32_t new_protect, uint32_t *old_protect);
void *malloc(size_t size);
void free(void *ptr);

#endif
