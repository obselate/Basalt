#ifndef BASALT_ABI_H
#define BASALT_ABI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int64_t basalt_status_t;
typedef uint64_t basalt_handle_t;

enum {
    BASALT_STATUS_OK = 0,
    BASALT_STATUS_INVALID_ARGUMENT = -1,
    BASALT_STATUS_INVALID_HANDLE = -2,
    BASALT_STATUS_ACCESS_DENIED = -3,
    BASALT_STATUS_WX_VIOLATION = -4,
    BASALT_STATUS_OUT_OF_MEMORY = -5,
    BASALT_STATUS_INVALID_SYSCALL_ORIGIN = -6,
    BASALT_STATUS_REVOKED = -7,
    BASALT_STATUS_IOMMU_REQUIRED = -8,
    BASALT_STATUS_TIMED_OUT = -9,
    BASALT_STATUS_PEER_CLOSED = -10,
    BASALT_STATUS_BUSY = -11,
    BASALT_STATUS_HARDWARE_ERROR = -12
};

enum {
    BASALT_SYS_VMO_CREATE = 0,
    BASALT_SYS_VMO_MAP = 1,
    BASALT_SYS_CAP_GRANT = 2,
    BASALT_SYS_CAP_REVOKE = 3,
    BASALT_SYS_CHANNEL_CREATE = 4,
    BASALT_SYS_RING_SIGNAL = 5,
    BASALT_SYS_HANDLE_TRANSFER = 6,
    BASALT_SYS_THREAD_SPAWN = 7,
    BASALT_SYS_THREAD_YIELD = 8,
    BASALT_SYS_WAIT_SET_WAIT = 9,
    BASALT_SYS_TASK_CREATE = 10,
    BASALT_SYS_PICO_TRAP_REGISTER = 11,
    BASALT_SYS_IOMMU_BIND_VMO = 12,
    BASALT_SYS_MMIO_MAP_BAR = 13,
    BASALT_SYS_IRQ_BIND_EVENT = 14
};

enum {
    BASALT_RIGHTS_READ = 1ULL,
    BASALT_RIGHTS_WRITE = 2ULL,
    BASALT_RIGHTS_EXECUTE = 4ULL,
    BASALT_RIGHTS_MAP = 8ULL,
    BASALT_RIGHTS_GRANT = 16ULL,
    BASALT_RIGHTS_TRANSFER = 32ULL,
    BASALT_RIGHTS_MANAGE = 64ULL
};

enum {
    BASALT_PROT_NONE = 0ULL,
    BASALT_PROT_READ = 1ULL,
    BASALT_PROT_READ_WRITE = 3ULL,
    BASALT_PROT_READ_EXEC = 5ULL,
    BASALT_PROT_REPLACE = 8ULL
};

enum {
    BASALT_DMA_NONE = 0ULL,
    BASALT_DMA_READ = 1ULL,
    BASALT_DMA_WRITE = 2ULL,
    BASALT_DMA_READ_WRITE = 3ULL
};

enum {
    BASALT_TASK_FREEZE_ON_FAULT = 1ULL,
    BASALT_TASK_PICO_PROCESS = 2ULL,
    BASALT_TASK_BOOTSTRAP_CHANNEL = 4ULL,
    BASALT_TASK_FAULT_TAG = 8ULL,
    BASALT_TASK_RESOURCE_QUOTA = 32ULL
};

enum {
    BASALT_WAIT_ANY = 0ULL,
    BASALT_WAIT_ALL = 1ULL,
    BASALT_WAIT_PORT_BIND = 2ULL,
    BASALT_WAIT_PORT_UNBIND = 3ULL,
    BASALT_WAIT_FUTEX_WAIT = 4ULL,
    BASALT_WAIT_FUTEX_WAKE = 5ULL
};

enum {
    BASALT_PORT_EVENT_READABLE = 1U,
    BASALT_PORT_EVENT_PEER_CLOSED = 2U,
    BASALT_PORT_EVENT_IRQ = 4U,
    BASALT_PORT_EVENT_THREAD_EXITED = 8U,
    BASALT_PORT_EVENT_HANDLE_MOVED = 16U,
    BASALT_PORT_EVENT_REVOKED = 32U
};

#define BASALT_PORT_RING_HEADER_BYTES 0x40ULL
#define BASALT_PORT_PACKET_STRIDE 16ULL

typedef struct {
    uint64_t user_key;
    uint32_t events;
    uint32_t reserved;
} basalt_event_port_packet_t;

#define BASALT_NO_DEADLINE 0xFFFFFFFFFFFFFFFFULL
#define BASALT_BOOT_INFO_MAGIC 0xBA5A17B0071F0001ULL
#define BASALT_THREAD_EXIT_MAGIC 0xBA5A1708E8170001ULL
#define BASALT_IRQ_VECTOR_LEGACY_MSI 0x80000000ULL
#define BASALT_BAR_ECAM_CONFIG 0x80000000ULL

#define BASALT_PICO_FAULT_DIVIDE_ERROR 0x0001ULL
#define BASALT_PICO_FAULT_BREAKPOINT 0x0008ULL
#define BASALT_PICO_FAULT_INVALID_OPCODE 0x0040ULL
#define BASALT_PICO_FAULT_GENERAL_PROTECTION 0x2000ULL
#define BASALT_PICO_FAULT_PAGE_FAULT 0x4000ULL
#define BASALT_PICO_FAULT_ALL 0x6049ULL

typedef struct {
    uint64_t regs[31];
    uint64_t guest_rip;
    uint64_t guest_rsp;
    uint64_t guest_flags;
    uint64_t fault_address;
    uint64_t handler_rsp;
    uint32_t fault_vector;
    uint32_t error_code;
    uint32_t active_flag;
    uint32_t fault_count;
} basalt_pico_fault_frame_t;

extern basalt_status_t SipSyscall6(
    uint64_t call_id,
    uint64_t arg0,
    uint64_t arg1,
    uint64_t arg2,
    uint64_t arg3,
    uint64_t arg4,
    uint64_t arg5,
    uint64_t *out0,
    uint64_t *out1);

extern basalt_status_t SipFastRingSignal(basalt_handle_t endpoint_handle);
extern basalt_status_t SipFastChannelPoll(basalt_handle_t endpoint_handle);
extern uint64_t SipVolatileReadU64(uint64_t addr);
extern void SipVolatileWriteU64(uint64_t addr, uint64_t value);
extern uint32_t SipVolatileReadU32(uint64_t addr);
extern void SipVolatileWriteU32(uint64_t addr, uint32_t value);
extern uint16_t SipVolatileReadU16(uint64_t addr);
extern void SipVolatileWriteU16(uint64_t addr, uint16_t value);
extern uint8_t SipVolatileReadU8(uint64_t addr);
extern void SipVolatileWriteU8(uint64_t addr, uint8_t value);
extern uint64_t SipAtomicAddU64(uint64_t addr, uint64_t delta);
extern uint32_t SipAtomicCmpXchgU32(uint64_t addr, uint32_t expected, uint32_t desired);
extern void SipMemCopy(uint64_t dst, uint64_t src, uint64_t byte_len);
extern void SipMemZero(uint64_t dst, uint64_t byte_len);
extern void SipMemSet(uint64_t dst, uint8_t value, uint64_t byte_len);
extern void SipSpinPause(void);
extern void SipMemoryFence(void);
extern uint64_t SipRdtsc(void);

static inline basalt_status_t basalt_vmo_create(uint64_t byte_len, basalt_handle_t *out_vmo) {
    uint64_t ignored = 0;
    return SipSyscall6(BASALT_SYS_VMO_CREATE, byte_len, 0, 0, 0, 0, 0, out_vmo, &ignored);
}

static inline basalt_status_t basalt_vmo_map(
    basalt_handle_t task,
    basalt_handle_t vmo,
    uint64_t vaddr_hint,
    uint64_t offset,
    uint64_t length,
    uint64_t prot,
    uint64_t *out_vaddr) {
    uint64_t ignored = 0;
    return SipSyscall6(BASALT_SYS_VMO_MAP, task, vmo, vaddr_hint, offset, length, prot, out_vaddr, &ignored);
}

static inline basalt_status_t basalt_vmo_unmap(
    basalt_handle_t task,
    basalt_handle_t vmo,
    uint64_t vaddr,
    uint64_t offset,
    uint64_t length) {
    uint64_t ignored = 0;
    return basalt_vmo_map(task, vmo, vaddr, offset, length, BASALT_PROT_NONE, &ignored);
}

static inline basalt_status_t basalt_cap_grant(
    basalt_handle_t source,
    uint64_t restricted_rights,
    basalt_handle_t *out_derived) {
    uint64_t ignored = 0;
    return SipSyscall6(BASALT_SYS_CAP_GRANT, source, restricted_rights, 0, 0, 0, 0, out_derived, &ignored);
}

static inline basalt_status_t basalt_cap_revoke(basalt_handle_t handle, uint64_t flags) {
    uint64_t o0 = 0;
    uint64_t o1 = 0;
    return SipSyscall6(BASALT_SYS_CAP_REVOKE, handle, flags, 0, 0, 0, 0, &o0, &o1);
}

static inline basalt_status_t basalt_channel_create(
    basalt_handle_t ring_vmo,
    uint64_t capacity_pow2,
    basalt_handle_t *out_a,
    basalt_handle_t *out_b) {
    return SipSyscall6(BASALT_SYS_CHANNEL_CREATE, ring_vmo, capacity_pow2, 0, 0, 0, 0, out_a, out_b);
}

static inline basalt_status_t basalt_ring_signal(basalt_handle_t endpoint) {
    return SipFastRingSignal(endpoint);
}

static inline basalt_status_t basalt_handle_send(
    basalt_handle_t endpoint,
    basalt_handle_t handle_to_move,
    uint64_t *out_slot_token) {
    uint64_t ignored = 0;
    return SipSyscall6(BASALT_SYS_HANDLE_TRANSFER, endpoint, handle_to_move, 0, 0, 0, 0, out_slot_token, &ignored);
}

static inline basalt_status_t basalt_handle_recv(basalt_handle_t endpoint, basalt_handle_t *out_handle) {
    uint64_t ignored = 0;
    return SipSyscall6(BASALT_SYS_HANDLE_TRANSFER, endpoint, 0, 0, 0, 0, 0, out_handle, &ignored);
}

static inline basalt_status_t basalt_thread_spawn(
    basalt_handle_t task,
    uint64_t entry_rip,
    uint64_t stack_rsp,
    uint64_t arg0,
    basalt_handle_t *out_thread) {
    uint64_t ignored = 0;
    return SipSyscall6(BASALT_SYS_THREAD_SPAWN, task, entry_rip, stack_rsp, arg0, 0, 0, out_thread, &ignored);
}

static inline basalt_status_t basalt_thread_yield(void) {
    uint64_t o0 = 0;
    uint64_t o1 = 0;
    return SipSyscall6(BASALT_SYS_THREAD_YIELD, 0, 0, 0, 0, 0, 0, &o0, &o1);
}

static inline basalt_status_t basalt_wait_set_wait(
    basalt_handle_t wait_vmo,
    uint64_t offset_or_inline_handle,
    uint64_t count,
    uint64_t mode,
    uint64_t timeout_ticks,
    uint64_t *out_signaled_index) {
    if (wait_vmo == 0 && count == 1 && mode == BASALT_WAIT_ANY && timeout_ticks == 0) {
        if (out_signaled_index) {
            *out_signaled_index = 0;
        }
        return SipFastChannelPoll(offset_or_inline_handle);
    }
    uint64_t ignored = 0;
    return SipSyscall6(
        BASALT_SYS_WAIT_SET_WAIT,
        wait_vmo,
        offset_or_inline_handle,
        count,
        mode,
        timeout_ticks,
        0,
        out_signaled_index,
        &ignored);
}

static inline basalt_status_t basalt_port_bind(
    basalt_handle_t port_endpoint,
    basalt_handle_t watched_handle,
    uint64_t event_mask,
    uint64_t user_key) {
    uint64_t o0 = 0;
    uint64_t o1 = 0;
    return SipSyscall6(
        BASALT_SYS_WAIT_SET_WAIT,
        port_endpoint,
        watched_handle,
        event_mask,
        BASALT_WAIT_PORT_BIND,
        user_key,
        0,
        &o0,
        &o1);
}

static inline basalt_status_t basalt_port_unbind(
    basalt_handle_t port_endpoint,
    basalt_handle_t watched_handle) {
    uint64_t o0 = 0;
    uint64_t o1 = 0;
    return SipSyscall6(
        BASALT_SYS_WAIT_SET_WAIT,
        port_endpoint,
        watched_handle,
        0,
        BASALT_WAIT_PORT_UNBIND,
        0,
        0,
        &o0,
        &o1);
}

static inline basalt_status_t basalt_futex_wait(
    uint64_t uaddr,
    uint32_t expected_val,
    uint64_t timeout_tsc_delta) {
    uint64_t o0 = 0;
    uint64_t o1 = 0;
    return SipSyscall6(
        BASALT_SYS_WAIT_SET_WAIT,
        uaddr,
        (uint64_t)expected_val,
        0,
        BASALT_WAIT_FUTEX_WAIT,
        timeout_tsc_delta,
        0,
        &o0,
        &o1);
}

static inline basalt_status_t basalt_futex_wake(
    uint64_t uaddr,
    uint32_t max_wake,
    uint64_t *out_woken) {
    uint64_t o1 = 0;
    return SipSyscall6(
        BASALT_SYS_WAIT_SET_WAIT,
        uaddr,
        (uint64_t)max_wake,
        0,
        BASALT_WAIT_FUTEX_WAKE,
        0,
        0,
        out_woken,
        &o1);
}

static inline basalt_status_t basalt_task_create(
    uint64_t task_flags,
    basalt_handle_t fault_ep,
    basalt_handle_t *out_task) {
    uint64_t ignored = 0;
    return SipSyscall6(BASALT_SYS_TASK_CREATE, task_flags, fault_ep, 0, 0, 0, 0, out_task, &ignored);
}

static inline basalt_status_t basalt_pico_trap_register(uint64_t trap_handler_rip, uint64_t trap_frame_vaddr) {
    uint64_t o0 = 0;
    uint64_t o1 = 0;
    return SipSyscall6(BASALT_SYS_PICO_TRAP_REGISTER, trap_handler_rip, trap_frame_vaddr, 0, 0, 0, 0, &o0, &o1);
}

static inline basalt_status_t basalt_pico_trap_register_ex(
    uint64_t trap_handler_rip,
    uint64_t trap_frame_vaddr,
    uint64_t fault_handler_rip,
    uint64_t fault_frame_vaddr,
    uint64_t fault_mask) {
    uint64_t o0 = 0;
    uint64_t o1 = 0;
    return SipSyscall6(
        BASALT_SYS_PICO_TRAP_REGISTER,
        trap_handler_rip,
        trap_frame_vaddr,
        fault_handler_rip,
        fault_frame_vaddr,
        fault_mask,
        0,
        &o0,
        &o1);
}

static inline basalt_status_t basalt_iommu_bind_vmo(
    basalt_handle_t device_cap,
    basalt_handle_t vmo,
    uint64_t iova,
    uint64_t dma_rights) {
    uint64_t o0 = 0;
    uint64_t o1 = 0;
    return SipSyscall6(BASALT_SYS_IOMMU_BIND_VMO, device_cap, vmo, iova, dma_rights, 0, 0, &o0, &o1);
}

static inline basalt_status_t basalt_mmio_map_bar(
    basalt_handle_t device_cap,
    uint64_t bar_index,
    uint64_t target_vaddr,
    uint64_t *out_vaddr) {
    uint64_t ignored = 0;
    return SipSyscall6(BASALT_SYS_MMIO_MAP_BAR, device_cap, bar_index, target_vaddr, 0, 0, 0, out_vaddr, &ignored);
}

static inline basalt_status_t basalt_mmio_map_ecam_config(
    basalt_handle_t device_cap,
    uint64_t target_vaddr,
    uint64_t *out_vaddr) {
    return basalt_mmio_map_bar(device_cap, BASALT_BAR_ECAM_CONFIG, target_vaddr, out_vaddr);
}

static inline basalt_status_t basalt_irq_bind_event(
    basalt_handle_t device_cap,
    uint64_t vector_index,
    basalt_handle_t *out_irq_event) {
    uint64_t ignored = 0;
    return SipSyscall6(BASALT_SYS_IRQ_BIND_EVENT, device_cap, vector_index, 0, 0, 0, 0, out_irq_event, &ignored);
}

#ifdef __cplusplus
}
#endif

#endif
