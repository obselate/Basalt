.text

.global AbiClientPicoTrapStub
AbiClientPicoTrapStub:
    mov x9, x0
    ldr x0, [x9, #0x00]
    movz x1, #0x7788
    movk x1, #0x5566, lsl #16
    movk x1, #0x3344, lsl #32
    movk x1, #0x1122, lsl #48
    eor x0, x0, x1
    str wzr, [x9, #0x98]
    ldr x10, [x9, #0x80]
    mov sp, x10
    ldr x11, [x9, #0x78]
    br x11

.global AbiClientGetPicoTrapStubAddr
AbiClientGetPicoTrapStubAddr:
    adr x0, AbiClientPicoTrapStub
    ret

.global AbiClientRunPicoBounce
AbiClientRunPicoBounce:
    sub sp, sp, #0x60
    stp x29, x30, [sp, #0x00]
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    stp x27, x28, [sp, #0x50]
    mov x8, x0
    svc #0
    ldp x27, x28, [sp, #0x50]
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp, #0x00]
    add sp, sp, #0x60
    ret

.global AbiClientWorkerStub
AbiClientWorkerStub:
    mov x19, x0
    mov x8, #5
    mov x0, x19
    movz x16, #0x0000
    movk x16, #0xFFFF, lsl #16
    movk x16, #0x7FFF, lsl #32
    blr x16
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    movz x16, #0x0000
    movk x16, #0xFFFF, lsl #16
    movk x16, #0x7FFF, lsl #32
    blr x16
.Labi_worker_trap:
    udf #0

.global AbiClientGetWorkerStubAddr
AbiClientGetWorkerStubAddr:
    adr x0, AbiClientWorkerStub
    ret

.global AbiClientCheckSyscallRegs
AbiClientCheckSyscallRegs:
    sub sp, sp, #0x90
    stp x29, x30, [sp, #0x00]
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    stp x27, x28, [sp, #0x50]
    stp x4, x5, [sp, #0x60]

    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr

    movz x19, #0xDD44
    movk x19, #0xCC33, lsl #16
    movk x19, #0xBB22, lsl #32
    movk x19, #0xAA11, lsl #48

    movz x20, #0xFF66
    movk x20, #0xEE55, lsl #16
    movk x20, #0xDD44, lsl #32
    movk x20, #0xCC33, lsl #48

    movz x21, #0x0077
    movk x21, #0xFF66, lsl #16
    movk x21, #0xEE55, lsl #32
    movk x21, #0xDD44, lsl #48

    movz x22, #0x1188
    movk x22, #0x0077, lsl #16
    movk x22, #0xFF66, lsl #32
    movk x22, #0xEE55, lsl #48

    movz x23, #0x2299
    movk x23, #0x1188, lsl #16
    movk x23, #0x0077, lsl #32
    movk x23, #0xFF66, lsl #48

    movz x24, #0x33AA
    movk x24, #0x2299, lsl #16
    movk x24, #0x1188, lsl #32
    movk x24, #0x0077, lsl #48

    movz x16, #0x0000
    movk x16, #0xFFFF, lsl #16
    movk x16, #0x7FFF, lsl #32
    blr x16

    stp x0, x1, [sp, #0x70]
    mov x25, xzr

    orr x26, x3, x4
    orr x26, x26, x5
    orr x26, x26, x6
    orr x26, x26, x7
    orr x26, x26, x8
    orr x26, x26, x9
    orr x26, x26, x10
    orr x26, x26, x11
    orr x26, x26, x12
    orr x26, x26, x13
    orr x26, x26, x14
    orr x26, x26, x15
    orr x26, x26, x16
    orr x26, x26, x17
    cbz x26, .Lac_vol_ok
    orr x25, x25, #1
.Lac_vol_ok:
    movz x26, #0xDD44
    movk x26, #0xCC33, lsl #16
    movk x26, #0xBB22, lsl #32
    movk x26, #0xAA11, lsl #48
    cmp x19, x26
    b.eq .Lac_x19_ok
    orr x25, x25, #16
.Lac_x19_ok:
    movz x26, #0xFF66
    movk x26, #0xEE55, lsl #16
    movk x26, #0xDD44, lsl #32
    movk x26, #0xCC33, lsl #48
    cmp x20, x26
    b.eq .Lac_x20_ok
    orr x25, x25, #64
.Lac_x20_ok:
    movz x26, #0x0077
    movk x26, #0xFF66, lsl #16
    movk x26, #0xEE55, lsl #32
    movk x26, #0xDD44, lsl #48
    cmp x21, x26
    b.eq .Lac_x21_ok
    orr x25, x25, #128
.Lac_x21_ok:
    movz x26, #0x1188
    movk x26, #0x0077, lsl #16
    movk x26, #0xFF66, lsl #32
    movk x26, #0xEE55, lsl #48
    cmp x22, x26
    b.eq .Lac_x22_ok
    orr x25, x25, #256
.Lac_x22_ok:
    movz x26, #0x2299
    movk x26, #0x1188, lsl #16
    movk x26, #0x0077, lsl #32
    movk x26, #0xFF66, lsl #48
    cmp x23, x26
    b.eq .Lac_x23_ok
    orr x25, x25, #512
.Lac_x23_ok:
    movz x26, #0x33AA
    movk x26, #0x2299, lsl #16
    movk x26, #0x1188, lsl #32
    movk x26, #0x0077, lsl #48
    cmp x24, x26
    b.eq .Lac_x24_ok
    orr x25, x25, #1024
.Lac_x24_ok:
    ldp x4, x5, [sp, #0x60]
    ldp x0, x1, [sp, #0x70]
    cbz x4, .Lac_skip_out0
    str x1, [x4]
.Lac_skip_out0:
    cbz x5, .Lac_skip_leak
    str x25, [x5]
.Lac_skip_leak:
    ldp x27, x28, [sp, #0x50]
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp, #0x00]
    add sp, sp, #0x90
    ret
