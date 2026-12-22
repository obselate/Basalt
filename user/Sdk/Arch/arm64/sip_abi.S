.section .modules$A,"dr"
.p2align 3
.global __modules_a
__modules_a:
    .quad 0

.section .modules$Z,"dr"
.p2align 3
.global __modules_z
__modules_z:
    .quad 0

.section .bss,"bw"
.p2align 3
.Lsip_boot_ep:
    .quad 0

.text

.extern SipMain
.extern SipRuntimeInitialize
.extern SipCidResolve

.global SipStart
SipStart:
    mov x19, x0
    mov x20, x1
    adrp x2, .Lsip_boot_ep
    str x0, [x2, :lo12:.Lsip_boot_ep]
    mov x29, xzr
    adrp x0, __modules_a
    add x0, x0, :lo12:__modules_a
    adrp x1, __modules_z
    add x1, x1, :lo12:__modules_z
    bl SipRuntimeInitialize
    mov x0, x19
    mov x1, x20
    bl SipMain
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    movz x16, #0x0000
    movk x16, #0xFFFF, lsl #16
    movk x16, #0x7FFF, lsl #32
    blr x16
.Lsip_trap:
    udf #0

.global SipGetBootstrapEndpoint
SipGetBootstrapEndpoint:
    adrp x0, .Lsip_boot_ep
    ldr x0, [x0, :lo12:.Lsip_boot_ep]
    ret

.global SipSetStdioAddress
SipSetStdioAddress:
    ret

.global SipSyscall6
SipSyscall6:
    sub sp, sp, #0x20
    stp x29, x30, [sp, #0x00]
    stp x19, x20, [sp, #0x10]
    mov x19, x7
    ldr x20, [sp, #0x20]
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    movz x16, #0x0000
    movk x16, #0xFFFF, lsl #16
    movk x16, #0x7FFF, lsl #32
    blr x16
    cbz x19, .Lsip_skip_out0
    str x1, [x19]
.Lsip_skip_out0:
    cbz x20, .Lsip_skip_out1
    str x2, [x20]
.Lsip_skip_out1:
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp, #0x00]
    add sp, sp, #0x20
    ret

.global SipFastRingSignal
SipFastRingSignal:
    stp x29, x30, [sp, #-0x10]!
    mov x8, #5
    movz x16, #0x0000
    movk x16, #0xFFFF, lsl #16
    movk x16, #0x7FFF, lsl #32
    blr x16
    ldp x29, x30, [sp], #0x10
    ret

.global SipFastChannelPoll
SipFastChannelPoll:
    stp x29, x30, [sp, #-0x10]!
    mov x8, #9
    mov x1, x0
    mov x0, xzr
    mov x2, #1
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    movz x16, #0x0000
    movk x16, #0xFFFF, lsl #16
    movk x16, #0x7FFF, lsl #32
    blr x16
    ldp x29, x30, [sp], #0x10
    ret

.global SipVolatileReadU64
SipVolatileReadU64:
    ldr x0, [x0]
    dmb sy
    ret

.global SipVolatileWriteU64
SipVolatileWriteU64:
    dmb sy
    str x1, [x0]
    dmb sy
    ret

.global SipVolatileReadU32
SipVolatileReadU32:
    ldr w0, [x0]
    dmb sy
    ret

.global SipVolatileWriteU32
SipVolatileWriteU32:
    dmb sy
    str w1, [x0]
    dmb sy
    ret

.global SipVolatileReadU16
SipVolatileReadU16:
    ldrh w0, [x0]
    dmb sy
    ret

.global SipVolatileWriteU16
SipVolatileWriteU16:
    dmb sy
    strh w1, [x0]
    dmb sy
    ret

.global SipVolatileReadU8
SipVolatileReadU8:
    ldrb w0, [x0]
    dmb sy
    ret

.global SipVolatileWriteU8
SipVolatileWriteU8:
    dmb sy
    strb w1, [x0]
    dmb sy
    ret

.global SipAtomicAddU64
SipAtomicAddU64:
1:
    ldaxr x2, [x0]
    add x3, x2, x1
    stlxr w4, x3, [x0]
    cbnz w4, 1b
    mov x0, x2
    ret

.global SipAtomicCmpXchgU32
SipAtomicCmpXchgU32:
1:
    ldaxr w3, [x0]
    cmp w3, w1
    b.ne 2f
    stlxr w4, w2, [x0]
    cbnz w4, 1b
    mov w0, w3
    ret
2:
    clrex
    mov w0, w3
    ret

.global SipMemCopy
SipMemCopy:
    cbz x2, 2f
1:
    ldrb w3, [x1], #1
    strb w3, [x0], #1
    subs x2, x2, #1
    b.ne 1b
2:
    ret

.global SipMemZero
SipMemZero:
    cbz x1, 2f
1:
    strb wzr, [x0], #1
    subs x1, x1, #1
    b.ne 1b
2:
    ret

.global SipMemSet
SipMemSet:
    cbz x2, 2f
1:
    strb w1, [x0], #1
    subs x2, x2, #1
    b.ne 1b
2:
    ret

.global SipFillU32
SipFillU32:
    cbz x2, 2f
1:
    str w1, [x0], #4
    subs x2, x2, #1
    b.ne 1b
2:
    ret

.global SipMemCompare
SipMemCompare:
    cbz x2, 3f
1:
    ldrb w3, [x0], #1
    ldrb w4, [x1], #1
    subs w5, w3, w4
    b.ne 2f
    subs x2, x2, #1
    b.ne 1b
3:
    mov x0, xzr
    ret
2:
    sxtw x0, w5
    ret

.global SipSpinPause
SipSpinPause:
    yield
    ret

.global SipMemoryFence
SipMemoryFence:
    dmb sy
    ret

.global SipRdtsc
SipRdtsc:
    isb
    mrs x0, cntpct_el0
    ret

.global SipTryCpuRandom64
SipTryCpuRandom64:
    tst x0, #2
    b.eq .Lsip_rng_none
    mov w3, #10
.Lsip_rndr_loop:
    .inst 0xD53B2402
    b.ne .Lsip_rng_ok
    yield
    subs w3, w3, #1
    b.ne .Lsip_rndr_loop
.Lsip_rng_none:
    mov w0, wzr
    ret
.Lsip_rng_ok:
    str x2, [x1]
    mov w0, #1
    ret

.arch armv8-a+crypto
.global SipAes128EncryptBlockHw
SipAes128EncryptBlockHw:
    tst x0, #0x100
    b.eq .Lsip_aes_none
    ldr q0, [x2]
    ldr q1, [x1, #0]
    aese v0.16b, v1.16b
    aesmc v0.16b, v0.16b
    ldr q1, [x1, #16]
    aese v0.16b, v1.16b
    aesmc v0.16b, v0.16b
    ldr q1, [x1, #32]
    aese v0.16b, v1.16b
    aesmc v0.16b, v0.16b
    ldr q1, [x1, #48]
    aese v0.16b, v1.16b
    aesmc v0.16b, v0.16b
    ldr q1, [x1, #64]
    aese v0.16b, v1.16b
    aesmc v0.16b, v0.16b
    ldr q1, [x1, #80]
    aese v0.16b, v1.16b
    aesmc v0.16b, v0.16b
    ldr q1, [x1, #96]
    aese v0.16b, v1.16b
    aesmc v0.16b, v0.16b
    ldr q1, [x1, #112]
    aese v0.16b, v1.16b
    aesmc v0.16b, v0.16b
    ldr q1, [x1, #128]
    aese v0.16b, v1.16b
    aesmc v0.16b, v0.16b
    ldr q1, [x1, #144]
    aese v0.16b, v1.16b
    ldr q1, [x1, #160]
    eor v0.16b, v0.16b, v1.16b
    str q0, [x3]
    eor v0.16b, v0.16b, v0.16b
    eor v1.16b, v1.16b, v1.16b
    mov w0, #1
    ret
.Lsip_aes_none:
    mov w0, wzr
    ret
.arch armv8-a

.global SipZeroVectorRegs
SipZeroVectorRegs:
    eor v0.16b, v0.16b, v0.16b
    eor v1.16b, v1.16b, v1.16b
    eor v2.16b, v2.16b, v2.16b
    eor v3.16b, v3.16b, v3.16b
    eor v4.16b, v4.16b, v4.16b
    eor v5.16b, v5.16b, v5.16b
    eor v6.16b, v6.16b, v6.16b
    eor v7.16b, v7.16b, v7.16b
    ret

.global RhpAssignRefArm64
.global RhpCheckedAssignRefArm64
RhpAssignRefArm64:
RhpCheckedAssignRefArm64:
    stlr x15, [x14]
    ret

.global RhpAssignRef
.global RhpCheckedAssignRef
RhpAssignRef:
RhpCheckedAssignRef:
    stlr x1, [x0]
    ret

.global RhpByRefAssignRefArm64
RhpByRefAssignRefArm64:
    ldr x15, [x13], #8
    stlr x15, [x14]
    add x14, x14, #8
    ret

.global RhpByRefAssignRef
RhpByRefAssignRef:
    ldr x2, [x1], #8
    stlr x2, [x0]
    add x0, x0, #8
    ret

.global RhpCheckedLockCmpXchg
RhpCheckedLockCmpXchg:
1:
    ldaxr x3, [x0]
    cmp x3, x2
    b.ne 2f
    stlxr w4, x1, [x0]
    cbnz w4, 1b
    mov x0, x3
    ret
2:
    clrex
    mov x0, x3
    ret

.global RhpCheckedXchg
RhpCheckedXchg:
1:
    ldaxr x2, [x0]
    stlxr w3, x1, [x0]
    cbnz w3, 1b
    mov x0, x2
    ret

.global __chkstk
__chkstk:
    lsl x16, x15, #4
    mov x17, sp
1:
    cmp x16, #0x1000
    b.ls 2f
    sub x17, x17, #0x1000
    ldr xzr, [x17]
    sub x16, x16, #0x1000
    b 1b
2:
    sub x17, x17, x16
    ldr xzr, [x17]
    ret

.global RhpInterfaceDispatch
.global RhpInterfaceDispatchGuarded
.global RhpInitialDynamicInterfaceDispatch
RhpInterfaceDispatch:
RhpInterfaceDispatchGuarded:
RhpInitialDynamicInterfaceDispatch:
    ldr x12, [x0]
    ldr x13, [x11]
    cmp x12, x13
    b.ne .Lcid_miss
    ldr x12, [x11, #8]
    br x12
.Lcid_miss:
    sub sp, sp, #0xE0
    stp x29, x30, [sp, #0x00]
    stp x0, x1, [sp, #0x10]
    stp x2, x3, [sp, #0x20]
    stp x4, x5, [sp, #0x30]
    stp x6, x7, [sp, #0x40]
    str x8, [sp, #0x50]
    stp q0, q1, [sp, #0x60]
    stp q2, q3, [sp, #0x80]
    stp q4, q5, [sp, #0xA0]
    stp q6, q7, [sp, #0xC0]
    mov x1, x11
    bl SipCidResolve
    mov x12, x0
    ldp q6, q7, [sp, #0xC0]
    ldp q4, q5, [sp, #0xA0]
    ldp q2, q3, [sp, #0x80]
    ldp q0, q1, [sp, #0x60]
    ldr x8, [sp, #0x50]
    ldp x6, x7, [sp, #0x40]
    ldp x4, x5, [sp, #0x30]
    ldp x2, x3, [sp, #0x20]
    ldp x0, x1, [sp, #0x10]
    ldp x29, x30, [sp, #0x00]
    add sp, sp, #0xE0
    cbz x12, .Lcid_fail
    br x12
.Lcid_fail:
    udf #0

.global RhpDispatchResolve
RhpDispatchResolve:
    b SipCidResolve

.global RhpPInvoke
.global RhpPInvokeReturn
.global RhpReversePInvoke
.global RhpReversePInvokeReturn
.global RhpGcPoll
RhpPInvoke:
RhpPInvokeReturn:
RhpReversePInvoke:
RhpReversePInvokeReturn:
RhpGcPoll:
    ret

.global RhpFallbackFailFast
RhpFallbackFailFast:
    udf #0

.section .rdata,"dr"
.p2align 2
.global _fltused
_fltused:
    .long 0

.p2align 2
.global RhpTrapThreads
RhpTrapThreads:
    .long 0

.p2align 3
.global __security_cookie
__security_cookie:
    .quad 0x2B992DDFA232
