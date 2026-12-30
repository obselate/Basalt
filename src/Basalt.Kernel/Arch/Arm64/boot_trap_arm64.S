.text
.p2align 4

.extern BasaltSyscallFastDispatch
.extern BasaltSyscallDispatch
.extern BasaltArm64SyncHandler
.extern BasaltArm64IrqHandler
.extern __ImageBase

.globl AsmReadTtbr0
.globl AsmWriteTtbr0
.globl AsmTlbiPage
.globl AsmTlbiAllIs
.globl AsmTlbiAsidLocal
.globl AsmTlbiAsidIs
.globl AsmSyncInstructionCachePage
.globl AsmCleanInvalidateCacheLine
.globl AsmDropToEl1AndActivatePaging
.globl AsmLoadVbarEl1
.globl AsmReadTpidrEl1
.globl AsmWriteTpidrEl1
.globl AsmReadTpidrEl0
.globl AsmWriteTpidrEl0
.globl AsmReadTpidrRoEl0
.globl AsmWriteTpidrRoEl0
.globl AsmReadIdAa64Mmfr0
.globl AsmReadIdAa64Mmfr1
.globl AsmReadIdAa64Pfr0
.globl AsmReadIdAa64Isar0
.globl AsmTryRndr64
.globl AsmReadMpidr
.globl AsmReadCntpct
.globl AsmReadCntfrq
.globl AsmWriteCntpTimer
.globl AsmInitGicV3CpuInterface
.globl AsmReadIccIar1
.globl AsmWriteIccEoir1
.globl AsmWriteIccSgi1r
.globl AsmPsciCall
.globl AsmGetApEntryPhys
.globl AsmGetApHandoffBlock
.globl AsmSaveFpSimd
.globl AsmRestoreFpSimd
.globl AsmReadSp
.globl AsmGetCurrentPc
.globl AsmGetImageBase
.globl AsmGetCapTrampolineStart
.globl AsmGetCapTrampolineEnd
.globl AsmJumpToHigherHalf
.globl AsmDispatchThread
.globl AsmReturnToCpuScheduler
.globl AsmSaveAndDisableIrqs
.globl AsmRestoreIrqs
.globl AsmEnableIrqs
.globl AsmEnableIrqsAndHaltOnce
.globl AsmHaltLoop
.globl AsmSpinPause
.globl AsmTzcnt64
.globl AsmZeroPage4K
.globl AsmAtomicFetchAddU32
.globl AsmAtomicFetchAddU64
.globl AsmAtomicCompareExchangeU32
.globl AsmAtomicOrU64
.globl AsmAtomicAndU64
.globl AsmVolatileReadU8
.globl AsmVolatileReadU16
.globl AsmVolatileReadU32
.globl AsmVolatileReadU64
.globl AsmVolatileWriteU8
.globl AsmVolatileWriteU16
.globl AsmVolatileWriteU32
.globl AsmVolatileWriteU64
.globl RhpFallbackFailFast
.globl RhpGcPoll
.globl RhpPInvoke
.globl RhpPInvokeReturn
.globl RhpReversePInvoke
.globl RhpReversePInvokeReturn
.globl RhpTrapThreads
.globl __security_cookie

.macro SAVE_FPSIMD_AT base_reg
    stp q0, q1, [\base_reg, #0x000]
    stp q2, q3, [\base_reg, #0x020]
    stp q4, q5, [\base_reg, #0x040]
    stp q6, q7, [\base_reg, #0x060]
    stp q8, q9, [\base_reg, #0x080]
    stp q10, q11, [\base_reg, #0x0A0]
    stp q12, q13, [\base_reg, #0x0C0]
    stp q14, q15, [\base_reg, #0x0E0]
    stp q16, q17, [\base_reg, #0x100]
    stp q18, q19, [\base_reg, #0x120]
    stp q20, q21, [\base_reg, #0x140]
    stp q22, q23, [\base_reg, #0x160]
    stp q24, q25, [\base_reg, #0x180]
    stp q26, q27, [\base_reg, #0x1A0]
    stp q28, q29, [\base_reg, #0x1C0]
    stp q30, q31, [\base_reg, #0x1E0]
    mrs x9, fpcr
    mrs x10, fpsr
    str x9, [\base_reg, #0x200]
    str x10, [\base_reg, #0x208]
.endm

.macro RESTORE_FPSIMD_AT base_reg
    ldr x9, [\base_reg, #0x200]
    ldr x10, [\base_reg, #0x208]
    msr fpcr, x9
    msr fpsr, x10
    ldp q0, q1, [\base_reg, #0x000]
    ldp q2, q3, [\base_reg, #0x020]
    ldp q4, q5, [\base_reg, #0x040]
    ldp q6, q7, [\base_reg, #0x060]
    ldp q8, q9, [\base_reg, #0x080]
    ldp q10, q11, [\base_reg, #0x0A0]
    ldp q12, q13, [\base_reg, #0x0C0]
    ldp q14, q15, [\base_reg, #0x0E0]
    ldp q16, q17, [\base_reg, #0x100]
    ldp q18, q19, [\base_reg, #0x120]
    ldp q20, q21, [\base_reg, #0x140]
    ldp q22, q23, [\base_reg, #0x160]
    ldp q24, q25, [\base_reg, #0x180]
    ldp q26, q27, [\base_reg, #0x1A0]
    ldp q28, q29, [\base_reg, #0x1C0]
    ldp q30, q31, [\base_reg, #0x1E0]
.endm

.p2align 11
Arm64VectorTable:
.balign 0x80
VecEl1tSync:
    b CommonEl1SyncEntry
.balign 0x80
VecEl1tIrq:
    b CommonEl1IrqEntry
.balign 0x80
VecEl1tFiq:
    b CommonEl1IrqEntry
.balign 0x80
VecEl1tSerror:
    b CommonEl1SyncEntry
.balign 0x80
VecEl1hSync:
    b CommonEl1SyncEntry
.balign 0x80
VecEl1hIrq:
    b CommonEl1IrqEntry
.balign 0x80
VecEl1hFiq:
    b CommonEl1IrqEntry
.balign 0x80
VecEl1hSerror:
    b CommonEl1SyncEntry
.balign 0x80
VecEl0_64Sync:
    b CommonEl0SyncEntry
.balign 0x80
VecEl0_64Irq:
    b CommonEl0IrqEntry
.balign 0x80
VecEl0_64Fiq:
    b CommonEl0IrqEntry
.balign 0x80
VecEl0_64Serror:
    b CommonEl0SyncFaultEntry
.balign 0x80
VecEl0_32Sync:
    b CommonEl0SyncFaultEntry
.balign 0x80
VecEl0_32Irq:
    b CommonEl0IrqEntry
.balign 0x80
VecEl0_32Fiq:
    b CommonEl0IrqEntry
.balign 0x80
VecEl0_32Serror:
    b CommonEl0SyncFaultEntry
.balign 0x80

CommonEl0SyncEntry:
    sub sp, sp, #0x20
    stp x9, x10, [sp, #0x00]
    mrs x9, esr_el1
    lsr x10, x9, #26
    cmp x10, #0x15
    b.ne CommonEl0SyncNotSvc
    ldp x9, x10, [sp, #0x00]
    add sp, sp, #0x20

    mrs x9, tpidr_el1
    ldr x10, [x9, #0x10]
    sub x10, x10, #0x100
    mov sp, x10

    str x8, [sp, #0x00]
    stp x0, x1, [sp, #0x08]
    stp x2, x3, [sp, #0x18]
    stp x4, x5, [sp, #0x28]
    mrs x11, elr_el1
    mrs x12, spsr_el1
    mrs x13, sp_el0
    stp x11, x12, [sp, #0x38]
    str x13, [sp, #0x48]
    stp x19, x29, [sp, #0x50]
    stp x20, x21, [sp, #0x60]
    stp x22, x23, [sp, #0x70]
    str xzr, [sp, #0x80]
    stp xzr, xzr, [sp, #0x88]
    str x30, [sp, #0x98]
    stp x18, x24, [sp, #0xA0]
    stp x25, x26, [sp, #0xB0]
    stp x27, x28, [sp, #0xC0]
    stp xzr, xzr, [sp, #0xD0]

    mov x0, sp
    mov x1, x9
    bl BasaltSyscallFastDispatch
    cbnz w0, SyscallReturnToEl0

    mov x19, sp
    sub sp, sp, #0x210
    mov x20, sp
    SAVE_FPSIMD_AT x20
    str x20, [x19, #0xD0]
    movz x9, #0x0001
    movk x9, #0x4D44, lsl #16
    movk x9, #0xF951, lsl #32
    movk x9, #0x51A0, lsl #48
    str x9, [x19, #0xD8]

    mov x0, x19
    bl BasaltSyscallDispatch

    RESTORE_FPSIMD_AT x20
    mov sp, x19

SyscallReturnToEl0:
    msr daifset, #0xF
    ldp x11, x12, [sp, #0x38]
    ldr x13, [sp, #0x48]
    and x12, x12, #0xF0000000
    msr elr_el1, x11
    msr spsr_el1, x12
    msr sp_el0, x13

    ldp x19, x29, [sp, #0x50]
    ldp x20, x21, [sp, #0x60]
    ldp x22, x23, [sp, #0x70]
    ldr x30, [sp, #0x98]
    ldp x18, x24, [sp, #0xA0]
    ldp x25, x26, [sp, #0xB0]
    ldp x27, x28, [sp, #0xC0]

    ldr x0, [sp, #0x80]
    ldp x1, x2, [sp, #0x88]

    mrs x9, tpidr_el1
    ldr x10, [x9, #0x08]
    mov sp, x10

    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    mov x6, xzr
    mov x7, xzr
    mov x8, xzr
    mov x9, xzr
    mov x10, xzr
    mov x11, xzr
    mov x12, xzr
    mov x13, xzr
    mov x14, xzr
    mov x15, xzr
    mov x16, xzr
    mov x17, xzr
    eret

CommonEl0SyncNotSvc:
    ldp x9, x10, [sp, #0x00]
    add sp, sp, #0x20

CommonEl0SyncFaultEntry:
    sub sp, sp, #0x340
    stp x0, x1, [sp, #0x00]
    stp x2, x3, [sp, #0x10]
    stp x4, x5, [sp, #0x20]
    stp x6, x7, [sp, #0x30]
    stp x8, x9, [sp, #0x40]
    stp x10, x11, [sp, #0x50]
    stp x12, x13, [sp, #0x60]
    stp x14, x15, [sp, #0x70]
    stp x16, x17, [sp, #0x80]
    stp x18, x19, [sp, #0x90]
    stp x20, x21, [sp, #0xA0]
    stp x22, x23, [sp, #0xB0]
    stp x24, x25, [sp, #0xC0]
    stp x26, x27, [sp, #0xD0]
    stp x28, x29, [sp, #0xE0]
    mrs x9, sp_el0
    stp x30, x9, [sp, #0xF0]
    mrs x9, elr_el1
    mrs x10, spsr_el1
    stp x9, x10, [sp, #0x100]
    mrs x9, esr_el1
    mrs x10, far_el1
    stp x9, x10, [sp, #0x110]
    stp xzr, xzr, [sp, #0x120]

    add x1, sp, #0x130
    SAVE_FPSIMD_AT x1
    mov x0, sp
    bl BasaltArm64SyncHandler
    b CommonRestoreTrapAndEret

CommonEl1SyncEntry:
    sub sp, sp, #0x340
    stp x0, x1, [sp, #0x00]
    stp x2, x3, [sp, #0x10]
    stp x4, x5, [sp, #0x20]
    stp x6, x7, [sp, #0x30]
    stp x8, x9, [sp, #0x40]
    stp x10, x11, [sp, #0x50]
    stp x12, x13, [sp, #0x60]
    stp x14, x15, [sp, #0x70]
    stp x16, x17, [sp, #0x80]
    stp x18, x19, [sp, #0x90]
    stp x20, x21, [sp, #0xA0]
    stp x22, x23, [sp, #0xB0]
    stp x24, x25, [sp, #0xC0]
    stp x26, x27, [sp, #0xD0]
    stp x28, x29, [sp, #0xE0]
    add x9, sp, #0x340
    stp x30, x9, [sp, #0xF0]
    mrs x9, elr_el1
    mrs x10, spsr_el1
    stp x9, x10, [sp, #0x100]
    mrs x9, esr_el1
    mrs x10, far_el1
    stp x9, x10, [sp, #0x110]
    stp xzr, xzr, [sp, #0x120]

    add x1, sp, #0x130
    SAVE_FPSIMD_AT x1
    mov x0, sp
    bl BasaltArm64SyncHandler
    b CommonRestoreTrapAndEret

CommonEl0IrqEntry:
    sub sp, sp, #0x340
    stp x0, x1, [sp, #0x00]
    stp x2, x3, [sp, #0x10]
    stp x4, x5, [sp, #0x20]
    stp x6, x7, [sp, #0x30]
    stp x8, x9, [sp, #0x40]
    stp x10, x11, [sp, #0x50]
    stp x12, x13, [sp, #0x60]
    stp x14, x15, [sp, #0x70]
    stp x16, x17, [sp, #0x80]
    stp x18, x19, [sp, #0x90]
    stp x20, x21, [sp, #0xA0]
    stp x22, x23, [sp, #0xB0]
    stp x24, x25, [sp, #0xC0]
    stp x26, x27, [sp, #0xD0]
    stp x28, x29, [sp, #0xE0]
    mrs x9, sp_el0
    stp x30, x9, [sp, #0xF0]
    mrs x9, elr_el1
    mrs x10, spsr_el1
    stp x9, x10, [sp, #0x100]
    mrs x9, esr_el1
    mrs x10, far_el1
    stp x9, x10, [sp, #0x110]
    stp xzr, xzr, [sp, #0x120]

    add x1, sp, #0x130
    SAVE_FPSIMD_AT x1
    mov x0, sp
    bl BasaltArm64IrqHandler
    b CommonRestoreTrapAndEret

CommonEl1IrqEntry:
    sub sp, sp, #0x340
    stp x0, x1, [sp, #0x00]
    stp x2, x3, [sp, #0x10]
    stp x4, x5, [sp, #0x20]
    stp x6, x7, [sp, #0x30]
    stp x8, x9, [sp, #0x40]
    stp x10, x11, [sp, #0x50]
    stp x12, x13, [sp, #0x60]
    stp x14, x15, [sp, #0x70]
    stp x16, x17, [sp, #0x80]
    stp x18, x19, [sp, #0x90]
    stp x20, x21, [sp, #0xA0]
    stp x22, x23, [sp, #0xB0]
    stp x24, x25, [sp, #0xC0]
    stp x26, x27, [sp, #0xD0]
    stp x28, x29, [sp, #0xE0]
    mrs x9, sp_el0
    stp x30, x9, [sp, #0xF0]
    mrs x9, elr_el1
    mrs x10, spsr_el1
    stp x9, x10, [sp, #0x100]
    mrs x9, esr_el1
    mrs x10, far_el1
    stp x9, x10, [sp, #0x110]
    stp xzr, xzr, [sp, #0x120]

    add x1, sp, #0x130
    SAVE_FPSIMD_AT x1
    mov x0, sp
    bl BasaltArm64IrqHandler

CommonRestoreTrapAndEret:
    msr daifset, #0xF
    add x1, sp, #0x130
    RESTORE_FPSIMD_AT x1
    ldp x9, x10, [sp, #0x100]
    msr elr_el1, x9
    msr spsr_el1, x10
    ldp x30, x9, [sp, #0xF0]
    tst x10, #0xF
    b.ne 1f
    msr sp_el0, x9
1:
    ldp x28, x29, [sp, #0xE0]
    ldp x26, x27, [sp, #0xD0]
    ldp x24, x25, [sp, #0xC0]
    ldp x22, x23, [sp, #0xB0]
    ldp x20, x21, [sp, #0xA0]
    ldp x18, x19, [sp, #0x90]
    ldp x16, x17, [sp, #0x80]
    ldp x14, x15, [sp, #0x70]
    ldp x12, x13, [sp, #0x60]
    ldp x10, x11, [sp, #0x50]
    ldp x8, x9, [sp, #0x40]
    ldp x6, x7, [sp, #0x30]
    ldp x4, x5, [sp, #0x20]
    ldp x2, x3, [sp, #0x10]
    ldp x0, x1, [sp, #0x00]
    add sp, sp, #0x340
    eret

.p2align 4
AsmCapTrampolineStart:
    svc #0
    ret
    udf #0
AsmCapTrampolineEnd:

AsmGetCapTrampolineStart:
    adr x0, AsmCapTrampolineStart
    ret

AsmGetCapTrampolineEnd:
    adr x0, AsmCapTrampolineEnd
    ret

AsmReadTtbr0:
    mrs x0, ttbr0_el1
    ret

AsmWriteTtbr0:
    dsb ish
    msr ttbr0_el1, x0
    isb
    ret

AsmTlbiPage:
    lsr x0, x0, #12
    and x0, x0, #0x00000FFFFFFFFFFF
    dsb ishst
    tlbi vaae1is, x0
    dsb ish
    isb
    ret

AsmTlbiAllIs:
    dsb ishst
    tlbi vmalle1is
    dsb ish
    isb
    ret

AsmTlbiAsidLocal:
    dsb ishst
    tlbi aside1, x0
    dsb ish
    isb
    ret

AsmTlbiAsidIs:
    dsb ishst
    tlbi aside1is, x0
    dsb ish
    isb
    ret

AsmSyncInstructionCachePage:
    mrs x2, ctr_el0
    ubfx x2, x2, #16, #4
    mov x3, #4
    lsl x2, x3, x2
    add x1, x0, #0x1000
    neg x3, x2
    and x0, x0, x3
1:
    dc cvau, x0
    add x0, x0, x2
    cmp x0, x1
    b.lo 1b
    dsb ish
    ic ialluis
    dsb ish
    isb
    ret

AsmCleanInvalidateCacheLine:
    dc civac, x0
    dsb sy
    ret

AsmDropToEl1AndActivatePaging:
    mrs x9, CurrentEL
    lsr x9, x9, #2
    cmp x9, #2
    b.ne AtEl1DropDone

    mov x10, #1
    lsl x10, x10, #31
    msr hcr_el2, x10
    mov x10, #3
    msr cnthctl_el2, x10
    msr cntvoff_el2, xzr
    mov x10, #0x33FF
    msr cptr_el2, x10

    mrs x11, id_aa64pfr0_el1
    ubfx x11, x11, #24, #4
    cbz x11, SkipGicEl2
    mov x10, #0xF
    msr icc_sre_el2, x10
    isb
    msr ich_hcr_el2, xzr
SkipGicEl2:
    mov x10, sp
    msr sp_el1, x10
    mov x10, #0x3C5
    msr spsr_el2, x10
    adr x10, AtEl1DropDone
    msr elr_el2, x10
    eret

AtEl1DropDone:
    dsb sy
    mrs x9, sctlr_el1
    mov x10, #5
    tst x9, x10
    b.eq 9f
    bic x9, x9, #4
    msr sctlr_el1, x9
    isb
    dsb sy

    stp x19, x20, [sp, #-16]!
    mrs x10, clidr_el1
    ubfx x11, x10, #24, #3
    cbz x11, 8f
    mov x12, xzr
2:
    add x13, x12, x12, lsr #1
    lsr x13, x10, x13
    and x13, x13, #7
    cmp x13, #2
    b.lt 7f
    msr csselr_el1, x12
    isb
    mrs x13, ccsidr_el1
    and x14, x13, #7
    add x14, x14, #4
    ubfx x15, x13, #3, #10
    clz w16, w15
    ubfx x13, x13, #13, #15
3:
    mov x19, x15
4:
    lsl x20, x19, x16
    orr x20, x12, x20
    lsl x17, x13, x14
    orr x20, x20, x17
    dc cisw, x20
    subs x19, x19, #1
    b.ge 4b
    subs x13, x13, #1
    b.ge 3b
7:
    add x12, x12, #2
    cmp x12, x11, lsl #1
    b.lt 2b
8:
    msr csselr_el1, xzr
    dsb sy
    isb
    ldp x19, x20, [sp], #16

    mrs x9, sctlr_el1
    bic x9, x9, #1
    bic x9, x9, #0x1000
    msr sctlr_el1, x9
    dsb sy
    isb
9:

    mov x10, #3
    lsl x10, x10, #20
    msr cpacr_el1, x10
    mov x10, #3
    msr cntkctl_el1, x10
    isb

    msr mair_el1, x0
    msr tcr_el1, x1
    msr ttbr0_el1, x2
    msr ttbr1_el1, x2
    dsb ish
    tlbi vmalle1
    dsb ish
    isb
    msr sctlr_el1, x3
    isb
    ic iallu
    dsb ish
    isb
    tbnz x3, #23, 1f
    .inst 0xD500419F
    isb
1:
    ret

AsmLoadVbarEl1:
    adrp x0, Arm64VectorTable
    add x0, x0, :lo12:Arm64VectorTable
    msr vbar_el1, x0
    isb
    ret

AsmReadTpidrEl1:
    mrs x0, tpidr_el1
    ret

AsmWriteTpidrEl1:
    msr tpidr_el1, x0
    isb
    ret

AsmReadTpidrEl0:
    mrs x0, tpidr_el0
    ret

AsmWriteTpidrEl0:
    msr tpidr_el0, x0
    ret

AsmReadTpidrRoEl0:
    mrs x0, tpidrro_el0
    ret

AsmWriteTpidrRoEl0:
    msr tpidrro_el0, x0
    ret

AsmReadIdAa64Mmfr0:
    mrs x0, id_aa64mmfr0_el1
    ret

AsmReadIdAa64Mmfr1:
    mrs x0, id_aa64mmfr1_el1
    ret

AsmReadIdAa64Pfr0:
    mrs x0, id_aa64pfr0_el1
    ret

AsmReadIdAa64Isar0:
    mrs x0, id_aa64isar0_el1
    ret

AsmTryRndr64:
    mov w1, #10
1:
    .inst 0xD53B2402
    b.ne 2f
    yield
    subs w1, w1, #1
    b.ne 1b
    mov w0, wzr
    ret
2:
    str x2, [x0]
    mov w0, #1
    ret

AsmReadMpidr:
    mrs x0, mpidr_el1
    ret

AsmReadCntpct:
    isb
    mrs x0, cntpct_el0
    ret

AsmReadCntfrq:
    mrs x0, cntfrq_el0
    ret

AsmWriteCntpTimer:
    msr cntp_cval_el0, x0
    msr cntp_ctl_el0, x1
    isb
    ret

AsmInitGicV3CpuInterface:
    mrs x0, icc_sre_el1
    orr x0, x0, #1
    msr icc_sre_el1, x0
    isb
    mov x0, #0xFF
    msr icc_pmr_el1, x0
    msr icc_bpr1_el1, xzr
    mov x0, #1
    msr icc_igrpen1_el1, x0
    isb
    ret

AsmReadIccIar1:
    mrs x0, icc_iar1_el1
    dsb sy
    ret

AsmWriteIccEoir1:
    msr icc_eoir1_el1, x0
    isb
    ret

AsmWriteIccSgi1r:
    dsb ishst
    msr icc_sgi1r_el1, x0
    isb
    ret

AsmPsciCall:
    mov x9, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    cbnz w9, 1f
    smc #0
    ret
1:
    hvc #0
    ret

.p2align 4
AsmApEntry:
    msr daifset, #0xF
    mov x19, x0
    mrs x9, CurrentEL
    lsr x9, x9, #2
    cmp x9, #2
    b.ne ApAtEl1

    mov x10, #1
    lsl x10, x10, #31
    msr hcr_el2, x10
    mov x10, #3
    msr cnthctl_el2, x10
    msr cntvoff_el2, xzr
    mov x10, #0x33FF
    msr cptr_el2, x10
    mrs x11, id_aa64pfr0_el1
    ubfx x11, x11, #24, #4
    cbz x11, ApSkipGicEl2
    mov x10, #0xF
    msr icc_sre_el2, x10
    isb
    msr ich_hcr_el2, xzr
ApSkipGicEl2:
    mov x10, #0x3C5
    msr spsr_el2, x10
    adr x10, ApAtEl1
    msr elr_el2, x10
    eret

ApAtEl1:
    mov x10, #3
    lsl x10, x10, #20
    msr cpacr_el1, x10
    mov x10, #3
    msr cntkctl_el1, x10
    isb

    ldr x0, [x19, #0x00]
    ldr x1, [x19, #0x08]
    ldr x2, [x19, #0x10]
    ldr x3, [x19, #0x18]
    ldr x20, [x19, #0x20]
    ldr x21, [x19, #0x28]
    ldr x22, [x19, #0x30]

    msr mair_el1, x0
    msr tcr_el1, x1
    msr ttbr0_el1, x2
    msr ttbr1_el1, x2
    dsb ish
    tlbi vmalle1
    dsb ish
    isb
    msr sctlr_el1, x3
    isb
    ic iallu
    dsb ish
    isb
    tbnz x3, #23, 1f
    .inst 0xD500419F
    isb
1:

    mov sp, x21
    mov x0, x22
    br x20

AsmGetApEntryPhys:
    adrp x0, AsmApEntry
    add x0, x0, :lo12:AsmApEntry
    movz x1, #0x8000, lsl #32
    movk x1, #0xFFFF, lsl #48
    cmp x0, x1
    b.lo 1f
    sub x0, x0, x1
1:
    ret

AsmGetApHandoffBlock:
    adrp x0, ApHandoffBlockData
    add x0, x0, :lo12:ApHandoffBlockData
    ret

AsmSaveFpSimd:
    SAVE_FPSIMD_AT x0
    ret

AsmRestoreFpSimd:
    RESTORE_FPSIMD_AT x0
    ret

AsmReadSp:
    mov x0, sp
    ret

AsmGetCurrentPc:
    adr x0, .
    ret

AsmGetImageBase:
    adrp x0, __ImageBase
    add x0, x0, :lo12:__ImageBase
    ret

AsmJumpToHigherHalf:
    mov sp, x0
    mov x29, xzr
    br x1

AsmDispatchThread:
    msr daifset, #0xF
    sub sp, sp, #0x70
    stp x19, x20, [sp, #0x00]
    stp x21, x22, [sp, #0x10]
    stp x23, x24, [sp, #0x20]
    stp x25, x26, [sp, #0x30]
    stp x27, x28, [sp, #0x40]
    stp x29, x30, [sp, #0x50]
    str x18, [sp, #0x60]

    mrs x9, tpidr_el1
    mov x10, sp
    str x10, [x9, #0x30]

    dsb ish
    msr ttbr0_el1, x1
    isb

    ldr x10, [x9, #0x08]
    mov sp, x10

    mov x17, x0
    ldp x9, x10, [x17, #0x100]
    and x10, x10, #0xF0000000
    msr elr_el1, x9
    msr spsr_el1, x10
    ldr x9, [x17, #0xF8]
    msr sp_el0, x9

    ldp x28, x29, [x17, #0xE0]
    ldr x30, [x17, #0xF0]
    ldp x26, x27, [x17, #0xD0]
    ldp x24, x25, [x17, #0xC0]
    ldp x22, x23, [x17, #0xB0]
    ldp x20, x21, [x17, #0xA0]
    ldp x18, x19, [x17, #0x90]
    ldp x14, x15, [x17, #0x70]
    ldp x12, x13, [x17, #0x60]
    ldp x10, x11, [x17, #0x50]
    ldp x8, x9, [x17, #0x40]
    ldp x6, x7, [x17, #0x30]
    ldp x4, x5, [x17, #0x20]
    ldp x2, x3, [x17, #0x10]
    ldp x0, x1, [x17, #0x00]
    ldp x16, x17, [x17, #0x80]
    eret

AsmReturnToCpuScheduler:
    msr daifset, #0xF
    dsb ish
    msr ttbr0_el1, x1
    isb

    mrs x9, tpidr_el1
    ldr x10, [x9, #0x30]
    mov sp, x10

    ldr x18, [sp, #0x60]
    ldp x29, x30, [sp, #0x50]
    ldp x27, x28, [sp, #0x40]
    ldp x25, x26, [sp, #0x30]
    ldp x23, x24, [sp, #0x20]
    ldp x21, x22, [sp, #0x10]
    ldp x19, x20, [sp, #0x00]
    add sp, sp, #0x70
    ret

AsmSaveAndDisableIrqs:
    mrs x0, daif
    msr daifset, #0xF
    ret

AsmRestoreIrqs:
    msr daif, x0
    ret

AsmEnableIrqs:
    msr daifclr, #0x2
    ret

AsmEnableIrqsAndHaltOnce:
    dsb sy
    wfi
    msr daifclr, #0x2
    isb
    msr daifset, #0x2
    ret

AsmHaltLoop:
    msr daifset, #0xF
1:
    wfi
    b 1b

AsmSpinPause:
    yield
    ret

AsmTzcnt64:
    rbit x0, x0
    clz x0, x0
    ret

AsmZeroPage4K:
    add x1, x0, #0x1000
1:
    stp xzr, xzr, [x0], #16
    stp xzr, xzr, [x0], #16
    stp xzr, xzr, [x0], #16
    stp xzr, xzr, [x0], #16
    cmp x0, x1
    b.lo 1b
    ret

AsmAtomicFetchAddU32:
1:
    ldaxr w2, [x0]
    add w3, w2, w1
    stlxr w4, w3, [x0]
    cbnz w4, 1b
    mov w0, w2
    ret

AsmAtomicFetchAddU64:
1:
    ldaxr x2, [x0]
    add x3, x2, x1
    stlxr w4, x3, [x0]
    cbnz w4, 1b
    mov x0, x2
    ret

AsmAtomicCompareExchangeU32:
1:
    ldaxr w3, [x0]
    cmp w3, w2
    b.ne 2f
    stlxr w4, w1, [x0]
    cbnz w4, 1b
    mov w0, w3
    ret
2:
    clrex
    mov w0, w3
    ret

AsmAtomicOrU64:
1:
    ldaxr x2, [x0]
    orr x2, x2, x1
    stlxr w3, x2, [x0]
    cbnz w3, 1b
    ret

AsmAtomicAndU64:
1:
    ldaxr x2, [x0]
    and x2, x2, x1
    stlxr w3, x2, [x0]
    cbnz w3, 1b
    ret

AsmVolatileReadU8:
    ldrb w0, [x0]
    dmb sy
    ret

AsmVolatileReadU16:
    ldrh w0, [x0]
    dmb sy
    ret

AsmVolatileReadU32:
    ldr w0, [x0]
    dmb sy
    ret

AsmVolatileReadU64:
    ldr x0, [x0]
    dmb sy
    ret

AsmVolatileWriteU8:
    dmb sy
    strb w1, [x0]
    dmb sy
    ret

AsmVolatileWriteU16:
    dmb sy
    strh w1, [x0]
    dmb sy
    ret

AsmVolatileWriteU32:
    dmb sy
    str w1, [x0]
    dmb sy
    ret

AsmVolatileWriteU64:
    dmb sy
    str x1, [x0]
    dmb sy
    ret

RhpGcPoll:
RhpPInvoke:
RhpPInvokeReturn:
RhpReversePInvoke:
RhpReversePInvokeReturn:
    ret

RhpFallbackFailFast:
    msr daifset, #0xF
1:
    wfi
    b 1b

.data
.p2align 6
ApHandoffBlockData:
    .quad 0
    .quad 0
    .quad 0
    .quad 0
    .quad 0
    .quad 0
    .quad 0
    .quad 0

.p2align 3
RhpTrapThreads:
    .long 0
    .long 0
__security_cookie:
    .quad 0x00002B992DDFA232
