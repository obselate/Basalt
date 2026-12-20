.text

.p2align 4
ChkTaskAPayloadStart:
    mov x19, x0
    movz x20, #0x0000
    movk x20, #0x0050, lsl #16
    movk x20, #0x0080, lsl #32
    movz x23, #0x0000
    movk x23, #0xFFFF, lsl #16
    movk x23, #0x7FFF, lsl #32

    mov x8, #0
    mov x0, #4096
    mov x1, xzr
    blr x23
    cbnz x0, .Lchk_a_ud2
    mov x21, x1

    mov x8, #1
    mov x0, xzr
    mov x1, x21
    movz x2, #0x0000
    movk x2, #0x0010, lsl #16
    movk x2, #0x0080, lsl #32
    mov x3, xzr
    mov x4, #4096
    mov x5, #6
    blr x23
    cmn x0, #4
    b.ne .Lchk_a_ud2

    mov x8, #0
    mov x0, #4096
    mov x1, xzr
    svc #0
    cmn x0, #6
    b.ne .Lchk_a_ud2

    mov x8, #1
    mov x0, xzr
    mov x1, x21
    movz x2, #0x0000
    movk x2, #0x0010, lsl #16
    movk x2, #0x0080, lsl #32
    mov x3, xzr
    mov x4, #4096
    mov x5, #3
    blr x23
    cbnz x0, .Lchk_a_ud2

    movz x0, #0x0000
    movk x0, #0x0010, lsl #16
    movk x0, #0x0080, lsl #32
    movz x1, #0xBEEF
    movk x1, #0xCAFE, lsl #16
    movk x1, #0x1702, lsl #32
    movk x1, #0xBA5A, lsl #48
    str x1, [x0]

    mov x8, #2
    mov x0, x21
    mov x1, #41
    blr x23
    cbnz x0, .Lchk_a_ud2
    mov x22, x1

    mov x8, #2
    mov x0, x21
    mov x1, #9
    blr x23
    cbnz x0, .Lchk_a_ud2
    mov x24, x1

    mov x8, #2
    mov x0, x24
    mov x1, #3
    blr x23
    cmn x0, #3
    b.ne .Lchk_a_ud2

    mov x8, #6
    mov x0, x19
    mov x1, x22
    blr x23
    cbnz x0, .Lchk_a_ud2

    mov x0, #1
    str x0, [x20, #0x08]
    dmb sy
.Lchk_a_wait:
    yield
    ldr x0, [x20, #0x10]
    cbz x0, .Lchk_a_wait

    mov x8, #3
    mov x0, x21
    mov x1, xzr
    blr x23
    cbnz x0, .Lchk_a_ud2

    mov x8, #1
    mov x0, xzr
    mov x1, x24
    movz x2, #0x0000
    movk x2, #0x0030, lsl #16
    movk x2, #0x0080, lsl #32
    mov x3, xzr
    mov x4, #4096
    mov x5, #1
    blr x23
    cmn x0, #2
    b.ne .Lchk_a_ud2

    mov x0, #1
    str x0, [x20, #0x18]
    dmb sy
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    blr x23
.Lchk_a_ud2:
    udf #0
ChkTaskAPayloadEnd:

.p2align 4
ChkTaskBWritePayloadStart:
    movz x0, #0x0000
    movk x0, #0x0020, lsl #16
    movk x0, #0x0080, lsl #32
    ldr x1, [x0]
    movz x2, #0xBEEF
    movk x2, #0xCAFE, lsl #16
    movk x2, #0x1702, lsl #32
    movk x2, #0xBA5A, lsl #48
    cmp x1, x2
    b.ne .Lchk_bw_ud2
    mov x3, #1
    str x3, [x0]
.Lchk_bw_ud2:
    udf #0
ChkTaskBWritePayloadEnd:

.p2align 4
ChkTaskBRevokePayloadStart:
    movz x19, #0x0000
    movk x19, #0x0050, lsl #16
    movk x19, #0x0080, lsl #32
    movz x20, #0x0000
    movk x20, #0x0020, lsl #16
    movk x20, #0x0080, lsl #32
    ldr x0, [x20]
    movz x1, #0xBEEF
    movk x1, #0xCAFE, lsl #16
    movk x1, #0x1702, lsl #32
    movk x1, #0xBA5A, lsl #48
    cmp x0, x1
    b.ne .Lchk_br_ud2
    mov x2, #1
    str x2, [x19, #0x20]
    dmb sy
.Lchk_br_wait:
    yield
    ldr x0, [x19, #0x28]
    cbz x0, .Lchk_br_wait
ChkTaskBRevokeFaultInstr:
    ldr x0, [x20]
.Lchk_br_ud2:
    udf #0
ChkTaskBRevokePayloadEnd:

.p2align 4
ChkPeTestCodeStart:
    mov x19, x0
    movz x23, #0x0000
    movk x23, #0xFFFF, lsl #16
    movk x23, #0x7FFF, lsl #32

    movz x0, #0x2000
    movk x0, #0x4000, lsl #16
    movk x0, #0x0001, lsl #32
    ldr x1, [x0]
    movz x2, #0x3332
    movk x2, #0x5045, lsl #16
    movk x2, #0x5354, lsl #32
    movk x2, #0x5445, lsl #48
    cmp x1, x2
    b.ne .Lchk_pe_ud2

    add x1, x1, #1
    movz x0, #0x3000
    movk x0, #0x4000, lsl #16
    movk x0, #0x0001, lsl #32
    str x1, [x0]

    movz x0, #0x4000
    movk x0, #0x4000, lsl #16
    movk x0, #0x0001, lsl #32
    ldr x1, [x0]
    cbnz x1, .Lchk_pe_ud2

    movz x0, #0x7788
    movk x0, #0x5566, lsl #16
    movk x0, #0x3344, lsl #32
    movk x0, #0x1122, lsl #48
    fmov d3, x0
    mov x8, #8
    mov x0, xzr
    blr x23
    fmov x1, d3
    movz x0, #0x7788
    movk x0, #0x5566, lsl #16
    movk x0, #0x3344, lsl #32
    movk x0, #0x1122, lsl #48
    cmp x1, x0
    b.ne .Lchk_pe_ud2

    movz x0, #0x3008
    movk x0, #0x4000, lsl #16
    movk x0, #0x0001, lsl #32
    mov x1, #1
    str x1, [x0]
    dmb sy

    cmp x19, #1
    b.eq .Lchk_pe_null
    cmp x19, #2
    b.eq .Lchk_pe_guard

    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    blr x23
.Lchk_pe_null:
    mov x0, xzr
    ldr x0, [x0]
    udf #0
.Lchk_pe_guard:
    mov x0, sp
    sub x0, x0, #0x4000
    sub x0, x0, #8
    ldr x0, [x0]
    udf #0
.Lchk_pe_ud2:
    udf #0
ChkPeTestCodeEnd:

.p2align 4
ChkSmpAvx2CodeStart:
    sub sp, sp, #0xA0
    mov x19, x0
    movz x20, #0x0000
    movk x20, #0x0200, lsl #16
    movk x20, #0x0080, lsl #32
    movz x23, #0x0000
    movk x23, #0xFFFF, lsl #16
    movk x23, #0x7FFF, lsl #32

    and x0, x19, #0xFF
    movz x1, #0x0101
    movk x1, #0x0101, lsl #16
    movk x1, #0x0101, lsl #32
    movk x1, #0x0101, lsl #48
    mul x0, x0, x1
    movz x1, #0x7080
    movk x1, #0x5060, lsl #16
    movk x1, #0x3040, lsl #32
    movk x1, #0x1020, lsl #48
    add x21, x0, x1

    mov x24, x21
    movz x1, #0xACE0
    movk x1, #0x2468, lsl #16
    movk x1, #0x9BDF, lsl #32
    movk x1, #0x1357, lsl #48
    eor x25, x21, x1
    movz x1, #0x4444
    movk x1, #0x3333, lsl #16
    movk x1, #0x2222, lsl #32
    movk x1, #0x1111, lsl #48
    add x26, x21, x1
    movz x1, #0x3210
    movk x1, #0x7654, lsl #16
    movk x1, #0xBA98, lsl #32
    movk x1, #0xFEDC, lsl #48
    eor x27, x21, x1

    stp x24, x25, [sp, #0x00]
    stp x26, x27, [sp, #0x10]
    mov x1, #0x101
    mov x2, #0x203
    stp x1, x2, [sp, #0x20]
    mov x1, #0x405
    mov x2, #0x807
    stp x1, x2, [sp, #0x30]

    movz x1, #0xA5A5
    movk x1, #0xA5A5, lsl #16
    movk x1, #0xA5A5, lsl #32
    movk x1, #0xA5A5, lsl #48
    eor x2, x21, x1
    movz x1, #0x5A5A
    movk x1, #0x5A5A, lsl #16
    movk x1, #0x5A5A, lsl #32
    movk x1, #0x5A5A, lsl #48
    eor x3, x21, x1
    stp x2, x3, [sp, #0x40]

    movz x1, #0x3333
    movk x1, #0x3333, lsl #16
    movk x1, #0x3333, lsl #32
    movk x1, #0x3333, lsl #48
    add x2, x21, x1
    movz x1, #0x7777
    movk x1, #0x7777, lsl #16
    movk x1, #0x7777, lsl #32
    movk x1, #0x7777, lsl #48
    eor x3, x21, x1
    stp x2, x3, [sp, #0x50]

    ldp q0, q1, [sp, #0x00]
    ldp q4, q5, [sp, #0x20]
    ldp q7, q6, [sp, #0x40]

    mov x22, xzr
.Lchk_avx_chunk:
    mov x2, #4096
.Lchk_avx_inner:
    add v0.2d, v0.2d, v4.2d
    add v1.2d, v1.2d, v5.2d
    add x24, x24, #0x101
    add x25, x25, #0x203
    add x26, x26, #0x405
    add x27, x27, #0x807
    subs x2, x2, #1
    b.ne .Lchk_avx_inner

    stp q0, q1, [sp, #0x60]
    stp q7, q6, [sp, #0x80]

    ldp x3, x4, [sp, #0x60]
    cmp x3, x24
    b.ne .Lchk_avx_fail
    cmp x4, x25
    b.ne .Lchk_avx_fail
    ldp x3, x4, [sp, #0x70]
    cmp x3, x26
    b.ne .Lchk_avx_fail
    cmp x4, x27
    b.ne .Lchk_avx_fail

    ldp x3, x4, [sp, #0x40]
    ldp x5, x6, [sp, #0x80]
    cmp x3, x5
    b.ne .Lchk_avx_fail
    cmp x4, x6
    b.ne .Lchk_avx_fail
    ldp x3, x4, [sp, #0x50]
    ldp x5, x6, [sp, #0x90]
    cmp x3, x5
    b.ne .Lchk_avx_fail
    cmp x4, x6
    b.ne .Lchk_avx_fail

    add x22, x22, #1
    tst w19, #0x80000000
    b.ne .Lchk_avx_sole
    cmp x22, #16
    b.lo .Lchk_avx_chunk
    ldr w3, [x20, #0]
    cbz w3, .Lchk_avx_chunk
    and w4, w19, #0x1F
    add x5, x20, #64
    mov w6, #1
    strb w6, [x5, x4]
    add x5, x20, #4
.Lchk_avx_inc:
    ldaxr w6, [x5]
    add w6, w6, #1
    stlxr w7, w6, [x5]
    cbnz w7, .Lchk_avx_inc
    add sp, sp, #0xA0
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    blr x23
.Lchk_avx_sole:
    cmp x22, #64
    b.lo .Lchk_avx_chunk
    mov w3, #1
    str w3, [x20, #8]
    dmb sy
    add sp, sp, #0xA0
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    blr x23
.Lchk_avx_fail:
    udf #0
ChkSmpAvx2CodeEnd:

.p2align 4
ChkSmpTlbCodeStart:
    mov x19, x0
    movz x20, #0x0000
    movk x20, #0x0060, lsl #16
    movk x20, #0x0080, lsl #32
    movz x21, #0x0000
    movk x21, #0x0200, lsl #16
    movk x21, #0x0080, lsl #32
    movz x23, #0x0000
    movk x23, #0xFFFF, lsl #16
    movk x23, #0x7FFF, lsl #32

    ldr x0, [x20]
    movz x1, #0xBEEF
    movk x1, #0xCAFE, lsl #16
    movk x1, #0x173A, lsl #32
    movk x1, #0xBA5A, lsl #48
    cmp x0, x1
    b.ne .Lchk_tlb_fail

.Lchk_tlb_inc0:
    ldaxr w2, [x21]
    add w2, w2, #1
    stlxr w3, w2, [x21]
    cbnz w3, .Lchk_tlb_inc0

.Lchk_tlb_wait:
    yield
    ldr w0, [x21, #4]
    cbz w0, .Lchk_tlb_wait

    cbz x19, .Lchk_tlb_fault
    add x4, x21, #8
.Lchk_tlb_inc8:
    ldaxr w2, [x4]
    add w2, w2, #1
    stlxr w3, w2, [x4]
    cbnz w3, .Lchk_tlb_inc8

    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    blr x23
.Lchk_tlb_fault:
    yield
    ldr w0, [x21, #12]
    cbz w0, .Lchk_tlb_fault
    ldr x0, [x20]
.Lchk_tlb_fail:
    udf #0
ChkSmpTlbCodeEnd:

.macro CHK_Q_LANE qreg, off
    str \qreg, [sp, #0x100]
    ldp x2, x3, [sp, #0x100]
    ldp x4, x5, [sp, #\off]
    cmp x2, x4
    b.ne .Lchk_vtl_fail
    cmp x3, x5
    b.ne .Lchk_vtl_fail
.endm

.p2align 4
ChkVectorTlsCodeStart:
    sub sp, sp, #0x120
    mov x19, x0
    movz x20, #0x0000
    movk x20, #0x0200, lsl #16
    movk x20, #0x0080, lsl #32
    movz x23, #0x0000
    movk x23, #0xFFFF, lsl #16
    movk x23, #0x7FFF, lsl #32

    lsl x1, x19, #20
    movz x21, #0x1234
    movk x21, #0x1000, lsl #32
    orr x21, x21, x1

    movz x1, #0x0101
    movk x1, #0x0101, lsl #16
    movk x1, #0x0101, lsl #32
    movk x1, #0x0101, lsl #48
    mul x2, x19, x1
    movz x1, #0x9876
    movk x1, #0xFEDC, lsl #16
    movk x1, #0x1234, lsl #32
    movk x1, #0xA55A, lsl #48
    eor x2, x2, x1
    movz x3, #0x7C15
    movk x3, #0x7F4A, lsl #16
    movk x3, #0x79B9, lsl #32
    movk x3, #0x9E37, lsl #48

    mov x4, xzr
.Lchk_vtl_fill:
    str x2, [sp, x4, lsl #3]
    add x2, x2, x3
    add x4, x4, #1
    cmp x4, #32
    b.lo .Lchk_vtl_fill

    ldp q0, q1, [sp, #0x00]
    ldp q2, q3, [sp, #0x20]
    ldp q4, q5, [sp, #0x40]
    ldp q6, q7, [sp, #0x60]
    ldp q8, q9, [sp, #0x80]
    ldp q10, q11, [sp, #0xA0]
    ldp q12, q13, [sp, #0xC0]
    ldp q14, q15, [sp, #0xE0]

    msr tpidr_el0, x21
    mov x22, #24
.Lchk_vtl_loop:
    mov x8, #15
    blr x23
    mov x1, #8192
.Lchk_vtl_spin:
    yield
    subs x1, x1, #1
    b.ne .Lchk_vtl_spin
    mov x8, #8
    mov x0, xzr
    blr x23
    mrs x1, tpidr_el0
    cmp x1, x21
    b.ne .Lchk_vtl_fail

    CHK_Q_LANE q0,  0x00
    CHK_Q_LANE q1,  0x10
    CHK_Q_LANE q2,  0x20
    CHK_Q_LANE q3,  0x30
    CHK_Q_LANE q4,  0x40
    CHK_Q_LANE q5,  0x50
    CHK_Q_LANE q6,  0x60
    CHK_Q_LANE q7,  0x70
    CHK_Q_LANE q8,  0x80
    CHK_Q_LANE q9,  0x90
    CHK_Q_LANE q10, 0xA0
    CHK_Q_LANE q11, 0xB0
    CHK_Q_LANE q12, 0xC0
    CHK_Q_LANE q13, 0xD0
    CHK_Q_LANE q14, 0xE0
    CHK_Q_LANE q15, 0xF0

    subs x22, x22, #1
    b.ne .Lchk_vtl_loop

.Lchk_vtl_inc:
    ldaxr w2, [x20]
    add w2, w2, #1
    stlxr w3, w2, [x20]
    cbnz w3, .Lchk_vtl_inc

    add sp, sp, #0x120
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    blr x23
.Lchk_vtl_fail:
    add x4, x20, #4
.Lchk_vtl_finc:
    ldaxr w2, [x4]
    add w2, w2, #1
    stlxr w3, w2, [x4]
    cbnz w3, .Lchk_vtl_finc
    udf #0
ChkVectorTlsCodeEnd:

.p2align 4
ChkPicoAdvCodeStart:
    mov x19, x0
    movz x20, #0x0000
    movk x20, #0x0200, lsl #16
    movk x20, #0x0080, lsl #32
    movz x23, #0x0000
    movk x23, #0xFFFF, lsl #16
    movk x23, #0x7FFF, lsl #32

    cmp x19, #1
    b.eq .Lchk_adv_bad_rsp
    cmp x19, #2
    b.eq .Lchk_adv_bad_rip
    cmp x19, #3
    b.eq .Lchk_adv_nonpico_reg
    cmp x19, #4
    b.eq .Lchk_adv_revoked_tf
    udf #0
.Lchk_adv_bad_rsp:
    mov x21, sp
    movz x0, #0x0000
    movk x0, #0xCAFE, lsl #16
    movk x0, #0xBEEF, lsl #32
    movk x0, #0xDEAD, lsl #48
    mov sp, x0
    mov x8, #999
    mov x0, xzr
    svc #0
    mov sp, x21
    cmn x0, #6
    b.ne .Lchk_adv_fail
    mov x0, #1
    str x0, [x20]
    b .Lchk_adv_exit
.Lchk_adv_bad_rip:
    movz x0, #0x0000
    movk x0, #0xCAFE, lsl #16
    movk x0, #0xBEEF, lsl #32
    movk x0, #0xDEAD, lsl #48
    br x0
.Lchk_adv_nonpico_reg:
    mov x8, #11
    adr x0, .Lchk_adv_exit
    mov x1, x20
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    blr x23
    cmn x0, #3
    b.ne .Lchk_adv_fail
    mov x0, #1
    str x0, [x20]
    b .Lchk_adv_exit
.Lchk_adv_revoked_tf:
    mov x8, #11
    adr x0, .Lchk_adv_exit
    movz x1, #0x0000
    movk x1, #0x0030, lsl #16
    movk x1, #0x0080, lsl #32
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    blr x23
    cbnz x0, .Lchk_adv_fail
    mov x0, #1
    str x0, [x20, #0x08]
    dmb sy
.Lchk_adv_wait_revoke:
    yield
    ldr x0, [x20, #0x10]
    cbz x0, .Lchk_adv_wait_revoke
    mov x8, #42
    svc #0
    cmn x0, #7
    b.ne .Lchk_adv_fail
    mov x0, #1
    str x0, [x20]
    b .Lchk_adv_exit
.Lchk_adv_fail:
    movz x0, #0x0004
    movk x0, #0xDEAD, lsl #16
    str x0, [x20]
.Lchk_adv_exit:
    dmb sy
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    blr x23
    udf #0
ChkPicoAdvCodeEnd:

.p2align 4
ChkIommuAccessCodeStart:
    mov x19, x0
    movz x20, #0x0000
    movk x20, #0x0200, lsl #16
    movk x20, #0x0080, lsl #32
    movz x23, #0x0000
    movk x23, #0xFFFF, lsl #16
    movk x23, #0x7FFF, lsl #32

    cmp x19, #1
    b.eq .Lchk_iommu_req
    mov x1, #0xFFFF
    cmp x19, x1
    b.hi .Lchk_msix_write
    b .Lchk_iommu_exit
.Lchk_iommu_req:
    ldr x21, [x20, #0x00]
    ldr x22, [x20, #0x08]
    mov x8, #12
    mov x0, x21
    mov x1, x22
    movz x2, #0x1000, lsl #16
    mov x3, #3
    blr x23
    str x0, [x20, #0x10]
    mov x8, #13
    mov x0, x21
    mov x1, xzr
    movz x2, #0x0000
    movk x2, #0x0220, lsl #16
    movk x2, #0x0080, lsl #32
    blr x23
    str x0, [x20, #0x18]
    mov x8, #14
    mov x0, x21
    mov x1, xzr
    blr x23
    str x0, [x20, #0x20]
    mov x0, #1
    str x0, [x20, #0x28]
    b .Lchk_iommu_exit
.Lchk_msix_write:
    mov x8, #6
    mov x0, x19
    mov x1, xzr
    blr x23
    cbnz x0, .Lchk_iommu_exit
    mov x21, x1
    mov x8, #13
    mov x0, x21
    mov x1, xzr
    movz x2, #0x0000
    movk x2, #0x0500, lsl #16
    movk x2, #0x0080, lsl #32
    blr x23
    cbnz x0, .Lchk_iommu_exit
    movz x2, #0x0000
    movk x2, #0x0500, lsl #16
    movk x2, #0x0080, lsl #32
    ldr w0, [x2]
    str w0, [x20, #0x08]
    dmb sy
    ldr x1, [x20, #0x00]
    movz w2, #0xFEE0, lsl #16
    str w2, [x1]
    udf #0
.Lchk_iommu_exit:
    dmb sy
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    blr x23
    udf #0
ChkIommuAccessCodeEnd:

.global ChkGetTaskAPayloadStart
ChkGetTaskAPayloadStart:
    adr x0, ChkTaskAPayloadStart
    ret

.global ChkGetTaskAPayloadEnd
ChkGetTaskAPayloadEnd:
    adr x0, ChkTaskAPayloadEnd
    ret

.global ChkGetTaskBWritePayloadStart
ChkGetTaskBWritePayloadStart:
    adr x0, ChkTaskBWritePayloadStart
    ret

.global ChkGetTaskBWritePayloadEnd
ChkGetTaskBWritePayloadEnd:
    adr x0, ChkTaskBWritePayloadEnd
    ret

.global ChkGetTaskBRevokePayloadStart
ChkGetTaskBRevokePayloadStart:
    adr x0, ChkTaskBRevokePayloadStart
    ret

.global ChkGetTaskBRevokePayloadEnd
ChkGetTaskBRevokePayloadEnd:
    adr x0, ChkTaskBRevokePayloadEnd
    ret

.global ChkGetTaskBRevokeFaultOffset
ChkGetTaskBRevokeFaultOffset:
    adr x0, ChkTaskBRevokeFaultInstr
    adr x1, ChkTaskBRevokePayloadStart
    sub x0, x0, x1
    ret

.global ChkGetPeTestCodeStart
ChkGetPeTestCodeStart:
    adr x0, ChkPeTestCodeStart
    ret

.global ChkGetPeTestCodeEnd
ChkGetPeTestCodeEnd:
    adr x0, ChkPeTestCodeEnd
    ret

.global ChkGetSmpAvx2CodeStart
ChkGetSmpAvx2CodeStart:
    adr x0, ChkSmpAvx2CodeStart
    ret

.global ChkGetSmpAvx2CodeEnd
ChkGetSmpAvx2CodeEnd:
    adr x0, ChkSmpAvx2CodeEnd
    ret

.global ChkGetSmpTlbCodeStart
ChkGetSmpTlbCodeStart:
    adr x0, ChkSmpTlbCodeStart
    ret

.global ChkGetSmpTlbCodeEnd
ChkGetSmpTlbCodeEnd:
    adr x0, ChkSmpTlbCodeEnd
    ret

.global ChkGetVectorTlsCodeStart
ChkGetVectorTlsCodeStart:
    adr x0, ChkVectorTlsCodeStart
    ret

.global ChkGetVectorTlsCodeEnd
ChkGetVectorTlsCodeEnd:
    adr x0, ChkVectorTlsCodeEnd
    ret

.global ChkGetPicoAdvCodeStart
ChkGetPicoAdvCodeStart:
    adr x0, ChkPicoAdvCodeStart
    ret

.global ChkGetPicoAdvCodeEnd
ChkGetPicoAdvCodeEnd:
    adr x0, ChkPicoAdvCodeEnd
    ret

.global ChkGetIommuAccessCodeStart
ChkGetIommuAccessCodeStart:
    adr x0, ChkIommuAccessCodeStart
    ret

.global ChkGetIommuAccessCodeEnd
ChkGetIommuAccessCodeEnd:
    adr x0, ChkIommuAccessCodeEnd
    ret

.global ChkCpuSupportsX86V3
ChkCpuSupportsX86V3:
    mov x0, xzr
    ret

.global ChkGetTargetArchId
ChkGetTargetArchId:
    movz x0, #0xAA64
    ret

.extern QuotaCheckWorkerEntry

.global ChkQuotaWorkerStub
ChkQuotaWorkerStub:
    mov x29, xzr
    bl QuotaCheckWorkerEntry
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    movz x16, #0x0000
    movk x16, #0xFFFF, lsl #16
    movk x16, #0x7FFF, lsl #32
    blr x16
.Lchk_quota_worker_trap:
    udf #0

.global ChkGetQuotaWorkerStubAddr
ChkGetQuotaWorkerStubAddr:
    adr x0, ChkQuotaWorkerStub
    ret

.p2align 4
ChkSleepRevokeCodeStart:
    mov x19, x0
    movz x20, #0x0000
    movk x20, #0x0060, lsl #16
    movk x20, #0x0080, lsl #32
    movz x21, #0x0000
    movk x21, #0x0200, lsl #16
    movk x21, #0x0080, lsl #32
    movz x23, #0x0000
    movk x23, #0xFFFF, lsl #16
    movk x23, #0x7FFF, lsl #32

    ldr x0, [x20]
    movz x1, #0xBEEF
    movk x1, #0xCAFE, lsl #16
    movk x1, #0x173A, lsl #32
    movk x1, #0xBA5A, lsl #48
    cmp x0, x1
    b.ne .Lchk_sleep_rev_fail

    mov w2, #1
    stlr w2, [x21]

    mov x8, #9
    mov x0, xzr
    mov x1, x19
    mov x2, #1
    mov x3, xzr
    mov x4, #-1
    blr x23
    cbnz x0, .Lchk_sleep_rev_fail

    ldr x0, [x20]
.Lchk_sleep_rev_fail:
    udf #0
ChkSleepRevokeCodeEnd:

.global ChkGetSleepRevokeCodeStart
ChkGetSleepRevokeCodeStart:
    adr x0, ChkSleepRevokeCodeStart
    ret

.global ChkGetSleepRevokeCodeEnd
ChkGetSleepRevokeCodeEnd:
    adr x0, ChkSleepRevokeCodeEnd
    ret

.p2align 4
ChkAdvTrapCodeStart:
    mov x19, x0
    movz x20, #0x0000
    movk x20, #0x0200, lsl #16
    movk x20, #0x0080, lsl #32
    movz x23, #0x0000
    movk x23, #0xFFFF, lsl #16
    movk x23, #0x7FFF, lsl #32

    cmp x19, #1
    b.eq .Lchk_a64_adv_rflags
    cmp x19, #2
    b.eq .Lchk_a64_adv_brk
    cmp x19, #3
    b.eq .Lchk_a64_adv_bad_sp
    cmp x19, #4
    b.eq .Lchk_a64_adv_kernel_sp_pf
    cmp x19, #5
    b.eq .Lchk_a64_adv_kernel_read
    cmp x19, #6
    b.eq .Lchk_a64_adv_priv_sysreg
    cmp x19, #7
    b.eq .Lchk_a64_adv_exec_nx
    cmp x19, #8
    b.eq .Lchk_a64_adv_kernel_write
    cmp x19, #9
    b.eq .Lchk_a64_adv_udf
    udf #0
.Lchk_a64_adv_rflags:
    mov x8, #8
    mov x0, xzr
    blr x23
    mov x8, #0
    mov x0, #4096
    mov x1, xzr
    svc #0
    cmn x0, #6
    b.ne .Lchk_a64_adv_fail
    mov x0, #1
    str x0, [x20]
    dmb sy
    b .Lchk_a64_adv_exit
.Lchk_a64_adv_brk:
    brk #0
    udf #0
.Lchk_a64_adv_bad_sp:
    movz x0, #0x0000
    movk x0, #0x8000, lsl #32
    mov sp, x0
    mov x8, #8
    mov x0, xzr
    blr x23
    ldr x1, [sp]
    udf #0
.Lchk_a64_adv_kernel_sp_pf:
    movz x0, #0x0000
    movk x0, #0x8000, lsl #32
    movk x0, #0xFFFF, lsl #48
    mov sp, x0
    mov x1, xzr
    str x0, [x1]
    udf #0
.Lchk_a64_adv_kernel_read:
    movz x0, #0x1000
    movk x0, #0x8000, lsl #32
    movk x0, #0xFFFF, lsl #48
    ldr x1, [x0]
    udf #0
.Lchk_a64_adv_priv_sysreg:
    mrs x0, sctlr_el1
    udf #0
.Lchk_a64_adv_exec_nx:
    br x20
.Lchk_a64_adv_kernel_write:
    movz x0, #0x1000
    movk x0, #0x8000, lsl #32
    movk x0, #0xFFFF, lsl #48
    str x19, [x0]
    udf #0
.Lchk_a64_adv_udf:
    udf #0
.Lchk_a64_adv_fail:
    movz x0, #0x0101
    movk x0, #0xDEAD, lsl #16
    str x0, [x20]
    dmb sy
.Lchk_a64_adv_exit:
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    blr x23
    udf #0
ChkAdvTrapCodeEnd:

.p2align 4
ChkAdvHandoffCodeStart:
    movz x21, #0x0000
    movk x21, #0x0200, lsl #16
    movk x21, #0x0080, lsl #32
    movz x23, #0x0000
    movk x23, #0xFFFF, lsl #16
    movk x23, #0x7FFF, lsl #32
    cbnz x0, .Lchk_a64_ho_is_b
    ldr x19, [x21, #0x20]
    movz x20, #0x5566
    movk x20, #0x3344, lsl #16
    movk x20, #0x1122, lsl #32
    movk x20, #0xAA55, lsl #48
    fmov d0, x20
    fmov d1, x20
    fmov d2, x20
    fmov d3, x20
    mov x22, #96
.Lchk_a64_ho_a_loop:
    mov x8, #5
    mov x0, x19
    blr x23
    fmov x9, d0
    cmp x9, x20
    b.ne .Lchk_a64_ho_leak
    fmov x9, d1
    cmp x9, x20
    b.ne .Lchk_a64_ho_leak
    mov x8, #9
    mov x0, xzr
    mov x1, x19
    mov x2, #1
    mov x3, xzr
    mov x4, #-1
    blr x23
    fmov x9, d0
    cmp x9, x20
    b.ne .Lchk_a64_ho_leak
    fmov x9, d2
    cmp x9, x20
    b.ne .Lchk_a64_ho_leak
    fmov x9, d3
    cmp x9, x20
    b.ne .Lchk_a64_ho_leak
    subs x22, x22, #1
    b.ne .Lchk_a64_ho_a_loop
    add x10, x21, #8
.Lchk_a64_ho_a_inc:
    ldaxr x11, [x10]
    add x11, x11, #1
    stlxr w12, x11, [x10]
    cbnz w12, .Lchk_a64_ho_a_inc
.Lchk_a64_ho_spin_kill:
    mov x8, #5
    mov x0, x19
    blr x23
    mov x8, #8
    mov x0, xzr
    blr x23
    b .Lchk_a64_ho_spin_kill
.Lchk_a64_ho_is_b:
    ldr x19, [x21, #0x28]
    movz x20, #0xBBCC
    movk x20, #0x99AA, lsl #16
    movk x20, #0x7788, lsl #32
    movk x20, #0xBB66, lsl #48
    fmov d0, x20
    fmov d1, x20
    fmov d2, x20
    fmov d3, x20
    mov x22, #96
.Lchk_a64_ho_b_loop:
    mov x8, #9
    mov x0, xzr
    mov x1, x19
    mov x2, #1
    mov x3, xzr
    mov x4, #-1
    blr x23
    fmov x9, d0
    cmp x9, x20
    b.ne .Lchk_a64_ho_leak
    fmov x9, d1
    cmp x9, x20
    b.ne .Lchk_a64_ho_leak
    mov x8, #5
    mov x0, x19
    blr x23
    fmov x9, d0
    cmp x9, x20
    b.ne .Lchk_a64_ho_leak
    fmov x9, d2
    cmp x9, x20
    b.ne .Lchk_a64_ho_leak
    fmov x9, d3
    cmp x9, x20
    b.ne .Lchk_a64_ho_leak
    subs x22, x22, #1
    b.ne .Lchk_a64_ho_b_loop
    mov x8, #9
    mov x0, xzr
    mov x1, x19
    mov x2, #1
    mov x3, xzr
    mov x4, #-1
    blr x23
    add x10, x21, #8
.Lchk_a64_ho_b_inc:
    ldaxr x11, [x10]
    add x11, x11, #1
    stlxr w12, x11, [x10]
    cbnz w12, .Lchk_a64_ho_b_inc
    b .Lchk_a64_ho_done
.Lchk_a64_ho_leak:
    movz x0, #0x0303
    movk x0, #0xDEAD, lsl #16
    str x0, [x21, #0x18]
    dmb sy
.Lchk_a64_ho_done:
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    blr x23
    udf #0
ChkAdvHandoffCodeEnd:

.extern AdvRing0WorkerEntry

.global ChkAdvWorkerStub
ChkAdvWorkerStub:
    mov x29, xzr
    bl AdvRing0WorkerEntry
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    movz x16, #0x0000
    movk x16, #0xFFFF, lsl #16
    movk x16, #0x7FFF, lsl #32
    blr x16
    udf #0

.global ChkGetAdvTrapCodeStart
ChkGetAdvTrapCodeStart:
    adr x0, ChkAdvTrapCodeStart
    ret

.global ChkGetAdvTrapCodeEnd
ChkGetAdvTrapCodeEnd:
    adr x0, ChkAdvTrapCodeEnd
    ret

.global ChkGetAdvHandoffCodeStart
ChkGetAdvHandoffCodeStart:
    adr x0, ChkAdvHandoffCodeStart
    ret

.global ChkGetAdvHandoffCodeEnd
ChkGetAdvHandoffCodeEnd:
    adr x0, ChkAdvHandoffCodeEnd
    ret

.global ChkGetAdvWorkerStubAddr
ChkGetAdvWorkerStubAddr:
    adr x0, ChkAdvWorkerStub
    ret
