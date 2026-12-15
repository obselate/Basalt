.text

.p2align 4
.global SupSelfTestChildStart
SupSelfTestChildStart:
    mov x19, x0
    movz x22, #0x0000
    movk x22, #0xFFFF, lsl #16
    movk x22, #0x7FFF, lsl #32

    mov x8, #9
    mov x0, xzr
    mov x1, x19
    mov x2, #1
    mov x3, xzr
    mov x4, #-1
    mov x5, xzr
    blr x22
    cbnz x0, .Lsup_child_fail

    mov x8, #6
    mov x0, x19
    mov x1, xzr
    blr x22
    cbnz x0, .Lsup_child_fail
    mov x20, x1

    mov x8, #1
    mov x0, xzr
    mov x1, x20
    movz x2, #0x0000
    movk x2, #0x0400, lsl #16
    movk x2, #0x0080, lsl #32
    mov x3, xzr
    mov x4, #4096
    mov x5, #3
    blr x22
    cbnz x0, .Lsup_child_fail

    movz x21, #0x0000
    movk x21, #0x0400, lsl #16
    movk x21, #0x0080, lsl #32
    ldr x0, [x21]
    movz x1, #0x0001
    movk x1, #0x1700, lsl #32
    movk x1, #0xBA5A, lsl #48
    eor x0, x0, x1
    str x0, [x21, #8]
    dmb sy

    mov x8, #5
    mov x0, x19
    blr x22
    cbnz x0, .Lsup_child_fail

    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    blr x22
.Lsup_child_fail:
    udf #0
.global SupSelfTestChildEnd
SupSelfTestChildEnd:

.global SupGetSelfTestChildStart
SupGetSelfTestChildStart:
    adr x0, SupSelfTestChildStart
    ret

.global SupGetSelfTestChildEnd
SupGetSelfTestChildEnd:
    adr x0, SupSelfTestChildEnd
    ret
