.intel_syntax noprefix
.text

.extern AbiFuzzSiblingEntry
.extern AbiFuzzWaitHelperEntry

.global AbiFuzzSiblingStub
AbiFuzzSiblingStub:
    mov rcx, rdi
    and rsp, -16
    sub rsp, 32
    call AbiFuzzSiblingEntry
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
.Laf_sib_trap:
    ud2

.global AbiFuzzGetSiblingStubAddr
AbiFuzzGetSiblingStubAddr:
    lea rax, [rip + AbiFuzzSiblingStub]
    ret

.global AbiFuzzWaitHelperStub
AbiFuzzWaitHelperStub:
    mov rcx, rdi
    and rsp, -16
    sub rsp, 32
    call AbiFuzzWaitHelperEntry
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
.Laf_wait_trap:
    ud2

.global AbiFuzzGetWaitHelperStubAddr
AbiFuzzGetWaitHelperStubAddr:
    lea rax, [rip + AbiFuzzWaitHelperStub]
    ret

.global AbiFuzzTriggerKnownFreezeFault
AbiFuzzTriggerKnownFreezeFault:
    mov rbx, 0xBA5A1706B0000001
    mov r12, 0xBA5A170612000002
    mov r13, 0xBA5A170613000003
    mov r14, 0xBA5A170614000004
    mov r15, 0xBA5A170615000005
.global AbiFuzzKnownFreezeFaultRip
AbiFuzzKnownFreezeFaultRip:
    mov rax, qword ptr [rcx]
    ret

.global AbiFuzzGetKnownFreezeFaultRip
AbiFuzzGetKnownFreezeFaultRip:
    lea rax, [rip + AbiFuzzKnownFreezeFaultRip]
    ret

.global AbiFuzzSacrificialChildStart
AbiFuzzSacrificialChildStart:
    xor eax, eax
    mov rdi, 4096
    xor esi, esi
    syscall
    mov rax, 0x0FE0
    mov rax, qword ptr [rax]
    ud2
.global AbiFuzzSacrificialChildEnd
AbiFuzzSacrificialChildEnd:

.global AbiFuzzGetSacrificialChildStart
AbiFuzzGetSacrificialChildStart:
    lea rax, [rip + AbiFuzzSacrificialChildStart]
    ret

.global AbiFuzzGetSacrificialChildEnd
AbiFuzzGetSacrificialChildEnd:
    lea rax, [rip + AbiFuzzSacrificialChildEnd]
    ret

.global AbiFuzzQuickExitThreadStub
AbiFuzzQuickExitThreadStub:
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
    ud2

.global AbiFuzzGetQuickExitThreadStubAddr
AbiFuzzGetQuickExitThreadStubAddr:
    lea rax, [rip + AbiFuzzQuickExitThreadStub]
    ret

.global AbiFuzzDummyPicoHandler
AbiFuzzDummyPicoHandler:
    ret

.global AbiFuzzGetDummyPicoHandlerAddr
AbiFuzzGetDummyPicoHandlerAddr:
    lea rax, [rip + AbiFuzzDummyPicoHandler]
    ret

.section .rdata,"dr"
.balign 8
.Ltorture_ymm_consts:
    .quad 0x1101110111011101
    .quad 0x2202220222022202
    .quad 0x3303330333033303
    .quad 0x4404440444044404
    .quad 0x5505550555055505
    .quad 0x6606660666066606
    .quad 0x7707770777077707
    .quad 0x8808880888088808
    .quad 0x9909990999099909
    .quad 0xAA0AAA0AAA0AAA0A
    .quad 0xBB0BBB0BBB0BBB0B
    .quad 0xCC0CCC0CCC0CCC0C
    .quad 0xDD0DDD0DDD0DDD0D
    .quad 0xEE0EEE0EEE0EEE0E
    .quad 0xFF0FFF0FFF0FFF0F
    .quad 0xA55AA55AA55AA55A

.text
.global SipTortureSyscall6
SipTortureSyscall6:
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 280

    movdqu xmmword ptr [rsp + 0], xmm6
    movdqu xmmword ptr [rsp + 16], xmm7
    movdqu xmmword ptr [rsp + 32], xmm8
    movdqu xmmword ptr [rsp + 48], xmm9
    movdqu xmmword ptr [rsp + 64], xmm10
    movdqu xmmword ptr [rsp + 80], xmm11
    movdqu xmmword ptr [rsp + 96], xmm12
    movdqu xmmword ptr [rsp + 112], xmm13
    movdqu xmmword ptr [rsp + 128], xmm14
    movdqu xmmword ptr [rsp + 144], xmm15

    mov qword ptr [rsp + 272], rcx
    mov qword ptr [rsp + 160], rdx
    mov qword ptr [rsp + 168], r8
    mov qword ptr [rsp + 224], r9
    mov rax, qword ptr [rsp + 408]
    mov qword ptr [rsp + 176], rax
    mov rax, qword ptr [rsp + 416]
    mov qword ptr [rsp + 184], rax
    mov rax, qword ptr [rsp + 424]
    mov qword ptr [rsp + 192], rax

    mov qword ptr [rsp + 264], 0
    xor eax, eax
    cpuid
    cmp eax, 7
    jb .Lt_load_sse2
    mov eax, 1
    xor ecx, ecx
    cpuid
    and ecx, 0x18000000
    cmp ecx, 0x18000000
    jne .Lt_load_sse2
    xor ecx, ecx
    xgetbv
    and eax, 6
    cmp eax, 6
    jne .Lt_load_sse2
    mov eax, 7
    xor ecx, ecx
    cpuid
    test ebx, 0x20
    jz .Lt_load_sse2
    mov qword ptr [rsp + 264], 1

    lea r11, [rip + .Ltorture_ymm_consts]
    vpbroadcastq ymm0, qword ptr [r11 + 0]
    vpbroadcastq ymm1, qword ptr [r11 + 8]
    vpbroadcastq ymm2, qword ptr [r11 + 16]
    vpbroadcastq ymm3, qword ptr [r11 + 24]
    vpbroadcastq ymm4, qword ptr [r11 + 32]
    vpbroadcastq ymm5, qword ptr [r11 + 40]
    vpbroadcastq ymm6, qword ptr [r11 + 48]
    vpbroadcastq ymm7, qword ptr [r11 + 56]
    vpbroadcastq ymm8, qword ptr [r11 + 64]
    vpbroadcastq ymm9, qword ptr [r11 + 72]
    vpbroadcastq ymm10, qword ptr [r11 + 80]
    vpbroadcastq ymm11, qword ptr [r11 + 88]
    vpbroadcastq ymm12, qword ptr [r11 + 96]
    vpbroadcastq ymm13, qword ptr [r11 + 104]
    vpbroadcastq ymm14, qword ptr [r11 + 112]
    vpbroadcastq ymm15, qword ptr [r11 + 120]
    jmp .Lt_vec_loaded

.Lt_load_sse2:
    lea r11, [rip + .Ltorture_ymm_consts]
    movq xmm0, qword ptr [r11 + 0]
    punpcklqdq xmm0, xmm0
    movq xmm1, qword ptr [r11 + 8]
    punpcklqdq xmm1, xmm1
    movq xmm2, qword ptr [r11 + 16]
    punpcklqdq xmm2, xmm2
    movq xmm3, qword ptr [r11 + 24]
    punpcklqdq xmm3, xmm3
    movq xmm4, qword ptr [r11 + 32]
    punpcklqdq xmm4, xmm4
    movq xmm5, qword ptr [r11 + 40]
    punpcklqdq xmm5, xmm5
    movq xmm6, qword ptr [r11 + 48]
    punpcklqdq xmm6, xmm6
    movq xmm7, qword ptr [r11 + 56]
    punpcklqdq xmm7, xmm7
    movq xmm8, qword ptr [r11 + 64]
    punpcklqdq xmm8, xmm8
    movq xmm9, qword ptr [r11 + 72]
    punpcklqdq xmm9, xmm9
    movq xmm10, qword ptr [r11 + 80]
    punpcklqdq xmm10, xmm10
    movq xmm11, qword ptr [r11 + 88]
    punpcklqdq xmm11, xmm11
    movq xmm12, qword ptr [r11 + 96]
    punpcklqdq xmm12, xmm12
    movq xmm13, qword ptr [r11 + 104]
    punpcklqdq xmm13, xmm13
    movq xmm14, qword ptr [r11 + 112]
    punpcklqdq xmm14, xmm14
    movq xmm15, qword ptr [r11 + 120]
    punpcklqdq xmm15, xmm15

.Lt_vec_loaded:
    mov rax, qword ptr [rsp + 272]
    mov rdi, qword ptr [rsp + 160]
    mov rsi, qword ptr [rsp + 168]
    mov rdx, qword ptr [rsp + 224]
    mov r10, qword ptr [rsp + 384]
    mov r8,  qword ptr [rsp + 392]
    mov r9,  qword ptr [rsp + 400]

    mov rbx, 0xC001B00111223344
    mov rbp, 0xC002B00222334455
    mov r12, 0xC003B00333445566
    mov r13, 0xC004B00444556677
    mov r14, 0xC005B00555667788
    mov r15, 0xC006B00666778899

    mov r11, 0x00007FFFFFFF0000
    call r11

    mov qword ptr [rsp + 200], rax
    mov qword ptr [rsp + 208], rdx
    mov qword ptr [rsp + 216], r8
    xor ecx, ecx

    test r9, r9
    jz .Lt_r9_ok
    or rcx, 0x1
.Lt_r9_ok:
    test r10, r10
    jz .Lt_r10_ok
    or rcx, 0x2
.Lt_r10_ok:
    cmp rdi, qword ptr [rsp + 160]
    je .Lt_rdi_ok
    or rcx, 0x4
.Lt_rdi_ok:
    cmp rsi, qword ptr [rsp + 168]
    je .Lt_rsi_ok
    or rcx, 0x8
.Lt_rsi_ok:
    mov rax, 0xC001B00111223344
    cmp rbx, rax
    je .Lt_rbx_ok
    or rcx, 0x10
.Lt_rbx_ok:
    mov rax, 0xC002B00222334455
    cmp rbp, rax
    je .Lt_rbp_ok
    or rcx, 0x20
.Lt_rbp_ok:
    mov rax, 0xC003B00333445566
    cmp r12, rax
    je .Lt_r12_ok
    or rcx, 0x40
.Lt_r12_ok:
    mov rax, 0xC004B00444556677
    cmp r13, rax
    je .Lt_r13_ok
    or rcx, 0x80
.Lt_r13_ok:
    mov rax, 0xC005B00555667788
    cmp r14, rax
    je .Lt_r14_ok
    or rcx, 0x100
.Lt_r14_ok:
    mov rax, 0xC006B00666778899
    cmp r15, rax
    je .Lt_r15_ok
    or rcx, 0x200
.Lt_r15_ok:

    lea r11, [rip + .Ltorture_ymm_consts]
    cmp qword ptr [rsp + 264], 0
    je .Lt_verify_sse2
    vmovdqu ymmword ptr [rsp + 232], ymm0
    mov rax, qword ptr [r11 + 0]
    cmp qword ptr [rsp + 232], rax
    jne .Lt_ymm0_bad
    cmp qword ptr [rsp + 240], rax
    jne .Lt_ymm0_bad
    cmp qword ptr [rsp + 248], rax
    jne .Lt_ymm0_bad
    cmp qword ptr [rsp + 256], rax
    je .Lt_ymm0_ok
.Lt_ymm0_bad:
    or rcx, 0x10000
.Lt_ymm0_ok:

    vpbroadcastq ymm0, qword ptr [r11 + 8]
    vpcmpeqq ymm0, ymm0, ymm1
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm1_ok
    or rcx, 0x20000
.Lt_ymm1_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 16]
    vpcmpeqq ymm0, ymm0, ymm2
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm2_ok
    or rcx, 0x40000
.Lt_ymm2_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 24]
    vpcmpeqq ymm0, ymm0, ymm3
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm3_ok
    or rcx, 0x80000
.Lt_ymm3_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 32]
    vpcmpeqq ymm0, ymm0, ymm4
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm4_ok
    or rcx, 0x100000
.Lt_ymm4_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 40]
    vpcmpeqq ymm0, ymm0, ymm5
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm5_ok
    or rcx, 0x200000
.Lt_ymm5_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 48]
    vpcmpeqq ymm0, ymm0, ymm6
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm6_ok
    or rcx, 0x400000
.Lt_ymm6_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 56]
    vpcmpeqq ymm0, ymm0, ymm7
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm7_ok
    or rcx, 0x800000
.Lt_ymm7_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 64]
    vpcmpeqq ymm0, ymm0, ymm8
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm8_ok
    or rcx, 0x1000000
.Lt_ymm8_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 72]
    vpcmpeqq ymm0, ymm0, ymm9
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm9_ok
    or rcx, 0x2000000
.Lt_ymm9_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 80]
    vpcmpeqq ymm0, ymm0, ymm10
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm10_ok
    or rcx, 0x4000000
.Lt_ymm10_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 88]
    vpcmpeqq ymm0, ymm0, ymm11
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm11_ok
    or rcx, 0x8000000
.Lt_ymm11_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 96]
    vpcmpeqq ymm0, ymm0, ymm12
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm12_ok
    or rcx, 0x10000000
.Lt_ymm12_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 104]
    vpcmpeqq ymm0, ymm0, ymm13
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm13_ok
    or rcx, 0x20000000
.Lt_ymm13_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 112]
    vpcmpeqq ymm0, ymm0, ymm14
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm14_ok
    or rcx, 0x40000000
.Lt_ymm14_ok:
    vpbroadcastq ymm0, qword ptr [r11 + 120]
    vpcmpeqq ymm0, ymm0, ymm15
    vpmovmskb eax, ymm0
    cmp eax, -1
    je .Lt_ymm15_ok
    bts rcx, 31
.Lt_ymm15_ok:
    vzeroupper
    jmp .Lt_vec_verify_done

.Lt_verify_sse2:
    movdqu xmmword ptr [rsp + 232], xmm0
    mov rax, qword ptr [r11 + 0]
    cmp qword ptr [rsp + 232], rax
    jne .Lt_xmm0_bad
    cmp qword ptr [rsp + 240], rax
    je .Lt_xmm0_ok
.Lt_xmm0_bad:
    or rcx, 0x10000
.Lt_xmm0_ok:
    movq xmm0, qword ptr [r11 + 8]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm1_ok
    or rcx, 0x20000
.Lt_xmm1_ok:
    movq xmm0, qword ptr [r11 + 16]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm2
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm2_ok
    or rcx, 0x40000
.Lt_xmm2_ok:
    movq xmm0, qword ptr [r11 + 24]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm3
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm3_ok
    or rcx, 0x80000
.Lt_xmm3_ok:
    movq xmm0, qword ptr [r11 + 32]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm4
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm4_ok
    or rcx, 0x100000
.Lt_xmm4_ok:
    movq xmm0, qword ptr [r11 + 40]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm5
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm5_ok
    or rcx, 0x200000
.Lt_xmm5_ok:
    movq xmm0, qword ptr [r11 + 48]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm6
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm6_ok
    or rcx, 0x400000
.Lt_xmm6_ok:
    movq xmm0, qword ptr [r11 + 56]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm7
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm7_ok
    or rcx, 0x800000
.Lt_xmm7_ok:
    movq xmm0, qword ptr [r11 + 64]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm8
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm8_ok
    or rcx, 0x1000000
.Lt_xmm8_ok:
    movq xmm0, qword ptr [r11 + 72]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm9
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm9_ok
    or rcx, 0x2000000
.Lt_xmm9_ok:
    movq xmm0, qword ptr [r11 + 80]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm10
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm10_ok
    or rcx, 0x4000000
.Lt_xmm10_ok:
    movq xmm0, qword ptr [r11 + 88]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm11
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm11_ok
    or rcx, 0x8000000
.Lt_xmm11_ok:
    movq xmm0, qword ptr [r11 + 96]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm12
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm12_ok
    or rcx, 0x10000000
.Lt_xmm12_ok:
    movq xmm0, qword ptr [r11 + 104]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm13
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm13_ok
    or rcx, 0x20000000
.Lt_xmm13_ok:
    movq xmm0, qword ptr [r11 + 112]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm14
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm14_ok
    or rcx, 0x40000000
.Lt_xmm14_ok:
    movq xmm0, qword ptr [r11 + 120]
    punpcklqdq xmm0, xmm0
    pcmpeqb xmm0, xmm15
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    je .Lt_xmm15_ok
    bts rcx, 31
.Lt_xmm15_ok:

.Lt_vec_verify_done:
    mov rbx, qword ptr [rsp + 176]
    test rbx, rbx
    jz .Lt_skip_out0
    mov rax, qword ptr [rsp + 208]
    mov qword ptr [rbx], rax
.Lt_skip_out0:
    mov rbx, qword ptr [rsp + 184]
    test rbx, rbx
    jz .Lt_skip_out1
    mov rax, qword ptr [rsp + 216]
    mov qword ptr [rbx], rax
.Lt_skip_out1:
    mov rbx, qword ptr [rsp + 192]
    test rbx, rbx
    jz .Lt_skip_leak
    mov qword ptr [rbx], rcx
.Lt_skip_leak:

    movdqu xmm6, xmmword ptr [rsp + 0]
    movdqu xmm7, xmmword ptr [rsp + 16]
    movdqu xmm8, xmmword ptr [rsp + 32]
    movdqu xmm9, xmmword ptr [rsp + 48]
    movdqu xmm10, xmmword ptr [rsp + 64]
    movdqu xmm11, xmmword ptr [rsp + 80]
    movdqu xmm12, xmmword ptr [rsp + 96]
    movdqu xmm13, xmmword ptr [rsp + 112]
    movdqu xmm14, xmmword ptr [rsp + 128]
    movdqu xmm15, xmmword ptr [rsp + 144]

    mov rax, qword ptr [rsp + 200]
    add rsp, 280
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    ret
