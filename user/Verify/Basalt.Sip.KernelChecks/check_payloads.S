.intel_syntax noprefix
.text

.p2align 4
ChkTaskAPayloadStart:
    mov rbx, rdi
    mov r14, 0x0000008000500000
    mov r15, 0x00007FFFFFFF0000

    mov rax, 0
    mov rdi, 4096
    xor esi, esi
    call r15
    test rax, rax
    jnz .Lchk_a_ud2
    mov r12, rdx

    mov rax, 1
    xor edi, edi
    mov rsi, r12
    mov rdx, 0x0000008000100000
    xor r10d, r10d
    mov r8, 4096
    mov r9, 6
    call r15
    cmp rax, -4
    jne .Lchk_a_ud2

    mov rax, 0
    mov rdi, 4096
    xor esi, esi
    syscall
    cmp rax, -6
    jne .Lchk_a_ud2

    mov rax, 1
    xor edi, edi
    mov rsi, r12
    mov rdx, 0x0000008000100000
    xor r10d, r10d
    mov r8, 4096
    mov r9, 3
    call r15
    test rax, rax
    jnz .Lchk_a_ud2

    mov rdi, 0x0000008000100000
    mov rax, 0xBA5A1702CAFEBEEF
    mov qword ptr [rdi], rax

    mov rax, 2
    mov rdi, r12
    mov rsi, 41
    call r15
    test rax, rax
    jnz .Lchk_a_ud2
    mov r13, rdx

    mov rax, 2
    mov rdi, r12
    mov rsi, 9
    call r15
    test rax, rax
    jnz .Lchk_a_ud2
    mov rbp, rdx

    mov rax, 2
    mov rdi, rbp
    mov rsi, 3
    call r15
    cmp rax, -3
    jne .Lchk_a_ud2

    mov rax, 6
    mov rdi, rbx
    mov rsi, r13
    call r15
    test rax, rax
    jnz .Lchk_a_ud2

    mov qword ptr [r14 + 0x08], 1
    mfence
.Lchk_a_wait:
    pause
    cmp qword ptr [r14 + 0x10], 0
    je .Lchk_a_wait

    mov rax, 3
    mov rdi, r12
    xor esi, esi
    call r15
    test rax, rax
    jnz .Lchk_a_ud2

    mov rax, 1
    xor edi, edi
    mov rsi, rbp
    mov rdx, 0x0000008000300000
    xor r10d, r10d
    mov r8, 4096
    mov r9, 1
    call r15
    cmp rax, -2
    jne .Lchk_a_ud2

    mov qword ptr [r14 + 0x18], 1
    mfence
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
.Lchk_a_ud2:
    ud2
ChkTaskAPayloadEnd:

.p2align 4
ChkTaskBWritePayloadStart:
    mov rdi, 0x0000008000200000
    mov rax, qword ptr [rdi]
    mov rdx, 0xBA5A1702CAFEBEEF
    cmp rax, rdx
    jne .Lchk_bw_ud2
    mov qword ptr [rdi], 1
.Lchk_bw_ud2:
    ud2
ChkTaskBWritePayloadEnd:

.p2align 4
ChkTaskBRevokePayloadStart:
    mov r14, 0x0000008000500000
    mov r12, 0x0000008000200000
    mov rax, qword ptr [r12]
    mov rdx, 0xBA5A1702CAFEBEEF
    cmp rax, rdx
    jne .Lchk_br_ud2
    mov qword ptr [r14 + 0x20], 1
    mfence
.Lchk_br_wait:
    pause
    cmp qword ptr [r14 + 0x28], 0
    je .Lchk_br_wait
ChkTaskBRevokeFaultInstr:
    mov rax, qword ptr [r12]
.Lchk_br_ud2:
    ud2
ChkTaskBRevokePayloadEnd:

.p2align 4
ChkPeTestCodeStart:
    mov r15, 0x00007FFFFFFF0000
    mov r12, rdi
    mov r13, rsi
    mov rax, 0x0000000140002000
    mov rdx, qword ptr [rax]
    mov r8, 0x5445535450453332
    cmp rdx, r8
    jne .Lchk_pe_ud2
    inc rdx
    mov rax, 0x0000000140003000
    mov qword ptr [rax], rdx
    mov rax, 0x0000000140004000
    cmp qword ptr [rax], 0
    jne .Lchk_pe_ud2
    mov rax, 0x1122334455667788
    movq xmm3, rax
    mov rax, 8
    xor edi, edi
    call r15
    movq rcx, xmm3
    mov rax, 0x1122334455667788
    cmp rcx, rax
    jne .Lchk_pe_ud2
    mov rax, 0x0000000140003008
    mov qword ptr [rax], 1
    mfence
    cmp r12, 1
    je .Lchk_pe_null
    cmp r12, 2
    je .Lchk_pe_guard
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
.Lchk_pe_null:
    xor eax, eax
    mov rax, qword ptr [rax]
    ud2
.Lchk_pe_guard:
    lea rax, [rsp - 0x4008]
    mov rax, qword ptr [rax]
    ud2
.Lchk_pe_ud2:
    ud2
ChkPeTestCodeEnd:

.p2align 4
ChkSmpAvx2CodeStart:
    sub rsp, 152
    mov rbp, rdi
    mov qword ptr [rsp + 128], 0
    xor eax, eax
    cpuid
    cmp eax, 7
    jb .Lchk_avx_probe_done
    mov eax, 1
    xor ecx, ecx
    cpuid
    and ecx, 0x18000000
    cmp ecx, 0x18000000
    jne .Lchk_avx_probe_done
    xor ecx, ecx
    xgetbv
    and eax, 6
    cmp eax, 6
    jne .Lchk_avx_probe_done
    mov eax, 7
    xor ecx, ecx
    cpuid
    test ebx, 0x20
    jz .Lchk_avx_probe_done
    mov qword ptr [rsp + 128], 1
.Lchk_avx_probe_done:
    mov rbx, 0x0000008002000000
    mov r15, 0x00007FFFFFFF0000
    mov rax, rbp
    and rax, 0xFF
    mov rdx, 0x0101010101010101
    imul rax, rdx
    mov rdx, 0x1020304050607080
    add rax, rdx
    mov r8, rax
    mov rdx, 0x13579BDF2468ACE0
    mov r9, rax
    xor r9, rdx
    mov rdx, 0x1111222233334444
    mov r10, rax
    add r10, rdx
    mov rdx, 0xFEDCBA9876543210
    mov r11, rax
    xor r11, rdx
    mov qword ptr [rsp + 0], r8
    mov qword ptr [rsp + 8], r9
    mov qword ptr [rsp + 16], r10
    mov qword ptr [rsp + 24], r11
    mov qword ptr [rsp + 32], 0x101
    mov qword ptr [rsp + 40], 0x203
    mov qword ptr [rsp + 48], 0x405
    mov qword ptr [rsp + 56], 0x807
    mov rdx, 0xA5A5A5A5A5A5A5A5
    mov rcx, rax
    xor rcx, rdx
    mov qword ptr [rsp + 64], rcx
    mov rdx, 0x5A5A5A5A5A5A5A5A
    mov rcx, rax
    xor rcx, rdx
    mov qword ptr [rsp + 72], rcx
    mov rdx, 0x3333333333333333
    mov rcx, rax
    add rcx, rdx
    mov qword ptr [rsp + 80], rcx
    mov rdx, 0x7777777777777777
    mov rcx, rax
    xor rcx, rdx
    mov qword ptr [rsp + 88], rcx
    cmp qword ptr [rsp + 128], 0
    je .Lchk_avx_load_sse2
    vmovdqu ymm0, ymmword ptr [rsp + 0]
    vmovdqu ymm4, ymmword ptr [rsp + 32]
    vmovdqu ymm7, ymmword ptr [rsp + 64]
    jmp .Lchk_avx_loaded
.Lchk_avx_load_sse2:
    movdqu xmm0, xmmword ptr [rsp + 0]
    movdqu xmm1, xmmword ptr [rsp + 16]
    movdqu xmm4, xmmword ptr [rsp + 32]
    movdqu xmm5, xmmword ptr [rsp + 48]
    movdqu xmm7, xmmword ptr [rsp + 64]
    movdqu xmm6, xmmword ptr [rsp + 80]
.Lchk_avx_loaded:
    mov rdx, 0xDEADBEEFCAFEBABE
    mov r13, rax
    xor r13, rdx
    mov rdx, 0x0F0E0D0C0B0A0908
    mov r14, rax
    add r14, rdx
    xor r12d, r12d
.Lchk_avx_chunk:
    mov ecx, 4096
    cmp qword ptr [rsp + 128], 0
    je .Lchk_sse2_inner
.Lchk_avx_inner:
    vpaddq ymm0, ymm0, ymm4
    add r8, 0x101
    add r9, 0x203
    add r10, 0x405
    add r11, 0x807
    dec ecx
    jnz .Lchk_avx_inner
    vmovdqu ymmword ptr [rsp + 0], ymm0
    vmovdqu ymmword ptr [rsp + 96], ymm7
    jmp .Lchk_vec_verify
.Lchk_sse2_inner:
    paddq xmm0, xmm4
    paddq xmm1, xmm5
    add r8, 0x101
    add r9, 0x203
    add r10, 0x405
    add r11, 0x807
    dec ecx
    jnz .Lchk_sse2_inner
    movdqu xmmword ptr [rsp + 0], xmm0
    movdqu xmmword ptr [rsp + 16], xmm1
    movdqu xmmword ptr [rsp + 96], xmm7
    movdqu xmmword ptr [rsp + 112], xmm6
.Lchk_vec_verify:
    cmp qword ptr [rsp + 0], r8
    jne .Lchk_avx_fail
    cmp qword ptr [rsp + 8], r9
    jne .Lchk_avx_fail
    cmp qword ptr [rsp + 16], r10
    jne .Lchk_avx_fail
    cmp qword ptr [rsp + 24], r11
    jne .Lchk_avx_fail
    mov rax, qword ptr [rsp + 64]
    cmp rax, qword ptr [rsp + 96]
    jne .Lchk_avx_fail
    mov rax, qword ptr [rsp + 72]
    cmp rax, qword ptr [rsp + 104]
    jne .Lchk_avx_fail
    mov rax, qword ptr [rsp + 80]
    cmp rax, qword ptr [rsp + 112]
    jne .Lchk_avx_fail
    mov rax, qword ptr [rsp + 88]
    cmp rax, qword ptr [rsp + 120]
    jne .Lchk_avx_fail
    mov rax, rbp
    and rax, 0xFF
    mov rdx, 0x0101010101010101
    imul rax, rdx
    mov rdx, 0x1020304050607080
    add rax, rdx
    mov rdx, 0xDEADBEEFCAFEBABE
    mov rcx, rax
    xor rcx, rdx
    cmp r13, rcx
    jne .Lchk_avx_fail
    mov rdx, 0x0F0E0D0C0B0A0908
    mov rcx, rax
    add rcx, rdx
    cmp r14, rcx
    jne .Lchk_avx_fail
    inc r12
    test ebp, 0x80000000
    jnz .Lchk_avx_sole
    cmp r12, 16
    jb .Lchk_avx_chunk
    cmp dword ptr [rbx + 0], 0
    je .Lchk_avx_chunk
    mov eax, ebp
    and eax, 0x1F
    mov byte ptr [rbx + 64 + rax], 1
    lock inc dword ptr [rbx + 4]
    add rsp, 152
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
.Lchk_avx_sole:
    cmp r12, 64
    jb .Lchk_avx_chunk
    mov dword ptr [rbx + 8], 1
    add rsp, 152
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
.Lchk_avx_fail:
    ud2
ChkSmpAvx2CodeEnd:

.p2align 4
ChkSmpTlbCodeStart:
    mov r15, 0x00007FFFFFFF0000
    mov r12, 0x0000008000600000
    mov r13, rdi
    mov r14, 0x0000008002000000
    mov rax, qword ptr [r12]
    mov rdx, 0xBA5A173ACAFEBEEF
    cmp rax, rdx
    jne .Lchk_tlb_fail
    lock inc dword ptr [r14 + 0]
.Lchk_tlb_wait:
    pause
    cmp dword ptr [r14 + 4], 0
    je .Lchk_tlb_wait
    test r13, r13
    jz .Lchk_tlb_fault
    lock inc dword ptr [r14 + 8]
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
.Lchk_tlb_fault:
    pause
    cmp dword ptr [r14 + 12], 0
    je .Lchk_tlb_fault
    mov rax, qword ptr [r12]
.Lchk_tlb_fail:
    ud2
ChkSmpTlbCodeEnd:

.p2align 4
ChkSleepRevokeCodeStart:
    mov r15, 0x00007FFFFFFF0000
    mov r12, 0x0000008000600000
    mov r13, rdi
    mov r14, 0x0000008002000000
    mov rax, qword ptr [r12]
    mov rdx, 0xBA5A173ACAFEBEEF
    cmp rax, rdx
    jne .Lchk_sleep_rev_fail
    mov dword ptr [r14 + 0], 1
    mfence
    mov rax, 9
    xor edi, edi
    mov rsi, r13
    mov edx, 1
    xor r10d, r10d
    mov r8, -1
    call r15
    test rax, rax
    jnz .Lchk_sleep_rev_fail
    mov rax, qword ptr [r12]
.Lchk_sleep_rev_fail:
    ud2
ChkSleepRevokeCodeEnd:

.macro CHK_YMM_LANE reg, off
    vmovdqu ymmword ptr [rsp + 512], \reg
    mov rax, qword ptr [rsp + 512]
    cmp rax, qword ptr [rsp + \off + 0]
    jne .Lchk_vtl_fail
    mov rax, qword ptr [rsp + 520]
    cmp rax, qword ptr [rsp + \off + 8]
    jne .Lchk_vtl_fail
    mov rax, qword ptr [rsp + 528]
    cmp rax, qword ptr [rsp + \off + 16]
    jne .Lchk_vtl_fail
    mov rax, qword ptr [rsp + 536]
    cmp rax, qword ptr [rsp + \off + 24]
    jne .Lchk_vtl_fail
.endm

.macro CHK_XMM_LANE reg, off
    movdqu xmmword ptr [rsp + 512], \reg
    mov rax, qword ptr [rsp + 512]
    cmp rax, qword ptr [rsp + \off + 0]
    jne .Lchk_vtl_fail
    mov rax, qword ptr [rsp + 520]
    cmp rax, qword ptr [rsp + \off + 8]
    jne .Lchk_vtl_fail
.endm

.p2align 4
ChkVectorTlsCodeStart:
    sub rsp, 568
    mov r12, rdi
    mov qword ptr [rsp + 544], 0
    mov eax, 1
    xor ecx, ecx
    cpuid
    and ecx, 0x18000000
    cmp ecx, 0x18000000
    jne .Lchk_vtl_probe_done
    xor ecx, ecx
    xgetbv
    and eax, 6
    cmp eax, 6
    jne .Lchk_vtl_probe_done
    mov qword ptr [rsp + 544], 1
.Lchk_vtl_probe_done:
    mov r13, 0x0000008002000000
    mov r15, 0x00007FFFFFFF0000
    mov rax, r12
    shl rax, 20
    mov r14, 0x0000100000001234
    or  r14, rax
    mov rbp, 0x0000200000005678
    or  rbp, rax
    mov rax, 0x0101010101010101
    imul rax, r12
    mov rdx, 0xA55A1234FEDC9876
    xor rax, rdx
    mov rdx, 0x9E3779B97F4A7C15
    xor ecx, ecx
.Lchk_vtl_fill:
    mov qword ptr [rsp + rcx * 8], rax
    add rax, rdx
    inc ecx
    cmp ecx, 64
    jb .Lchk_vtl_fill
    cmp qword ptr [rsp + 544], 0
    je .Lchk_vtl_load_xmm
    vmovdqu ymm0,  ymmword ptr [rsp + 0]
    vmovdqu ymm1,  ymmword ptr [rsp + 32]
    vmovdqu ymm2,  ymmword ptr [rsp + 64]
    vmovdqu ymm3,  ymmword ptr [rsp + 96]
    vmovdqu ymm4,  ymmword ptr [rsp + 128]
    vmovdqu ymm5,  ymmword ptr [rsp + 160]
    vmovdqu ymm6,  ymmword ptr [rsp + 192]
    vmovdqu ymm7,  ymmword ptr [rsp + 224]
    vmovdqu ymm8,  ymmword ptr [rsp + 256]
    vmovdqu ymm9,  ymmword ptr [rsp + 288]
    vmovdqu ymm10, ymmword ptr [rsp + 320]
    vmovdqu ymm11, ymmword ptr [rsp + 352]
    vmovdqu ymm12, ymmword ptr [rsp + 384]
    vmovdqu ymm13, ymmword ptr [rsp + 416]
    vmovdqu ymm14, ymmword ptr [rsp + 448]
    vmovdqu ymm15, ymmword ptr [rsp + 480]
    jmp .Lchk_vtl_loaded
.Lchk_vtl_load_xmm:
    movdqu xmm0,  xmmword ptr [rsp + 0]
    movdqu xmm1,  xmmword ptr [rsp + 32]
    movdqu xmm2,  xmmword ptr [rsp + 64]
    movdqu xmm3,  xmmword ptr [rsp + 96]
    movdqu xmm4,  xmmword ptr [rsp + 128]
    movdqu xmm5,  xmmword ptr [rsp + 160]
    movdqu xmm6,  xmmword ptr [rsp + 192]
    movdqu xmm7,  xmmword ptr [rsp + 224]
    movdqu xmm8,  xmmword ptr [rsp + 256]
    movdqu xmm9,  xmmword ptr [rsp + 288]
    movdqu xmm10, xmmword ptr [rsp + 320]
    movdqu xmm11, xmmword ptr [rsp + 352]
    movdqu xmm12, xmmword ptr [rsp + 384]
    movdqu xmm13, xmmword ptr [rsp + 416]
    movdqu xmm14, xmmword ptr [rsp + 448]
    movdqu xmm15, xmmword ptr [rsp + 480]
.Lchk_vtl_loaded:
    wrfsbase r14
    wrgsbase rbp
    mov ebx, 24
.Lchk_vtl_loop:
    mov rax, 15
    call r15
    mov ecx, 8192
.Lchk_vtl_spin:
    pause
    dec ecx
    jnz .Lchk_vtl_spin
    mov rax, 8
    xor edi, edi
    call r15
    rdfsbase rax
    cmp rax, r14
    jne .Lchk_vtl_fail
    rdgsbase rax
    cmp rax, rbp
    jne .Lchk_vtl_fail
    cmp qword ptr [rsp + 544], 0
    je .Lchk_vtl_check_xmm
    CHK_YMM_LANE ymm0,  0
    CHK_YMM_LANE ymm1,  32
    CHK_YMM_LANE ymm2,  64
    CHK_YMM_LANE ymm3,  96
    CHK_YMM_LANE ymm4,  128
    CHK_YMM_LANE ymm5,  160
    CHK_YMM_LANE ymm6,  192
    CHK_YMM_LANE ymm7,  224
    CHK_YMM_LANE ymm8,  256
    CHK_YMM_LANE ymm9,  288
    CHK_YMM_LANE ymm10, 320
    CHK_YMM_LANE ymm11, 352
    CHK_YMM_LANE ymm12, 384
    CHK_YMM_LANE ymm13, 416
    CHK_YMM_LANE ymm14, 448
    CHK_YMM_LANE ymm15, 480
    jmp .Lchk_vtl_iter_done
.Lchk_vtl_check_xmm:
    CHK_XMM_LANE xmm0,  0
    CHK_XMM_LANE xmm1,  32
    CHK_XMM_LANE xmm2,  64
    CHK_XMM_LANE xmm3,  96
    CHK_XMM_LANE xmm4,  128
    CHK_XMM_LANE xmm5,  160
    CHK_XMM_LANE xmm6,  192
    CHK_XMM_LANE xmm7,  224
    CHK_XMM_LANE xmm8,  256
    CHK_XMM_LANE xmm9,  288
    CHK_XMM_LANE xmm10, 320
    CHK_XMM_LANE xmm11, 352
    CHK_XMM_LANE xmm12, 384
    CHK_XMM_LANE xmm13, 416
    CHK_XMM_LANE xmm14, 448
    CHK_XMM_LANE xmm15, 480
.Lchk_vtl_iter_done:
    dec ebx
    jnz .Lchk_vtl_loop
    lock inc dword ptr [r13 + 0]
    add rsp, 568
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
.Lchk_vtl_fail:
    lock inc dword ptr [r13 + 4]
    ud2
ChkVectorTlsCodeEnd:

.p2align 4
ChkPicoAdvCodeStart:
    mov r15, 0x00007FFFFFFF0000
    mov r13, 0x0000008002000000
    cmp rdi, 1
    je .Lchk_adv_bad_rsp
    cmp rdi, 2
    je .Lchk_adv_bad_rip
    cmp rdi, 3
    je .Lchk_adv_nonpico_reg
    cmp rdi, 4
    je .Lchk_adv_revoked_tf
    ud2
.Lchk_adv_bad_rsp:
    mov rbx, rsp
    mov rsp, 0xDEADBEEFCAFE0000
    mov rax, 999
    xor edi, edi
    syscall
    mov rsp, rbx
    cmp rax, -6
    jne .Lchk_adv_fail
    mov qword ptr [r13], 1
    jmp .Lchk_adv_exit
.Lchk_adv_bad_rip:
    mov rax, 0xDEADBEEFCAFE0000
    jmp rax
.Lchk_adv_nonpico_reg:
    mov rax, 11
    lea rdi, [rip + .Lchk_adv_exit]
    mov rsi, r13
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    call r15
    cmp rax, -3
    jne .Lchk_adv_fail
    mov qword ptr [r13], 1
    jmp .Lchk_adv_exit
.Lchk_adv_revoked_tf:
    mov rax, 11
    lea rdi, [rip + .Lchk_adv_exit]
    mov rsi, 0x0000008000300000
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    call r15
    test rax, rax
    jnz .Lchk_adv_fail
    mov qword ptr [r13 + 0x08], 1
    mfence
.Lchk_adv_wait_revoke:
    pause
    cmp qword ptr [r13 + 0x10], 0
    je .Lchk_adv_wait_revoke
    mov rax, 42
    syscall
    cmp rax, -7
    jne .Lchk_adv_fail
    mov qword ptr [r13], 1
    jmp .Lchk_adv_exit
.Lchk_adv_fail:
    mov eax, 0xDEAD0004
    mov qword ptr [r13], rax
.Lchk_adv_exit:
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
    ud2
ChkPicoAdvCodeEnd:

.p2align 4
ChkIommuAccessCodeStart:
    mov r12, rdi
    mov r13, 0x0000008002000000
    mov r15, 0x00007FFFFFFF0000
    cmp r12, 1
    je .Lchk_iommu_req
    cmp r12, 0xFFFF
    ja .Lchk_msix_write
    jmp .Lchk_iommu_exit
.Lchk_iommu_req:
    mov r14, qword ptr [r13 + 0x00]
    mov rbx, qword ptr [r13 + 0x08]
    mov rax, 12
    mov rdi, r14
    mov rsi, rbx
    mov rdx, 0x10000000
    mov r10, 3
    call r15
    mov qword ptr [r13 + 0x10], rax
    mov rax, 13
    mov rdi, r14
    xor rsi, rsi
    mov rdx, 0x0000008002200000
    call r15
    mov qword ptr [r13 + 0x18], rax
    mov rax, 14
    mov rdi, r14
    xor rsi, rsi
    call r15
    mov qword ptr [r13 + 0x20], rax
    mov qword ptr [r13 + 0x28], 1
    jmp .Lchk_iommu_exit
.Lchk_msix_write:
    mov rax, 6
    mov rdi, r12
    xor esi, esi
    call r15
    test rax, rax
    jnz .Lchk_iommu_exit
    mov r14, rdx
    mov rax, 13
    mov rdi, r14
    xor esi, esi
    mov rdx, 0x0000008005000000
    call r15
    test rax, rax
    jnz .Lchk_iommu_exit
    mov rcx, 0x0000008005000000
    mov eax, dword ptr [rcx]
    mov dword ptr [r13 + 0x08], eax
    mfence
    mov rax, qword ptr [r13 + 0x00]
    mov dword ptr [rax], 0xFEE00000
    ud2
.Lchk_iommu_exit:
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
    ud2
ChkIommuAccessCodeEnd:

.global ChkGetTaskAPayloadStart
ChkGetTaskAPayloadStart:
    lea rax, [rip + ChkTaskAPayloadStart]
    ret

.global ChkGetTaskAPayloadEnd
ChkGetTaskAPayloadEnd:
    lea rax, [rip + ChkTaskAPayloadEnd]
    ret

.global ChkGetTaskBWritePayloadStart
ChkGetTaskBWritePayloadStart:
    lea rax, [rip + ChkTaskBWritePayloadStart]
    ret

.global ChkGetTaskBWritePayloadEnd
ChkGetTaskBWritePayloadEnd:
    lea rax, [rip + ChkTaskBWritePayloadEnd]
    ret

.global ChkGetTaskBRevokePayloadStart
ChkGetTaskBRevokePayloadStart:
    lea rax, [rip + ChkTaskBRevokePayloadStart]
    ret

.global ChkGetTaskBRevokePayloadEnd
ChkGetTaskBRevokePayloadEnd:
    lea rax, [rip + ChkTaskBRevokePayloadEnd]
    ret

.global ChkGetTaskBRevokeFaultOffset
ChkGetTaskBRevokeFaultOffset:
    lea rax, [rip + ChkTaskBRevokeFaultInstr]
    lea rdx, [rip + ChkTaskBRevokePayloadStart]
    sub rax, rdx
    ret

.global ChkGetPeTestCodeStart
ChkGetPeTestCodeStart:
    lea rax, [rip + ChkPeTestCodeStart]
    ret

.global ChkGetPeTestCodeEnd
ChkGetPeTestCodeEnd:
    lea rax, [rip + ChkPeTestCodeEnd]
    ret

.global ChkGetSmpAvx2CodeStart
ChkGetSmpAvx2CodeStart:
    lea rax, [rip + ChkSmpAvx2CodeStart]
    ret

.global ChkGetSmpAvx2CodeEnd
ChkGetSmpAvx2CodeEnd:
    lea rax, [rip + ChkSmpAvx2CodeEnd]
    ret

.global ChkGetSmpTlbCodeStart
ChkGetSmpTlbCodeStart:
    lea rax, [rip + ChkSmpTlbCodeStart]
    ret

.global ChkGetSmpTlbCodeEnd
ChkGetSmpTlbCodeEnd:
    lea rax, [rip + ChkSmpTlbCodeEnd]
    ret

.global ChkGetVectorTlsCodeStart
ChkGetVectorTlsCodeStart:
    lea rax, [rip + ChkVectorTlsCodeStart]
    ret

.global ChkGetVectorTlsCodeEnd
ChkGetVectorTlsCodeEnd:
    lea rax, [rip + ChkVectorTlsCodeEnd]
    ret

.global ChkGetPicoAdvCodeStart
ChkGetPicoAdvCodeStart:
    lea rax, [rip + ChkPicoAdvCodeStart]
    ret

.global ChkGetPicoAdvCodeEnd
ChkGetPicoAdvCodeEnd:
    lea rax, [rip + ChkPicoAdvCodeEnd]
    ret

.global ChkGetIommuAccessCodeStart
ChkGetIommuAccessCodeStart:
    lea rax, [rip + ChkIommuAccessCodeStart]
    ret

.global ChkGetIommuAccessCodeEnd
ChkGetIommuAccessCodeEnd:
    lea rax, [rip + ChkIommuAccessCodeEnd]
    ret

.global ChkCpuSupportsX86V3
ChkCpuSupportsX86V3:
    push rbx
    xor eax, eax
    cpuid
    cmp eax, 7
    jb .Lchk_v3_no
    mov eax, 1
    xor ecx, ecx
    cpuid
    mov r8d, ecx
    and ecx, 0x18C01000
    cmp ecx, 0x18C01000
    jne .Lchk_v3_no
    xor ecx, ecx
    xgetbv
    and eax, 6
    cmp eax, 6
    jne .Lchk_v3_no
    mov eax, 7
    xor ecx, ecx
    cpuid
    and ebx, 0x00000128
    cmp ebx, 0x00000128
    jne .Lchk_v3_no
    mov eax, 0x80000001
    xor ecx, ecx
    cpuid
    test ecx, 0x20
    jz .Lchk_v3_no
    mov eax, 1
    pop rbx
    ret
.Lchk_v3_no:
    xor eax, eax
    pop rbx
    ret

.global ChkGetTargetArchId
ChkGetTargetArchId:
    mov eax, 0x8664
    ret

.extern QuotaCheckWorkerEntry

.global ChkQuotaWorkerStub
ChkQuotaWorkerStub:
    mov rcx, rdi
    and rsp, -16
    sub rsp, 32
    call QuotaCheckWorkerEntry
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
.Lchk_quota_worker_trap:
    ud2

.global ChkGetQuotaWorkerStubAddr
ChkGetQuotaWorkerStubAddr:
    lea rax, [rip + ChkQuotaWorkerStub]
    ret

.global ChkGetSleepRevokeCodeStart
ChkGetSleepRevokeCodeStart:
    lea rax, [rip + ChkSleepRevokeCodeStart]
    ret

.global ChkGetSleepRevokeCodeEnd
ChkGetSleepRevokeCodeEnd:
    lea rax, [rip + ChkSleepRevokeCodeEnd]
    ret

.p2align 4
ChkAdvTrapCodeStart:
    mov r12, rdi
    mov r14, 0x0000008002000000
    mov r15, 0x00007FFFFFFF0000
    cmp r12, 1
    je .Lchk_adv_rflags
    cmp r12, 2
    je .Lchk_adv_tf_syscall
    cmp r12, 3
    je .Lchk_adv_noncanon_rsp
    cmp r12, 4
    je .Lchk_adv_kernel_rsp_pf
    cmp r12, 5
    je .Lchk_adv_div_zero
    cmp r12, 6
    je .Lchk_adv_priv_gp
    cmp r12, 7
    je .Lchk_adv_exec_nx
    cmp r12, 8
    je .Lchk_adv_kernel_write
    cmp r12, 9
    je .Lchk_adv_int3
    ud2
.Lchk_adv_rflags:
    pushfq
    or qword ptr [rsp], 0x44400
    popfq
    mov rax, 8
    xor edi, edi
    call r15
    cld
    pushfq
    pop rbx
    test rbx, 0x7100
    jnz .Lchk_adv_trap_fail
    test rbx, 0x0200
    jz .Lchk_adv_trap_fail
    mov rax, 0
    mov rdi, 4096
    xor esi, esi
    syscall
    cmp rax, -6
    jne .Lchk_adv_trap_fail
    mov qword ptr [r14], 1
    mfence
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
    ud2
.Lchk_adv_tf_syscall:
    lea rax, [rip + .Lchk_adv_tf_ret]
    push rax
    push r15
    mov rax, 8
    xor edi, edi
    pushfq
    or qword ptr [rsp], 0x100
    popfq
    ret
.Lchk_adv_tf_ret:
    mov qword ptr [r14], 1
    mfence
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
    ud2
.Lchk_adv_noncanon_rsp:
    mov rsp, 0x0000800000000000
    mov rax, 8
    xor edi, edi
    jmp r15
.Lchk_adv_kernel_rsp_pf:
    mov rsp, 0xFFFF800000000000
    xor eax, eax
    mov qword ptr [rax], 1
    ud2
.Lchk_adv_div_zero:
    xor ecx, ecx
    xor edx, edx
    mov eax, 1
    div rcx
    ud2
.Lchk_adv_priv_gp:
    mov rax, cr0
    ud2
.Lchk_adv_exec_nx:
    jmp r14
.Lchk_adv_kernel_write:
    mov rax, 0xFFFF800000001000
    mov qword ptr [rax], 1
    ud2
.Lchk_adv_int3:
    int3
    ud2
.Lchk_adv_trap_fail:
    mov eax, 0xDEAD0101
    mov qword ptr [r14], rax
    mfence
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
    ud2
ChkAdvTrapCodeEnd:

.p2align 4
ChkAdvHandoffCodeStart:
    mov r14, 0x0000008002000000
    mov r15, 0x00007FFFFFFF0000
    test rdi, rdi
    jnz .Lchk_adv_ho_is_b
    mov r12, qword ptr [r14 + 0x20]
    mov r13, 0xAA55112233445566
    movq xmm0, r13
    movq xmm1, r13
    movq xmm2, r13
    movq xmm3, r13
    mov rbx, 96
.Lchk_adv_ho_a_loop:
    mov rax, 5
    mov rdi, r12
    call r15
    movq rcx, xmm0
    cmp rcx, r13
    jne .Lchk_adv_ho_leak
    movq rcx, xmm1
    cmp rcx, r13
    jne .Lchk_adv_ho_leak
    mov rax, 9
    xor edi, edi
    mov rsi, r12
    mov rdx, 1
    xor r10d, r10d
    mov r8, -1
    call r15
    movq rcx, xmm0
    cmp rcx, r13
    jne .Lchk_adv_ho_leak
    movq rcx, xmm2
    cmp rcx, r13
    jne .Lchk_adv_ho_leak
    movq rcx, xmm3
    cmp rcx, r13
    jne .Lchk_adv_ho_leak
    dec rbx
    jnz .Lchk_adv_ho_a_loop
    lock inc qword ptr [r14 + 0x08]
.Lchk_adv_ho_spin_kill:
    mov rax, 5
    mov rdi, r12
    call r15
    mov rax, 8
    xor edi, edi
    call r15
    jmp .Lchk_adv_ho_spin_kill
.Lchk_adv_ho_is_b:
    mov r12, qword ptr [r14 + 0x28]
    mov r13, 0xBB66778899AABBCC
    movq xmm0, r13
    movq xmm1, r13
    movq xmm2, r13
    movq xmm3, r13
    mov rbx, 96
.Lchk_adv_ho_b_loop:
    mov rax, 9
    xor edi, edi
    mov rsi, r12
    mov rdx, 1
    xor r10d, r10d
    mov r8, -1
    call r15
    movq rcx, xmm0
    cmp rcx, r13
    jne .Lchk_adv_ho_leak
    movq rcx, xmm1
    cmp rcx, r13
    jne .Lchk_adv_ho_leak
    mov rax, 5
    mov rdi, r12
    call r15
    movq rcx, xmm0
    cmp rcx, r13
    jne .Lchk_adv_ho_leak
    movq rcx, xmm2
    cmp rcx, r13
    jne .Lchk_adv_ho_leak
    movq rcx, xmm3
    cmp rcx, r13
    jne .Lchk_adv_ho_leak
    dec rbx
    jnz .Lchk_adv_ho_b_loop
    mov rax, 9
    xor edi, edi
    mov rsi, r12
    mov rdx, 1
    xor r10d, r10d
    mov r8, -1
    call r15
    lock inc qword ptr [r14 + 0x08]
    jmp .Lchk_adv_ho_done
.Lchk_adv_ho_leak:
    mov eax, 0xDEAD0303
    mov qword ptr [r14 + 0x18], rax
    mfence
.Lchk_adv_ho_done:
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
    ud2
ChkAdvHandoffCodeEnd:

.extern AdvRing0WorkerEntry

.global ChkAdvWorkerStub
ChkAdvWorkerStub:
    mov rcx, rdi
    and rsp, -16
    sub rsp, 32
    call AdvRing0WorkerEntry
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
    ud2

.global ChkGetAdvTrapCodeStart
ChkGetAdvTrapCodeStart:
    lea rax, [rip + ChkAdvTrapCodeStart]
    ret

.global ChkGetAdvTrapCodeEnd
ChkGetAdvTrapCodeEnd:
    lea rax, [rip + ChkAdvTrapCodeEnd]
    ret

.global ChkGetAdvHandoffCodeStart
ChkGetAdvHandoffCodeStart:
    lea rax, [rip + ChkAdvHandoffCodeStart]
    ret

.global ChkGetAdvHandoffCodeEnd
ChkGetAdvHandoffCodeEnd:
    lea rax, [rip + ChkAdvHandoffCodeEnd]
    ret

.global ChkGetAdvWorkerStubAddr
ChkGetAdvWorkerStubAddr:
    lea rax, [rip + ChkAdvWorkerStub]
    ret
