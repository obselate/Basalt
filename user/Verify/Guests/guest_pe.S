.intel_syntax noprefix

.section .rdata,"dr"
.p2align 5
pe_ro_magic:
    .quad 0x50453332505F4F4B
    .quad 0x57494E36345F5634
pe_ymm1_expected:
    .quad 0x2222333344445555
    .quad 0x6666777788889999
    .quad 0xAAAABBBBCCCCDDDD
    .quad 0xEEEEFFFF00001111
pe_ymm8_expected:
    .quad 0x1020304050607080
    .quad 0x8070605040302010
    .quad 0x55AA55AA55AA55AA
    .quad 0xAA55AA55AA55AA55
pe_ymm14_expected:
    .quad 0xFEEDFACE12345678
    .quad 0x87654321C0DEC0DE
    .quad 0x0102030405060708
    .quad 0x0807060504030201

.section .data,"dw"
.p2align 3
pe_alloc_base:
    .quad 0
pe_alloc_size:
    .quad 4096
pe_perf_counter:
    .quad 0
pe_perf_freq:
    .quad 0
pe_out_buf:
    .quad 0
    .quad 0

.section .text,"xr"
.global WinGuestEntry
WinGuestEntry:
    mov rax, qword ptr gs:[0x30]
    test rax, rax
    jz .Lpe_fail
    mov rdx, qword ptr [rax + 0x30]
    cmp rax, rdx
    jne .Lpe_fail

    mov rcx, qword ptr gs:[0x60]
    test rcx, rcx
    jz .Lpe_fail
    mov rdx, qword ptr [rcx + 0x10]
    mov r8, 0x0000000140000000
    cmp rdx, r8
    jne .Lpe_fail

    xor r15d, r15d
    xor eax, eax
    cpuid
    cmp eax, 7
    jb .Lpe_load_sse2
    mov eax, 1
    xor ecx, ecx
    cpuid
    and ecx, 0x18000000
    cmp ecx, 0x18000000
    jne .Lpe_load_sse2
    xor ecx, ecx
    xgetbv
    and eax, 6
    cmp eax, 6
    jne .Lpe_load_sse2
    mov eax, 7
    xor ecx, ecx
    cpuid
    test ebx, 0x20
    jz .Lpe_load_sse2
    mov r15d, 1
    vmovdqu ymm1, ymmword ptr [rip + pe_ymm1_expected]
    vmovdqu ymm8, ymmword ptr [rip + pe_ymm8_expected]
    vmovdqu ymm14, ymmword ptr [rip + pe_ymm14_expected]
    jmp .Lpe_vec_loaded
.Lpe_load_sse2:
    movdqu xmm1, xmmword ptr [rip + pe_ymm1_expected]
    movdqu xmm8, xmmword ptr [rip + pe_ymm8_expected]
    movdqu xmm14, xmmword ptr [rip + pe_ymm14_expected]
.Lpe_vec_loaded:

    mov rcx, -1
    lea rdx, [rip + pe_alloc_base]
    lea r8, [rip + pe_alloc_size]
    mov r9, 0x3004
    mov r10, rcx
    mov eax, 0x0018
    syscall
    test eax, eax
    jnz .Lpe_fail

    mov r12, qword ptr [rip + pe_alloc_base]
    test r12, r12
    jz .Lpe_fail
    mov r13, 0x9988776655443322
    mov qword ptr [r12], r13
    cmp qword ptr [r12], r13
    jne .Lpe_fail

    lea rcx, [rip + pe_perf_counter]
    lea rdx, [rip + pe_perf_freq]
    mov r10, rcx
    mov eax, 0x0031
    syscall
    test eax, eax
    jnz .Lpe_fail
    cmp qword ptr [rip + pe_perf_counter], 0
    je .Lpe_fail

    test r15d, r15d
    jz .Lpe_chk1_sse2
    vpcmpeqb ymm0, ymm1, ymmword ptr [rip + pe_ymm1_expected]
    vpmovmskb eax, ymm0
    cmp eax, 0xFFFFFFFF
    jne .Lpe_fail

    vpcmpeqb ymm0, ymm8, ymmword ptr [rip + pe_ymm8_expected]
    vpmovmskb eax, ymm0
    cmp eax, 0xFFFFFFFF
    jne .Lpe_fail

    vpcmpeqb ymm0, ymm14, ymmword ptr [rip + pe_ymm14_expected]
    vpmovmskb eax, ymm0
    cmp eax, 0xFFFFFFFF
    jne .Lpe_fail
    jmp .Lpe_chk1_done
.Lpe_chk1_sse2:
    movdqu xmm0, xmmword ptr [rip + pe_ymm1_expected]
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    jne .Lpe_fail

    movdqu xmm0, xmmword ptr [rip + pe_ymm8_expected]
    pcmpeqb xmm0, xmm8
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    jne .Lpe_fail

    movdqu xmm0, xmmword ptr [rip + pe_ymm14_expected]
    pcmpeqb xmm0, xmm14
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    jne .Lpe_fail
.Lpe_chk1_done:

    mov rax, qword ptr [rip + pe_ro_magic]
    mov rdx, qword ptr [rip + pe_ro_magic + 8]
    mov qword ptr [rip + pe_out_buf], rax
    mov qword ptr [rip + pe_out_buf + 8], rdx

    mov rcx, 1
    lea rdx, [rip + pe_out_buf]
    mov r8, 16
    xor r9d, r9d
    mov r10, rcx
    mov eax, 0x0008
    syscall
    test eax, eax
    jnz .Lpe_fail

    test r15d, r15d
    jz .Lpe_chk2_sse2
    vpcmpeqb ymm0, ymm1, ymmword ptr [rip + pe_ymm1_expected]
    vpmovmskb eax, ymm0
    cmp eax, 0xFFFFFFFF
    jne .Lpe_fail
    jmp .Lpe_chk2_done
.Lpe_chk2_sse2:
    movdqu xmm0, xmmword ptr [rip + pe_ymm1_expected]
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    cmp eax, 0xFFFF
    jne .Lpe_fail
.Lpe_chk2_done:

    mov rcx, -1
    xor edx, edx
    mov r10, rcx
    mov eax, 0x002C
    syscall
    ud2

.Lpe_fail:
    mov rcx, -1
    mov edx, 1
    mov r10, rcx
    mov eax, 0x002C
    syscall
    ud2
