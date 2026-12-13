.intel_syntax noprefix

.section .rodata,"a"
.p2align 12
elf_ro_magic:
    .quad 0x454C4636345F4F4B
    .quad 0x424153414C545F34
elf_ymm0_expected:
    .quad 0x1111222233334444
    .quad 0x5555666677778888
    .quad 0x9999AAAABBBBCCCC
    .quad 0xDDDDEEEEFFFF0001
elf_ymm7_expected:
    .quad 0x0123456789ABCDEF
    .quad 0xFEDCBA9876543210
    .quad 0xA5A5A5A55A5A5A5A
    .quad 0x3C3C3C3CC3C3C3C3
elf_ymm15_expected:
    .quad 0xCAFEBABE12345678
    .quad 0x87654321DEADBEEF
    .quad 0x0F0F0F0FF0F0F0F0
    .quad 0x13579BDF2468ACE0

.section .data,"aw"
.p2align 12
elf_rw_scratch:
    .quad 0
    .quad 0
elf_out_buf:
    .quad 0
    .quad 0

.section .text,"ax"
.p2align 12
.global _start
_start:
    mov rax, qword ptr [rsp]
    cmp rax, 1
    jne .Lelf_fail

    vmovdqu ymm0, ymmword ptr [rip + elf_ymm0_expected]
    vmovdqu ymm7, ymmword ptr [rip + elf_ymm7_expected]
    vmovdqu ymm15, ymmword ptr [rip + elf_ymm15_expected]

    mov eax, 39
    syscall
    cmp rax, 1000
    jbe .Lelf_fail
    mov r12, rax

    mov eax, 9
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    test rax, rax
    jle .Lelf_fail
    mov r13, rax
    mov rdx, 0x1122334455667788
    mov qword ptr [r13], rdx

    mov eax, 158
    mov edi, 0x1002
    mov rsi, r13
    syscall
    test rax, rax
    jnz .Lelf_fail

    mov rax, qword ptr fs:[0]
    cmp rax, rdx
    jne .Lelf_fail

    mov eax, 12
    xor edi, edi
    syscall
    test rax, rax
    jle .Lelf_fail
    mov r14, rax

    mov eax, 12
    lea rdi, [r14 + 4096]
    syscall
    cmp rax, r14
    jbe .Lelf_fail
    mov rcx, 0x55AA55AA55AA55AA
    mov qword ptr [r14], rcx
    cmp qword ptr [r14], rcx
    jne .Lelf_fail

    vpcmpeqb ymm1, ymm0, ymmword ptr [rip + elf_ymm0_expected]
    vpmovmskb eax, ymm1
    cmp eax, 0xFFFFFFFF
    jne .Lelf_fail

    vpcmpeqb ymm1, ymm7, ymmword ptr [rip + elf_ymm7_expected]
    vpmovmskb eax, ymm1
    cmp eax, 0xFFFFFFFF
    jne .Lelf_fail

    vpcmpeqb ymm1, ymm15, ymmword ptr [rip + elf_ymm15_expected]
    vpmovmskb eax, ymm1
    cmp eax, 0xFFFFFFFF
    jne .Lelf_fail

    mov rax, qword ptr [rip + elf_ro_magic]
    mov rdx, qword ptr [rip + elf_ro_magic + 8]
    mov qword ptr [rip + elf_rw_scratch], r12
    mov qword ptr [rip + elf_out_buf], rax
    mov qword ptr [rip + elf_out_buf + 8], rdx

    mov eax, 1
    mov edi, 1
    lea rsi, [rip + elf_out_buf]
    mov edx, 16
    syscall
    cmp rax, 16
    jne .Lelf_fail

    vpcmpeqb ymm1, ymm0, ymmword ptr [rip + elf_ymm0_expected]
    vpmovmskb eax, ymm1
    cmp eax, 0xFFFFFFFF
    jne .Lelf_fail

    mov eax, 231
    xor edi, edi
    syscall
    ud2

.Lelf_fail:
    mov eax, 231
    mov edi, 1
    syscall
    ud2
