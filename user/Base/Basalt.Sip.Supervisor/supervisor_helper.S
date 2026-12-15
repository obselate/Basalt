.intel_syntax noprefix
.text

.global SupSelfTestChildStart
SupSelfTestChildStart:
    mov r12, rdi
    mov r15, 0x00007FFFFFFF0000

    mov rax, 9
    xor edi, edi
    mov rsi, r12
    mov edx, 1
    xor r10d, r10d
    mov r8, -1
    xor r9d, r9d
    call r15
    test rax, rax
    jnz .Lsup_child_fail

    mov rax, 6
    mov rdi, r12
    xor esi, esi
    call r15
    test rax, rax
    jnz .Lsup_child_fail
    mov r13, rdx

    mov rax, 1
    xor edi, edi
    mov rsi, r13
    mov rdx, 0x0000008004000000
    xor r10d, r10d
    mov r8, 4096
    mov r9, 3
    call r15
    test rax, rax
    jnz .Lsup_child_fail

    mov r14, 0x0000008004000000
    mov rax, qword ptr [r14]
    mov rdx, 0xBA5A170000000001
    xor rax, rdx
    mov qword ptr [r14 + 8], rax
    mfence

    mov rax, 5
    mov rdi, r12
    call r15
    test rax, rax
    jnz .Lsup_child_fail

    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
.Lsup_child_fail:
    ud2
.global SupSelfTestChildEnd
SupSelfTestChildEnd:

.global SupGetSelfTestChildStart
SupGetSelfTestChildStart:
    lea rax, [rip + SupSelfTestChildStart]
    ret

.global SupGetSelfTestChildEnd
SupGetSelfTestChildEnd:
    lea rax, [rip + SupSelfTestChildEnd]
    ret
