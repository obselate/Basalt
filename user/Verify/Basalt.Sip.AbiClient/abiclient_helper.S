.intel_syntax noprefix
.text

.global AbiClientPicoTrapStub
AbiClientPicoTrapStub:
    mov rcx, rax
    mov rax, qword ptr [rcx + 0x00]
    mov rdx, 0x1122334455667788
    xor rax, rdx
    mov dword ptr [rcx + 0x98], 0
    mov rsp, qword ptr [rcx + 0x80]
    jmp qword ptr [rcx + 0x78]

.global AbiClientGetPicoTrapStubAddr
AbiClientGetPicoTrapStubAddr:
    lea rax, [rip + AbiClientPicoTrapStub]
    ret

.global AbiClientRunPicoBounce
AbiClientRunPicoBounce:
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    mov rax, rcx
    syscall
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    ret

.global AbiClientWorkerStub
AbiClientWorkerStub:
    mov r12, rdi
    mov rax, 5
    mov rdi, r12
    mov r11, 0x00007FFFFFFF0000
    call r11
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
.Labi_worker_trap:
    ud2

.global AbiClientGetWorkerStubAddr
AbiClientGetWorkerStubAddr:
    lea rax, [rip + AbiClientWorkerStub]
    ret

.global AbiClientCheckSyscallRegs
AbiClientCheckSyscallRegs:
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56

    mov qword ptr [rsp + 0], rdx
    mov qword ptr [rsp + 8], r8
    mov rax, qword ptr [rsp + 160]
    mov qword ptr [rsp + 16], rax
    mov rax, qword ptr [rsp + 168]
    mov qword ptr [rsp + 24], rax

    mov rax, rcx
    mov rdi, rdx
    mov rsi, r8
    mov rdx, r9
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d

    mov rbx, 0xAA11BB22CC33DD44
    mov rbp, 0xBB22CC33DD44EE55
    mov r12, 0xCC33DD44EE55FF66
    mov r13, 0xDD44EE55FF660077
    mov r14, 0xEE55FF6600771188
    mov r15, 0xFF66007711882299

    mov r11, 0x00007FFFFFFF0000
    call r11

    mov qword ptr [rsp + 32], rax
    mov qword ptr [rsp + 40], rdx
    xor ecx, ecx

    test r9, r9
    jz .Lac_r9_ok
    or rcx, 1
.Lac_r9_ok:
    test r10, r10
    jz .Lac_r10_ok
    or rcx, 2
.Lac_r10_ok:
    cmp rdi, qword ptr [rsp + 0]
    je .Lac_rdi_ok
    or rcx, 4
.Lac_rdi_ok:
    cmp rsi, qword ptr [rsp + 8]
    je .Lac_rsi_ok
    or rcx, 8
.Lac_rsi_ok:
    mov rax, 0xAA11BB22CC33DD44
    cmp rbx, rax
    je .Lac_rbx_ok
    or rcx, 16
.Lac_rbx_ok:
    mov rax, 0xBB22CC33DD44EE55
    cmp rbp, rax
    je .Lac_rbp_ok
    or rcx, 32
.Lac_rbp_ok:
    mov rax, 0xCC33DD44EE55FF66
    cmp r12, rax
    je .Lac_r12_ok
    or rcx, 64
.Lac_r12_ok:
    mov rax, 0xDD44EE55FF660077
    cmp r13, rax
    je .Lac_r13_ok
    or rcx, 128
.Lac_r13_ok:
    mov rax, 0xEE55FF6600771188
    cmp r14, rax
    je .Lac_r14_ok
    or rcx, 256
.Lac_r14_ok:
    mov rax, 0xFF66007711882299
    cmp r15, rax
    je .Lac_r15_ok
    or rcx, 512
.Lac_r15_ok:

    mov rbx, qword ptr [rsp + 16]
    test rbx, rbx
    jz .Lac_skip_out0
    mov rax, qword ptr [rsp + 40]
    mov qword ptr [rbx], rax
.Lac_skip_out0:
    mov rbx, qword ptr [rsp + 24]
    test rbx, rbx
    jz .Lac_skip_leak
    mov qword ptr [rbx], rcx
.Lac_skip_leak:

    mov rax, qword ptr [rsp + 32]
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    ret
