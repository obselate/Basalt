.intel_syntax noprefix
.text

.extern BasaltTrapDispatch
.extern BasaltSyscallFastDispatch
.extern BasaltSyscallDispatch
.extern __ImageBase

.global AsmOutByte
AsmOutByte:
    mov al, dl
    mov dx, cx
    out dx, al
    ret

.global AsmInByte
AsmInByte:
    mov dx, cx
    xor eax, eax
    in al, dx
    ret

.global AsmInDword
AsmInDword:
    mov dx, cx
    in eax, dx
    ret

.global AsmRdtsc
AsmRdtsc:
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    ret

.global AsmCpuId
AsmCpuId:
    push rbx
    mov eax, ecx
    mov ecx, edx
    cpuid
    mov dword ptr [r8 + 0], eax
    mov dword ptr [r8 + 4], ebx
    mov dword ptr [r8 + 8], ecx
    mov dword ptr [r8 + 12], edx
    pop rbx
    ret

.global AsmReadCr0
AsmReadCr0:
    mov rax, cr0
    ret

.global AsmWriteCr0
AsmWriteCr0:
    mov cr0, rcx
    ret

.global AsmReadCr2
AsmReadCr2:
    mov rax, cr2
    ret

.global AsmReadCr3
AsmReadCr3:
    mov rax, cr3
    ret

.global AsmWriteCr3
AsmWriteCr3:
    mov cr3, rcx
    ret

.global AsmReadCr4
AsmReadCr4:
    mov rax, cr4
    ret

.global AsmWriteCr4
AsmWriteCr4:
    mov cr4, rcx
    ret

.global AsmReadMsr
AsmReadMsr:
    rdmsr
    shl rdx, 32
    or rax, rdx
    ret

.global AsmWriteMsr
AsmWriteMsr:
    mov eax, edx
    shr rdx, 32
    wrmsr
    ret

.global AsmReadRsp
AsmReadRsp:
    mov rax, rsp
    ret

.global AsmGetCurrentRip
AsmGetCurrentRip:
    mov rax, qword ptr [rsp]
    ret

.global AsmInvlpg
AsmInvlpg:
    invlpg [rcx]
    ret

.global AsmZeroPage4K
AsmZeroPage4K:
    mov r8, rdi
    mov rdi, rcx
    xor eax, eax
    mov ecx, 512
    cld
    rep stosq
    mov rdi, r8
    ret

.global AsmSaveAndDisableIrqs
AsmSaveAndDisableIrqs:
    pushfq
    pop rax
    cli
    ret

.global AsmRestoreIrqs
AsmRestoreIrqs:
    test rcx, 0x200
    jz .Lrestore_irq_done
    sti
.Lrestore_irq_done:
    ret

.global AsmAtomicFetchAddU32
AsmAtomicFetchAddU32:
    mov eax, edx
    lock xadd dword ptr [rcx], eax
    ret

.global AsmAtomicCompareExchangeU32
AsmAtomicCompareExchangeU32:
    mov eax, r8d
    lock cmpxchg dword ptr [rcx], edx
    ret

.global AsmVolatileReadU8
AsmVolatileReadU8:
    movzx eax, byte ptr [rcx]
    ret

.global AsmVolatileWriteU8
AsmVolatileWriteU8:
    mov byte ptr [rcx], dl
    ret

.global AsmVolatileReadU16
AsmVolatileReadU16:
    movzx eax, word ptr [rcx]
    ret

.global AsmVolatileWriteU16
AsmVolatileWriteU16:
    mov word ptr [rcx], dx
    ret

.global AsmVolatileReadU32
AsmVolatileReadU32:
    mov eax, dword ptr [rcx]
    ret

.global AsmVolatileWriteU32
AsmVolatileWriteU32:
    mov dword ptr [rcx], edx
    ret

.global AsmVolatileReadU64
AsmVolatileReadU64:
    mov rax, qword ptr [rcx]
    ret

.global AsmVolatileWriteU64
AsmVolatileWriteU64:
    mov qword ptr [rcx], rdx
    ret

.global AsmClflush
AsmClflush:
    clflushopt [rcx]
    sfence
    ret

.global AsmClflushLegacy
AsmClflushLegacy:
    clflush [rcx]
    sfence
    ret

.global AsmEnableIrqsAndHaltOnce
AsmEnableIrqsAndHaltOnce:
    sti
    hlt
    cli
    ret

.global AsmAtomicOrU64
AsmAtomicOrU64:
    lock or qword ptr [rcx], rdx
    ret

.global AsmAtomicAndU64
AsmAtomicAndU64:
    lock and qword ptr [rcx], rdx
    ret

.global AsmSpinPause
AsmSpinPause:
    pause
    ret

.global AsmTzcnt64
AsmTzcnt64:
    tzcnt rax, rcx
    ret

.global AsmXsetbv
AsmXsetbv:
    mov eax, edx
    shr rdx, 32
    xsetbv
    ret

.global AsmReadFsBase
AsmReadFsBase:
    rdfsbase rax
    ret

.global AsmWriteFsBase
AsmWriteFsBase:
    wrfsbase rcx
    ret

.global AsmRestoreXmm0To5
AsmRestoreXmm0To5:
    movups xmm0, xmmword ptr [rcx + 0x00]
    movups xmm1, xmmword ptr [rcx + 0x10]
    movups xmm2, xmmword ptr [rcx + 0x20]
    movups xmm3, xmmword ptr [rcx + 0x30]
    movups xmm4, xmmword ptr [rcx + 0x40]
    movups xmm5, xmmword ptr [rcx + 0x50]
    ret

.global AsmXsaveWithXmm
AsmXsaveWithXmm:
    test rdx, rdx
    jz .Lxsave_with_xmm_go
    movups xmm0, xmmword ptr [rdx + 0x00]
    movups xmm1, xmmword ptr [rdx + 0x10]
    movups xmm2, xmmword ptr [rdx + 0x20]
    movups xmm3, xmmword ptr [rdx + 0x30]
    movups xmm4, xmmword ptr [rdx + 0x40]
    movups xmm5, xmmword ptr [rdx + 0x50]
.Lxsave_with_xmm_go:
    mov eax, 0xFFFFFFFF
    mov edx, 0xFFFFFFFF
    xsave64 [rcx]
    ret

.global AsmXsaveOptWithXmm
AsmXsaveOptWithXmm:
    test rdx, rdx
    jz .Lxsaveopt_with_xmm_go
    movups xmm0, xmmword ptr [rdx + 0x00]
    movups xmm1, xmmword ptr [rdx + 0x10]
    movups xmm2, xmmword ptr [rdx + 0x20]
    movups xmm3, xmmword ptr [rdx + 0x30]
    movups xmm4, xmmword ptr [rdx + 0x40]
    movups xmm5, xmmword ptr [rdx + 0x50]
.Lxsaveopt_with_xmm_go:
    mov eax, 0xFFFFFFFF
    mov edx, 0xFFFFFFFF
    xsaveopt64 [rcx]
    ret

.global AsmXsave
AsmXsave:
    mov eax, 0xFFFFFFFF
    mov edx, 0xFFFFFFFF
    xsave64 [rcx]
    ret

.global AsmXsaveOpt
AsmXsaveOpt:
    mov eax, 0xFFFFFFFF
    mov edx, 0xFFFFFFFF
    xsaveopt64 [rcx]
    ret

.global AsmXrstor
AsmXrstor:
    mov eax, 0xFFFFFFFF
    mov edx, 0xFFFFFFFF
    xrstor64 [rcx]
    ret

.global AsmGetCurrentCpuLocal
AsmGetCurrentCpuLocal:
    mov rax, qword ptr gs:[0]
    ret

.global AsmJumpToHigherHalf
AsmJumpToHigherHalf:
    mov rsp, rcx
    and rsp, -16
    sub rsp, 32
    call rdx
    ud2

.global AsmLoadGdtAndSegments
AsmLoadGdtAndSegments:
    lgdt [rcx]
    mov ds, r8w
    mov es, r8w
    mov fs, r8w
    mov gs, r8w
    mov ss, r8w
    movzx rax, dx
    lea r10, [rip + .Lreload_cs]
    push rax
    push r10
    retfq
.Lreload_cs:
    ltr r9w
    ret

.global AsmLoadIdt
AsmLoadIdt:
    lidt [rcx]
    ret

.global AsmGetImageBase
AsmGetImageBase:
    lea rax, [rip + __ImageBase]
    ret

.global AsmGetIsrStubTable
AsmGetIsrStubTable:
    lea rax, [rip + BasaltIsrStubTable]
    ret

.global AsmTriggerWriteRxFault
AsmTriggerWriteRxFault:
    mov byte ptr [rcx], 0x90
basalt_pf_resume:
    ret

.global AsmGetPfResumeRip
AsmGetPfResumeRip:
    lea rax, [rip + basalt_pf_resume]
    ret

.global AsmTriggerGpFault
AsmTriggerGpFault:
    mov rax, 0x0008000000000000
    mov rax, qword ptr [rax]
basalt_gp_resume:
    ret

.global AsmGetGpResumeRip
AsmGetGpResumeRip:
    lea rax, [rip + basalt_gp_resume]
    ret

.global AsmGetSyscallEntryAddr
AsmGetSyscallEntryAddr:
    lea rax, [rip + AsmSyscallEntry]
    ret

.global AsmGetCapTrampolineStart
AsmGetCapTrampolineStart:
    lea rax, [rip + BasaltCapTrampolineStart]
    ret

.global AsmGetCapTrampolineEnd
AsmGetCapTrampolineEnd:
    lea rax, [rip + BasaltCapTrampolineEnd]
    ret

.global AsmDispatchThread
AsmDispatchThread:
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    mov qword ptr gs:[0x30], rsp
    mov rax, rcx
    mov cr3, rdx
    mov rsp, qword ptr gs:[0x08]
    push qword ptr [rax + 0xA8]
    push qword ptr [rax + 0xA0]
    push qword ptr [rax + 0x98]
    push qword ptr [rax + 0x90]
    push qword ptr [rax + 0x88]
    mov rcx, qword ptr [rax + 0x08]
    mov rdx, qword ptr [rax + 0x10]
    mov rbx, qword ptr [rax + 0x18]
    mov rbp, qword ptr [rax + 0x20]
    mov rsi, qword ptr [rax + 0x28]
    mov rdi, qword ptr [rax + 0x30]
    mov r8,  qword ptr [rax + 0x38]
    mov r9,  qword ptr [rax + 0x40]
    mov r10, qword ptr [rax + 0x48]
    mov r11, qword ptr [rax + 0x50]
    mov r12, qword ptr [rax + 0x58]
    mov r13, qword ptr [rax + 0x60]
    mov r14, qword ptr [rax + 0x68]
    mov r15, qword ptr [rax + 0x70]
    mov rax, qword ptr [rax + 0x00]
    swapgs
    iretq

.global AsmReturnToCpuScheduler
AsmReturnToCpuScheduler:
    mov cr3, rdx
    mov rsp, qword ptr gs:[0x30]
    mov eax, ecx
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    ret

AsmSyscallEntry:
    swapgs
    mov qword ptr gs:[0x18], rsp
    mov rsp, qword ptr gs:[0x10]
    sub rsp, 256
    mov qword ptr [rsp + 0x00], rax
    mov qword ptr [rsp + 0x08], rdi
    mov qword ptr [rsp + 0x10], rsi
    mov qword ptr [rsp + 0x18], rdx
    mov qword ptr [rsp + 0x20], r10
    mov qword ptr [rsp + 0x28], r8
    mov qword ptr [rsp + 0x30], r9
    mov qword ptr [rsp + 0x38], rcx
    mov qword ptr [rsp + 0x40], r11
    mov rax, qword ptr gs:[0x18]
    mov qword ptr [rsp + 0x48], rax
    mov qword ptr [rsp + 0x50], rbx
    mov qword ptr [rsp + 0x58], rbp
    mov qword ptr [rsp + 0x60], r12
    mov qword ptr [rsp + 0x68], r13
    mov qword ptr [rsp + 0x70], r14
    mov qword ptr [rsp + 0x78], r15
    cld
    mov rcx, rsp
    mov rdx, qword ptr gs:[0x00]
    sub rsp, 32
    call BasaltSyscallFastDispatch
    add rsp, 32
    test eax, eax
    jnz .Lsyscall_fast_return
    mov qword ptr [rsp + 0x80], 0
    mov qword ptr [rsp + 0x88], 0
    mov qword ptr [rsp + 0x90], 0
    mov qword ptr [rsp + 0x98], 0
    movups xmmword ptr [rsp + 0xA0], xmm0
    movups xmmword ptr [rsp + 0xB0], xmm1
    movups xmmword ptr [rsp + 0xC0], xmm2
    movups xmmword ptr [rsp + 0xD0], xmm3
    movups xmmword ptr [rsp + 0xE0], xmm4
    movups xmmword ptr [rsp + 0xF0], xmm5
    mov rcx, rsp
    sub rsp, 32
    call BasaltSyscallDispatch
    add rsp, 32
    movups xmm0, xmmword ptr [rsp + 0xA0]
    movups xmm1, xmmword ptr [rsp + 0xB0]
    movups xmm2, xmmword ptr [rsp + 0xC0]
    movups xmm3, xmmword ptr [rsp + 0xD0]
    movups xmm4, xmmword ptr [rsp + 0xE0]
    movups xmm5, xmmword ptr [rsp + 0xF0]
    mov rdi, qword ptr [rsp + 0x08]
    mov rsi, qword ptr [rsp + 0x10]
    mov rbx, qword ptr [rsp + 0x50]
    mov rbp, qword ptr [rsp + 0x58]
    mov r12, qword ptr [rsp + 0x60]
    mov r13, qword ptr [rsp + 0x68]
    mov r14, qword ptr [rsp + 0x70]
    mov r15, qword ptr [rsp + 0x78]
    mov rax, qword ptr [rsp + 0x80]
    mov rdx, qword ptr [rsp + 0x88]
    mov r8,  qword ptr [rsp + 0x90]
    mov rcx, qword ptr [rsp + 0x38]
    mov r11, qword ptr [rsp + 0x40]
    and r11, 0x00240CD5
    or  r11, 0x00000202
    mov r9, rcx
    shr r9, 47
    test r9, r9
    jnz .Lsyscall_iret_return
    mov r9, qword ptr [rsp + 0x48]
    shr r9, 47
    test r9, r9
    jnz .Lsyscall_iret_return
    xor r10d, r10d
    mov rsp, qword ptr [rsp + 0x48]
    swapgs
    sysretq
.Lsyscall_fast_return:
    mov rax, qword ptr [rsp + 0x80]
    mov rdx, qword ptr [rsp + 0x88]
    mov r8,  qword ptr [rsp + 0x90]
    mov rcx, qword ptr [rsp + 0x38]
    mov r11, qword ptr [rsp + 0x40]
    and r11, 0x00240CD5
    or  r11, 0x00000202
    xor r9d, r9d
    xor r10d, r10d
    mov rsp, qword ptr [rsp + 0x48]
    swapgs
    sysretq
.Lsyscall_iret_return:
    mov r9, rcx
    shr r9, 47
    test r9, r9
    jz .Lsyscall_iret_rip_ok
    xor ecx, ecx
.Lsyscall_iret_rip_ok:
    mov r10, qword ptr [rsp + 0x48]
    mov rsp, qword ptr gs:[0x08]
    push 0x1B
    push r10
    push r11
    push 0x23
    push rcx
    xor r9d, r9d
    xor r10d, r10d
    swapgs
    iretq

BasaltCapTrampolineStart:
    syscall
    ret
BasaltCapTrampolineEnd:

BasaltTaskAPayloadStart:
    mov rbx, rdi
    mov rbp, rsi
    mov r15, 0x00007FFFFFFF0000

    mov rax, 0
    mov rdi, 4096
    xor esi, esi
    call r15
    test rax, rax
    jnz .Ltask_a_ud2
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
    jne .Ltask_a_ud2

    mov rax, 0
    mov rdi, 4096
    xor esi, esi
    syscall
    cmp rax, -6
    jne .Ltask_a_ud2

    mov rax, 1
    xor edi, edi
    mov rsi, r12
    mov rdx, 0x0000008000100000
    xor r10d, r10d
    mov r8, 4096
    mov r9, 3
    call r15
    test rax, rax
    jnz .Ltask_a_ud2

    mov rdi, 0x0000008000100000
    mov rax, 0xBA5A1702CAFEBEEF
    mov qword ptr [rdi], rax

    mov rax, 2
    mov rdi, r12
    mov rsi, 9
    call r15
    test rax, rax
    jnz .Ltask_a_ud2
    mov r13, rdx

    mov rax, 2
    mov rdi, r13
    mov rsi, 3
    call r15
    cmp rax, -3
    jne .Ltask_a_ud2

    mov rax, 1
    mov rdi, rbx
    mov rsi, r13
    mov rdx, 0x0000008000200000
    xor r10d, r10d
    mov r8, 4096
    mov r9, 1
    call r15
    test rax, rax
    jnz .Ltask_a_ud2

    mov rax, 1
    mov rdi, rbp
    mov rsi, r13
    mov rdx, 0x0000008000200000
    xor r10d, r10d
    mov r8, 4096
    mov r9, 1
    call r15
    test rax, rax
    jnz .Ltask_a_ud2

    mov rax, 1
    mov rdi, r14
    mov rsi, r13
    mov rdx, 0x0000008000200000
    xor r10d, r10d
    mov r8, 4096
    mov r9, 1
    call r15
    test rax, rax
    jnz .Ltask_a_ud2

    mov rax, 8
    call r15

    mov rax, 3
    mov rdi, r12
    xor esi, esi
    call r15
    test rax, rax
    jnz .Ltask_a_ud2

    mov rax, 1
    xor edi, edi
    mov rsi, r13
    mov rdx, 0x0000008000300000
    xor r10d, r10d
    mov r8, 4096
    mov r9, 1
    call r15
    cmp rax, -2
    jne .Ltask_a_ud2

    mov rax, 8
    call r15
.Ltask_a_ud2:
    ud2
BasaltTaskAPayloadEnd:

BasaltTaskBWritePayloadStart:
    mov rdi, 0x0000008000200000
    mov rax, qword ptr [rdi]
    mov rdx, 0xBA5A1702CAFEBEEF
    cmp rax, rdx
    jne .Ltask_bw_ud2
    mov qword ptr [rdi], 1
.Ltask_bw_ud2:
    ud2
BasaltTaskBWritePayloadEnd:

BasaltTaskBRevokePayloadStart:
    mov r15, 0x00007FFFFFFF0000
    mov r12, 0x0000008000200000
    mov rax, qword ptr [r12]
    mov rdx, 0xBA5A1702CAFEBEEF
    cmp rax, rdx
    jne .Ltask_br_ud2
    mov rax, 8
    call r15
BasaltTaskBRevokeFaultInstr:
    mov rax, qword ptr [r12]
.Ltask_br_ud2:
    ud2
BasaltTaskBRevokePayloadEnd:

BasaltPeTestCodeStart:
    mov r15, 0x00007FFFFFFF0000
    mov r12, rdi
    mov r13, rsi
    mov rax, 0x0000000140002000
    mov rdx, qword ptr [rax]
    mov r8, 0x5445535450453332
    cmp rdx, r8
    jne .Lpe_test_ud2
    inc rdx
    mov rax, 0x0000000140003000
    mov qword ptr [rax], rdx
    mov rax, 0x0000000140004000
    cmp qword ptr [rax], 0
    jne .Lpe_test_ud2
    mov rax, 0x1122334455667788
    movq xmm3, rax
    mov rax, 8
    call r15
    movq rcx, xmm3
    mov rax, 0x1122334455667788
    cmp rcx, rax
    jne .Lpe_test_ud2
    mov rax, 0x0000000140003008
    mov qword ptr [rax], 1
    mov rax, 8
    call r15
    cmp r12, 1
    je .Lpe_null_fault
    cmp r12, 2
    je .Lpe_stack_guard_fault
    mov rax, 8
    call r15
.Lpe_null_fault:
    xor eax, eax
    mov rax, qword ptr [rax]
    ud2
.Lpe_stack_guard_fault:
    mov rax, qword ptr [r13]
    ud2
.Lpe_test_ud2:
    ud2
BasaltPeTestCodeEnd:

.p2align 4
BasaltApTrampolineStart:
.code16
    cli
    cld
    mov ax, cs
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x0E00
    movzx ebx, ax
    shl ebx, 4
    .byte 0x66
    lgdt [0x0F00]
    mov eax, cr0
    or al, 1
    mov cr0, eax
    .byte 0x66
    ljmp dword ptr [0x0F08]
.p2align 3
BasaltApTrampolinePm32:
.code32
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
    mov eax, dword ptr [ebx + 0x0F40]
    mov cr3, eax
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x00000901
    wrmsr
    mov eax, cr0
    and eax, 0x9FFFFFF3
    or eax, 0x80010023
    mov cr0, eax
    ljmp fword ptr [ebx + 0x0F10]
.p2align 3
BasaltApTrampolineLm64:
.code64
    mov ebx, ebx
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor eax, eax
    mov fs, ax
    mov gs, ax
    mov rax, qword ptr [rbx + 0x0F40]
    mov cr3, rax
    mov rsp, qword ptr [rbx + 0x0F48]
    and rsp, -16
    mov rax, qword ptr [rbx + 0x0F60]
    mov cr4, rax
    mov rax, qword ptr [rbx + 0x0F68]
    test rax, rax
    jz .Lap_skip_xsetbv
    mov rdx, rax
    shr rdx, 32
    xor ecx, ecx
    xsetbv
.Lap_skip_xsetbv:
    mov ecx, dword ptr [rbx + 0x0F58]
    mov rdx, 0xFFFF800000000000
    mov dword ptr [rbx + rdx + 0x0F5C], 1
    mov rax, qword ptr [rbx + 0x0F50]
    sub rsp, 32
    call rax
.Lap_tramp_halt:
    cli
    hlt
    jmp .Lap_tramp_halt
BasaltApTrampolineEnd:

.p2align 4
BasaltSmpAvx2CodeStart:
    sub rsp, 136
    mov rbp, rdi
    mov rbx, rsi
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
    vmovdqu ymm0, ymmword ptr [rsp + 0]
    mov qword ptr [rsp + 32], 0x101
    mov qword ptr [rsp + 40], 0x203
    mov qword ptr [rsp + 48], 0x405
    mov qword ptr [rsp + 56], 0x807
    vmovdqu ymm4, ymmword ptr [rsp + 32]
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
    vmovdqu ymm7, ymmword ptr [rsp + 64]
    mov rdx, 0xDEADBEEFCAFEBABE
    mov r13, rax
    xor r13, rdx
    mov rdx, 0x0F0E0D0C0B0A0908
    mov r14, rax
    add r14, rdx
    xor r12d, r12d
.Lavx_chunk:
    mov ecx, 4096
.Lavx_inner:
    vpaddq ymm0, ymm0, ymm4
    add r8, 0x101
    add r9, 0x203
    add r10, 0x405
    add r11, 0x807
    dec ecx
    jnz .Lavx_inner
    vmovdqu ymmword ptr [rsp + 0], ymm0
    cmp qword ptr [rsp + 0], r8
    jne .Lavx_fail
    cmp qword ptr [rsp + 8], r9
    jne .Lavx_fail
    cmp qword ptr [rsp + 16], r10
    jne .Lavx_fail
    cmp qword ptr [rsp + 24], r11
    jne .Lavx_fail
    vmovdqu ymmword ptr [rsp + 96], ymm7
    mov rax, qword ptr [rsp + 64]
    cmp rax, qword ptr [rsp + 96]
    jne .Lavx_fail
    mov rax, qword ptr [rsp + 72]
    cmp rax, qword ptr [rsp + 104]
    jne .Lavx_fail
    mov rax, qword ptr [rsp + 80]
    cmp rax, qword ptr [rsp + 112]
    jne .Lavx_fail
    mov rax, qword ptr [rsp + 88]
    cmp rax, qword ptr [rsp + 120]
    jne .Lavx_fail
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
    jne .Lavx_fail
    mov rdx, 0x0F0E0D0C0B0A0908
    mov rcx, rax
    add rcx, rdx
    cmp r14, rcx
    jne .Lavx_fail
    inc r12
    test ebp, 0x80000000
    jnz .Lavx_sole_check
    cmp r12, 16
    jb .Lavx_chunk
    cmp dword ptr [rbx + 0], 0
    je .Lavx_chunk
    mov eax, ebp
    and eax, 0x1F
    mov byte ptr [rbx + 64 + rax], 1
    lock inc dword ptr [rbx + 4]
.Lavx_done_yield:
    mov rax, 8
    call r15
    jmp .Lavx_done_yield
.Lavx_sole_check:
    cmp r12, 64
    jb .Lavx_chunk
    mov dword ptr [rbx + 8], 1
.Lavx_sole_yield:
    mov rax, 8
    call r15
    jmp .Lavx_sole_yield
.Lavx_fail:
    ud2
BasaltSmpAvx2CodeEnd:

.p2align 4
BasaltSmpTlbCodeStart:
    mov r15, 0x00007FFFFFFF0000
    mov r12, 0x0000008000600000
    mov r13, rdi
    mov r14, rsi
    mov rax, qword ptr [r12]
    mov rdx, 0xBA5A173ACAFEBEEF
    cmp rax, rdx
    jne .Ltlb_fail
    lock inc dword ptr [r14 + 0]
.Ltlb_wait_revoke:
    pause
    cmp dword ptr [r14 + 4], 0
    je .Ltlb_wait_revoke
    test r13, r13
    jz .Ltlb_fault_worker
    lock inc dword ptr [r14 + 8]
.Ltlb_sibling_park:
    mov rax, 8
    call r15
    jmp .Ltlb_sibling_park
.Ltlb_fault_worker:
    pause
    cmp dword ptr [r14 + 12], 0
    je .Ltlb_fault_worker
    mov rax, qword ptr [r12]
.Ltlb_fail:
    ud2
BasaltSmpTlbCodeEnd:

.macro CHECK_YMM_LANE reg, off
    vmovdqu ymmword ptr [rsp + 512], \reg
    mov rax, qword ptr [rsp + 512]
    cmp rax, qword ptr [rsp + \off + 0]
    jne .Lvtl_fail
    mov rax, qword ptr [rsp + 520]
    cmp rax, qword ptr [rsp + \off + 8]
    jne .Lvtl_fail
    mov rax, qword ptr [rsp + 528]
    cmp rax, qword ptr [rsp + \off + 16]
    jne .Lvtl_fail
    mov rax, qword ptr [rsp + 536]
    cmp rax, qword ptr [rsp + \off + 24]
    jne .Lvtl_fail
.endm

.p2align 4
BasaltVectorTlsCodeStart:
    sub rsp, 552
    mov r12, rdi
    mov r13, rsi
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
.Lvtl_fill:
    mov qword ptr [rsp + rcx * 8], rax
    add rax, rdx
    inc ecx
    cmp ecx, 64
    jb .Lvtl_fill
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
    wrfsbase r14
    wrgsbase rbp
    mov ebx, 24
.Lvtl_loop:
    mov rax, 15
    call r15
    mov ecx, 8192
.Lvtl_spin:
    pause
    dec ecx
    jnz .Lvtl_spin
    mov rax, 8
    xor edi, edi
    call r15
    rdfsbase rax
    cmp rax, r14
    jne .Lvtl_fail
    rdgsbase rax
    cmp rax, rbp
    jne .Lvtl_fail
    CHECK_YMM_LANE ymm0,  0
    CHECK_YMM_LANE ymm1,  32
    CHECK_YMM_LANE ymm2,  64
    CHECK_YMM_LANE ymm3,  96
    CHECK_YMM_LANE ymm4,  128
    CHECK_YMM_LANE ymm5,  160
    CHECK_YMM_LANE ymm6,  192
    CHECK_YMM_LANE ymm7,  224
    CHECK_YMM_LANE ymm8,  256
    CHECK_YMM_LANE ymm9,  288
    CHECK_YMM_LANE ymm10, 320
    CHECK_YMM_LANE ymm11, 352
    CHECK_YMM_LANE ymm12, 384
    CHECK_YMM_LANE ymm13, 416
    CHECK_YMM_LANE ymm14, 448
    CHECK_YMM_LANE ymm15, 480
    dec ebx
    jnz .Lvtl_loop
    lock inc dword ptr [r13 + 0]
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
.Lvtl_fail:
    lock inc dword ptr [r13 + 4]
    ud2
BasaltVectorTlsCodeEnd:

.global AsmGetTaskAPayloadStart
AsmGetTaskAPayloadStart:
    lea rax, [rip + BasaltTaskAPayloadStart]
    ret

.global AsmGetTaskAPayloadEnd
AsmGetTaskAPayloadEnd:
    lea rax, [rip + BasaltTaskAPayloadEnd]
    ret

.global AsmGetTaskBWritePayloadStart
AsmGetTaskBWritePayloadStart:
    lea rax, [rip + BasaltTaskBWritePayloadStart]
    ret

.global AsmGetTaskBWritePayloadEnd
AsmGetTaskBWritePayloadEnd:
    lea rax, [rip + BasaltTaskBWritePayloadEnd]
    ret

.global AsmGetTaskBRevokePayloadStart
AsmGetTaskBRevokePayloadStart:
    lea rax, [rip + BasaltTaskBRevokePayloadStart]
    ret

.global AsmGetTaskBRevokePayloadEnd
AsmGetTaskBRevokePayloadEnd:
    lea rax, [rip + BasaltTaskBRevokePayloadEnd]
    ret

.global AsmGetTaskBRevokeFaultOffset
AsmGetTaskBRevokeFaultOffset:
    lea rax, [rip + BasaltTaskBRevokeFaultInstr]
    lea rdx, [rip + BasaltTaskBRevokePayloadStart]
    sub rax, rdx
    ret

.global AsmGetPeTestCodeStart
AsmGetPeTestCodeStart:
    lea rax, [rip + BasaltPeTestCodeStart]
    ret

.global AsmGetPeTestCodeEnd
AsmGetPeTestCodeEnd:
    lea rax, [rip + BasaltPeTestCodeEnd]
    ret

.global AsmGetApTrampolineStart
AsmGetApTrampolineStart:
    lea rax, [rip + BasaltApTrampolineStart]
    ret

.global AsmGetApTrampolineEnd
AsmGetApTrampolineEnd:
    lea rax, [rip + BasaltApTrampolineEnd]
    ret

.global AsmGetApTrampolinePm32Offset
AsmGetApTrampolinePm32Offset:
    lea rax, [rip + BasaltApTrampolinePm32]
    lea rdx, [rip + BasaltApTrampolineStart]
    sub rax, rdx
    ret

.global AsmGetApTrampolineLm64Offset
AsmGetApTrampolineLm64Offset:
    lea rax, [rip + BasaltApTrampolineLm64]
    lea rdx, [rip + BasaltApTrampolineStart]
    sub rax, rdx
    ret

.global AsmGetSmpAvx2CodeStart
AsmGetSmpAvx2CodeStart:
    lea rax, [rip + BasaltSmpAvx2CodeStart]
    ret

.global AsmGetSmpAvx2CodeEnd
AsmGetSmpAvx2CodeEnd:
    lea rax, [rip + BasaltSmpAvx2CodeEnd]
    ret

.global AsmGetSmpTlbCodeStart
AsmGetSmpTlbCodeStart:
    lea rax, [rip + BasaltSmpTlbCodeStart]
    ret

.global AsmGetSmpTlbCodeEnd
AsmGetSmpTlbCodeEnd:
    lea rax, [rip + BasaltSmpTlbCodeEnd]
    ret

.global AsmGetVectorTlsCodeStart
AsmGetVectorTlsCodeStart:
    lea rax, [rip + BasaltVectorTlsCodeStart]
    ret

.global AsmGetVectorTlsCodeEnd
AsmGetVectorTlsCodeEnd:
    lea rax, [rip + BasaltVectorTlsCodeEnd]
    ret

.p2align 4
BasaltStage4AdvCodeStart:
    mov r15, 0x00007FFFFFFF0000
    mov r13, rsi
    cmp rdi, 1
    je .Ls4_adv_bad_rsp
    cmp rdi, 2
    je .Ls4_adv_bad_rip
    cmp rdi, 3
    je .Ls4_adv_nonpico_reg
    cmp rdi, 4
    je .Ls4_adv_revoked_tf
    ud2
.Ls4_adv_bad_rsp:
    mov rbx, rsp
    mov rsp, 0xDEADBEEFCAFE0000
    mov rax, 999
    xor edi, edi
    syscall
    mov rsp, rbx
    cmp rax, -6
    jne .Ls4_adv_fail
    mov qword ptr [r13], 1
    jmp .Ls4_adv_exit
.Ls4_adv_bad_rip:
    mov rax, 0xDEADBEEFCAFE0000
    jmp rax
.Ls4_adv_nonpico_reg:
    mov rax, 11
    mov rdi, 0x0000008000000000
    mov rsi, r13
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    call r15
    cmp rax, -3
    jne .Ls4_adv_fail
    mov qword ptr [r13], 1
    jmp .Ls4_adv_exit
.Ls4_adv_revoked_tf:
    mov rax, 11
    mov rdi, 0x0000008000000000
    mov rsi, r14
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    call r15
    test rax, rax
    jnz .Ls4_adv_fail
    mov rax, 8
    xor edi, edi
    call r15
    mov rax, 42
    syscall
    cmp rax, -7
    jne .Ls4_adv_fail
    mov qword ptr [r13], 1
    jmp .Ls4_adv_exit
.Ls4_adv_fail:
    mov eax, 0xDEAD0004
    mov qword ptr [r13], rax
.Ls4_adv_exit:
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
    ud2
BasaltStage4AdvCodeEnd:

.global AsmGetStage4AdvCodeStart
AsmGetStage4AdvCodeStart:
    lea rax, [rip + BasaltStage4AdvCodeStart]
    ret

.global AsmGetStage4AdvCodeEnd
AsmGetStage4AdvCodeEnd:
    lea rax, [rip + BasaltStage4AdvCodeEnd]
    ret

.p2align 4
BasaltStage5ProbeCodeStart:
    mov r12, rdi
    mov r13, rsi
    mov r15, 0x00007FFFFFFF0000
    cmp r12, 1
    je .Ls5_probe_iommu_req
    cmp r12, 2
    je .Ls5_probe_msix_write
    jmp .Ls5_probe_exit

.Ls5_probe_iommu_req:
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
    jmp .Ls5_probe_exit

.Ls5_probe_msix_write:
    mov dword ptr [r13], 0xFEE00000
    ud2

.Ls5_probe_exit:
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    call r15
    ud2
BasaltStage5ProbeCodeEnd:

.global AsmGetStage5ProbeCodeStart
AsmGetStage5ProbeCodeStart:
    lea rax, [rip + BasaltStage5ProbeCodeStart]
    ret

.global AsmGetStage5ProbeCodeEnd
AsmGetStage5ProbeCodeEnd:
    lea rax, [rip + BasaltStage5ProbeCodeEnd]
    ret

.global AsmQemuExit
AsmQemuExit:
    mov al, cl
    mov dx, 0xF4
    out dx, al
.Lhalt_forever:
    cli
    hlt
    jmp .Lhalt_forever

.global AsmHaltLoop
AsmHaltLoop:
    cli
    hlt
    jmp AsmHaltLoop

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
    mov al, 0x21
    mov dx, 0xF4
    out dx, al
    cli
    hlt
    jmp RhpFallbackFailFast

.global memset
memset:
    push rdi
    mov r9, rcx
    mov rdi, rcx
    mov rcx, r8
    mov al, dl
    cld
    rep stosb
    mov rax, r9
    pop rdi
    ret

.global memcpy
memcpy:
    push rdi
    push rsi
    mov rax, rcx
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    cld
    rep movsb
    pop rsi
    pop rdi
    ret

.global memmove
memmove:
    push rdi
    push rsi
    mov rax, rcx
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    cmp rdi, rsi
    jbe .Lmemmove_fwd
    lea rdi, [rdi + rcx - 1]
    lea rsi, [rsi + rcx - 1]
    std
    rep movsb
    cld
    jmp .Lmemmove_done
.Lmemmove_fwd:
    cld
    rep movsb
.Lmemmove_done:
    pop rsi
    pop rdi
    ret

isr_common_stub:
    push r15
    push r14
    push r13
    push r12
    push r11
    push r10
    push r9
    push r8
    push rdi
    push rsi
    push rbp
    push rbx
    push rdx
    push rcx
    push rax
    xor r12d, r12d
    test byte ptr [rsp + 144], 3
    jnz .Lisr_do_swapgs
    mov rax, qword ptr [rsp + 120]
    cmp rax, 2
    je .Lisr_check_ist_gs
    cmp rax, 8
    je .Lisr_check_ist_gs
    cmp rax, 18
    jne .Lisr_from_ring0
.Lisr_check_ist_gs:
    mov rdx, qword ptr [rsp + 176]
    test rdx, rdx
    jz .Lisr_from_ring0
    rdgsbase rax
    cmp rax, rdx
    je .Lisr_from_ring0
.Lisr_do_swapgs:
    swapgs
    mov r12d, 1
.Lisr_from_ring0:
    sub rsp, 96
    movups xmmword ptr [rsp + 0x00], xmm0
    movups xmmword ptr [rsp + 0x10], xmm1
    movups xmmword ptr [rsp + 0x20], xmm2
    movups xmmword ptr [rsp + 0x30], xmm3
    movups xmmword ptr [rsp + 0x40], xmm4
    movups xmmword ptr [rsp + 0x50], xmm5
    cld
    lea rcx, [rsp + 96]
    mov rdx, rsp
    sub rsp, 32
    call BasaltTrapDispatch
    add rsp, 32
    movups xmm0, xmmword ptr [rsp + 0x00]
    movups xmm1, xmmword ptr [rsp + 0x10]
    movups xmm2, xmmword ptr [rsp + 0x20]
    movups xmm3, xmmword ptr [rsp + 0x30]
    movups xmm4, xmmword ptr [rsp + 0x40]
    movups xmm5, xmmword ptr [rsp + 0x50]
    add rsp, 96
    test r12d, r12d
    jz .Lisr_to_ring0
    swapgs
.Lisr_to_ring0:
    pop rax
    pop rcx
    pop rdx
    pop rbx
    pop rbp
    pop rsi
    pop rdi
    pop r8
    pop r9
    pop r10
    pop r11
    pop r12
    pop r13
    pop r14
    pop r15
    add rsp, 16
    iretq

.altmacro
.macro EMIT_ISR_STUB num
.p2align 4
isr_stub_\num:
.if (\num == 8) || (\num == 10) || (\num == 11) || (\num == 12) || (\num == 13) || (\num == 14) || (\num == 17) || (\num == 21) || (\num == 29) || (\num == 30)
.else
    push 0
.endif
    push \num
    jmp isr_common_stub
.endm

.macro EMIT_ISR_PTR num
    .quad isr_stub_\num
.endm

.set vec, 0
.rept 256
    EMIT_ISR_STUB %vec
    .set vec, vec + 1
.endr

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

.p2align 3
.global BasaltIsrStubTable
BasaltIsrStubTable:
.set vec, 0
.rept 256
    EMIT_ISR_PTR %vec
    .set vec, vec + 1
.endr
