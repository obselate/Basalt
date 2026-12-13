.intel_syntax noprefix
.text

.extern BasaltTrapDispatch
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

.global AsmInvlpg
AsmInvlpg:
    invlpg [rcx]
    ret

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

.global AsmSetSyscallStackTop
AsmSetSyscallStackTop:
    mov qword ptr [rip + BasaltSyscallStackTop], rcx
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

.global AsmEnterRing3
AsmEnterRing3:
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    mov qword ptr [rip + BasaltKernelRunnerRsp], rsp
    mov rax, rcx
    mov cr3, rdx
    push 0x1B
    push qword ptr [rax + 0x08]
    push qword ptr [rax + 0x10]
    push 0x23
    push qword ptr [rax + 0x00]
    mov rdi, qword ptr [rax + 0x18]
    mov rsi, qword ptr [rax + 0x20]
    mov rbx, qword ptr [rax + 0x28]
    mov rbp, qword ptr [rax + 0x30]
    mov r12, qword ptr [rax + 0x38]
    mov r13, qword ptr [rax + 0x40]
    mov r14, qword ptr [rax + 0x48]
    mov r15, qword ptr [rax + 0x50]
    xor eax, eax
    iretq

.global AsmReturnToKernelRunner
AsmReturnToKernelRunner:
    mov cr3, rdx
    mov rsp, qword ptr [rip + BasaltKernelRunnerRsp]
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
    mov qword ptr [rip + BasaltScratchUserRsp], rsp
    mov rsp, qword ptr [rip + BasaltSyscallStackTop]
    sub rsp, 160
    mov qword ptr [rsp + 0x00], rax
    mov qword ptr [rsp + 0x08], rdi
    mov qword ptr [rsp + 0x10], rsi
    mov qword ptr [rsp + 0x18], rdx
    mov qword ptr [rsp + 0x20], r10
    mov qword ptr [rsp + 0x28], r8
    mov qword ptr [rsp + 0x30], r9
    mov qword ptr [rsp + 0x38], rcx
    mov qword ptr [rsp + 0x40], r11
    mov rax, qword ptr [rip + BasaltScratchUserRsp]
    mov qword ptr [rsp + 0x48], rax
    mov qword ptr [rsp + 0x50], rbx
    mov qword ptr [rsp + 0x58], rbp
    mov qword ptr [rsp + 0x60], r12
    mov qword ptr [rsp + 0x68], r13
    mov qword ptr [rsp + 0x70], r14
    mov qword ptr [rsp + 0x78], r15
    mov qword ptr [rsp + 0x80], 0
    mov qword ptr [rsp + 0x88], 0
    mov qword ptr [rsp + 0x90], 0
    mov qword ptr [rsp + 0x98], 0
    cld
    mov rcx, rsp
    sub rsp, 32
    call BasaltSyscallDispatch
    add rsp, 32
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
    mov rsp, qword ptr [rsp + 0x48]
    sysretq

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
    cld
    mov rcx, rsp
    sub rsp, 32
    call BasaltTrapDispatch
    add rsp, 32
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

.section .bss,"bw"
.p2align 3
BasaltKernelRunnerRsp:
    .quad 0
BasaltSyscallStackTop:
    .quad 0
BasaltScratchUserRsp:
    .quad 0
