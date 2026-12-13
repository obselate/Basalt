.intel_syntax noprefix
.text

.extern BasaltTrapDispatch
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
