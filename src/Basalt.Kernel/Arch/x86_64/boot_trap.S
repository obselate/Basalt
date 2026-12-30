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

.global AsmOutWord
AsmOutWord:
    mov ax, dx
    mov dx, cx
    out dx, ax
    ret

.global AsmInWord
AsmInWord:
    mov dx, cx
    xor eax, eax
    in ax, dx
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

.global AsmInvpcid
AsmInvpcid:
    sub rsp, 16
    mov qword ptr [rsp + 0], rdx
    mov qword ptr [rsp + 8], r8
    invpcid rcx, xmmword ptr [rsp]
    add rsp, 16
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

.global AsmAtomicFetchAddU64
AsmAtomicFetchAddU64:
    mov rax, rdx
    lock xadd qword ptr [rcx], rax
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
    mov eax, 64
    bsf rcx, rcx
    cmovnz rax, rcx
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

.global AsmFxsaveWithXmm
AsmFxsaveWithXmm:
    test rdx, rdx
    jz .Lfxsave_with_xmm_go
    movups xmm0, xmmword ptr [rdx + 0x00]
    movups xmm1, xmmword ptr [rdx + 0x10]
    movups xmm2, xmmword ptr [rdx + 0x20]
    movups xmm3, xmmword ptr [rdx + 0x30]
    movups xmm4, xmmword ptr [rdx + 0x40]
    movups xmm5, xmmword ptr [rdx + 0x50]
.Lfxsave_with_xmm_go:
    fxsave64 [rcx]
    ret

.global AsmFxsave
AsmFxsave:
    fxsave64 [rcx]
    ret

.global AsmFxrstor
AsmFxrstor:
    fxrstor64 [rcx]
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

.global AsmGetKptiTextStart
AsmGetKptiTextStart:
    lea rax, [rip + BasaltKptiTextStart]
    ret

.global AsmGetKptiTextEnd
AsmGetKptiTextEnd:
    lea rax, [rip + BasaltKptiTextEnd]
    ret

BasaltCapTrampolineStart:
    syscall
    ret
BasaltCapTrampolineEnd:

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

.global AsmTryRdRand64
AsmTryRdRand64:
    mov edx, 10
.L_rdrand_retry:
    rdrand rax
    jc .L_rdrand_ok
    pause
    dec edx
    jnz .L_rdrand_retry
    xor eax, eax
    ret
.L_rdrand_ok:
    mov qword ptr [rcx], rax
    mov eax, 1
    ret

.global AsmTryRdSeed64
AsmTryRdSeed64:
    mov edx, 10
.L_rdseed_retry:
    rdseed rax
    jc .L_rdseed_ok
    pause
    dec edx
    jnz .L_rdseed_retry
    xor eax, eax
    ret
.L_rdseed_ok:
    mov qword ptr [rcx], rax
    mov eax, 1
    ret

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

.p2align 12
BasaltKptiTextStart:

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
    mov r10, rdx
    mov rax, rcx
    mov rsp, qword ptr gs:[0x08]
    push qword ptr [rax + 0xA8]
    push qword ptr [rax + 0xA0]
    push qword ptr [rax + 0x98]
    push qword ptr [rax + 0x90]
    push qword ptr [rax + 0x88]
    push qword ptr [rax + 0x00]
    push qword ptr [rax + 0x48]
    mov rcx, qword ptr [rax + 0x08]
    mov rdx, qword ptr [rax + 0x10]
    mov rbx, qword ptr [rax + 0x18]
    mov rbp, qword ptr [rax + 0x20]
    mov rsi, qword ptr [rax + 0x28]
    mov rdi, qword ptr [rax + 0x30]
    mov r8,  qword ptr [rax + 0x38]
    mov r9,  qword ptr [rax + 0x40]
    mov r11, qword ptr [rax + 0x50]
    mov r12, qword ptr [rax + 0x58]
    mov r13, qword ptr [rax + 0x60]
    mov r14, qword ptr [rax + 0x68]
    mov r15, qword ptr [rax + 0x70]
    mov cr3, r10
    pop r10
    pop rax
    cmp byte ptr gs:[0xB1], 0
    jz .Lskip_verw_dispatch
    verw word ptr gs:[0xB2]
.Lskip_verw_dispatch:
    swapgs
    iretq

.global AsmReturnToCpuScheduler
AsmReturnToCpuScheduler:
    xor eax, eax
    mov qword ptr gs:[0x80], rax
    mov qword ptr gs:[0x88], rax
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
    mov rsp, qword ptr gs:[0x80]
    test rsp, rsp
    jz .Lsyscall_kpti_enter_skip
    mov cr3, rsp
.Lsyscall_kpti_enter_skip:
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
    mov rsp, qword ptr [rsp + 0x48]
    mov r9, qword ptr gs:[0x88]
    test r9, r9
    jz .Lsyscall_kpti_exit_skip
    mov cr3, r9
.Lsyscall_kpti_exit_skip:
    xor r9d, r9d
    xor r10d, r10d
    cmp byte ptr gs:[0xB1], 0
    jz .Lskip_verw_sysret
    verw word ptr gs:[0xB2]
.Lskip_verw_sysret:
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
    mov rsp, qword ptr [rsp + 0x48]
    mov r9, qword ptr gs:[0x88]
    test r9, r9
    jz .Lsyscall_fast_kpti_exit_skip
    mov cr3, r9
.Lsyscall_fast_kpti_exit_skip:
    xor r9d, r9d
    xor r10d, r10d
    cmp byte ptr gs:[0xB1], 0
    jz .Lskip_verw_sysret_fast
    verw word ptr gs:[0xB2]
.Lskip_verw_sysret_fast:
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
    mov r9, qword ptr gs:[0x88]
    test r9, r9
    jz .Lsyscall_iret_kpti_exit_skip
    mov cr3, r9
.Lsyscall_iret_kpti_exit_skip:
    xor r9d, r9d
    xor r10d, r10d
    cmp byte ptr gs:[0xB1], 0
    jz .Lskip_verw_sysret_iret
    verw word ptr gs:[0xB2]
.Lskip_verw_sysret_iret:
    swapgs
    iretq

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
    cmp qword ptr [rsp + 176], 0
    je .Lisr_from_ring0
    mov ecx, 0xC0000101
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, qword ptr [rsp + 176]
    je .Lisr_from_ring0
.Lisr_do_swapgs:
    swapgs
    mov r12d, 1
.Lisr_from_ring0:
    xor r13d, r13d
    mov rbx, qword ptr gs:[0x80]
    test rbx, rbx
    jz .Lisr_kpti_enter_skip
    mov rax, cr3
    mov rdx, qword ptr gs:[0x88]
    btr rdx, 63
    cmp rax, rdx
    jne .Lisr_kpti_enter_skip
    mov r13d, 1
    mov cr3, rbx
.Lisr_kpti_enter_skip:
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
    test r13d, r13d
    jz .Lisr_kpti_exit_skip
    mov rax, qword ptr gs:[0x88]
    test rax, rax
    jz .Lisr_kpti_exit_skip
    mov cr3, rax
.Lisr_kpti_exit_skip:
    test r12d, r12d
    jz .Lisr_to_ring0
    cmp byte ptr gs:[0xB1], 0
    jz .Lskip_verw_isr
    verw word ptr gs:[0xB2]
.Lskip_verw_isr:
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

.p2align 12
BasaltKptiTextEnd:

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
