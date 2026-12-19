.intel_syntax noprefix

.text

.extern basalt_pal_main
.extern basalt_pal_thread_entry_c
.extern basalt_pal_exit_process

.global PalStart
PalStart:
    mov r12, rdi
    mov r13, rsi
    and rsp, -16
    sub rsp, 48
    mov rax, 0
    mov rdi, 262144
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov r11, 0x00007FFFFFFF0000
    call r11
    test rax, rax
    jnz .Lpal_boot_fail
    mov r14, rdx
    mov rax, 1
    xor edi, edi
    mov rsi, r14
    mov rdx, 0x000001FFF0000000
    xor r10d, r10d
    mov r8, 262144
    mov r9, 3
    mov r11, 0x00007FFFFFFF0000
    call r11
    test rax, rax
    jnz .Lpal_boot_fail
    mov r15, rdx
    lea rax, [r15 + 262144]
    mov rsp, rax
    and rsp, -16
    sub rsp, 32
    mov rcx, r12
    mov rdx, r13
    mov r8, rax
    mov r9, r15
    call basalt_pal_main
    mov ecx, eax
    call basalt_pal_exit_process
.Lpal_boot_fail:
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
.Lpal_trap:
    ud2

.global PalThreadTrampoline
PalThreadTrampoline:
    mov r12, rdi
    mov rax, qword ptr [r12 + 32]
    mov rsp, rax
    and rsp, -16
    sub rsp, 32
    mov rcx, r12
    call basalt_pal_thread_entry_c
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
    ud2

.global PalSetTeb
PalSetTeb:
    .byte 0xF3, 0x48, 0x0F, 0xAE, 0xD9
    ret

.global PalGetTeb
PalGetTeb:
    mov rax, qword ptr gs:[0x30]
    ret

.global SipSyscall6
SipSyscall6:
    push rbx
    push rdi
    push rsi
    push r12
    mov rax, rcx
    mov rdi, rdx
    mov rsi, r8
    mov rdx, r9
    mov r10, qword ptr [rsp + 72]
    mov r8,  qword ptr [rsp + 80]
    mov r9,  qword ptr [rsp + 88]
    mov rbx, qword ptr [rsp + 96]
    mov r12, qword ptr [rsp + 104]
    mov r11, 0x00007FFFFFFF0000
    call r11
    test rbx, rbx
    jz .Lpal_skip_out0
    mov qword ptr [rbx], rdx
.Lpal_skip_out0:
    test r12, r12
    jz .Lpal_skip_out1
    mov qword ptr [r12], r8
.Lpal_skip_out1:
    pop r12
    pop rsi
    pop rdi
    pop rbx
    ret

.global SipFastRingSignal
SipFastRingSignal:
    push rdi
    mov rax, 5
    mov rdi, rcx
    mov r11, 0x00007FFFFFFF0000
    call r11
    pop rdi
    ret

.global SipFastChannelPoll
SipFastChannelPoll:
    push rdi
    push rsi
    mov rax, 9
    xor edi, edi
    mov rsi, rcx
    mov edx, 1
    xor r10d, r10d
    xor r8d, r8d
    mov r11, 0x00007FFFFFFF0000
    call r11
    pop rsi
    pop rdi
    ret

.global SipVolatileReadU64
SipVolatileReadU64:
    mov rax, qword ptr [rcx]
    ret

.global SipVolatileWriteU64
SipVolatileWriteU64:
    mov qword ptr [rcx], rdx
    ret

.global SipVolatileReadU32
SipVolatileReadU32:
    mov eax, dword ptr [rcx]
    ret

.global SipVolatileWriteU32
SipVolatileWriteU32:
    mov dword ptr [rcx], edx
    ret

.global SipVolatileReadU16
SipVolatileReadU16:
    movzx eax, word ptr [rcx]
    ret

.global SipVolatileWriteU16
SipVolatileWriteU16:
    mov word ptr [rcx], dx
    ret

.global SipVolatileReadU8
SipVolatileReadU8:
    movzx eax, byte ptr [rcx]
    ret

.global SipVolatileWriteU8
SipVolatileWriteU8:
    mov byte ptr [rcx], dl
    ret

.global SipAtomicAddU64
SipAtomicAddU64:
    mov rax, rdx
    lock xadd qword ptr [rcx], rax
    ret

.global SipAtomicCmpXchgU32
SipAtomicCmpXchgU32:
    mov eax, edx
    lock cmpxchg dword ptr [rcx], r8d
    ret

.global SipMemCopy
SipMemCopy:
    push rdi
    push rsi
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    cld
    rep movsb
    pop rsi
    pop rdi
    ret

.global SipMemZero
SipMemZero:
    push rdi
    mov rdi, rcx
    xor eax, eax
    mov rcx, rdx
    cld
    rep stosb
    pop rdi
    ret

.global SipMemSet
SipMemSet:
    push rdi
    mov rdi, rcx
    mov eax, edx
    mov rcx, r8
    cld
    rep stosb
    pop rdi
    ret

.global SipFillU32
SipFillU32:
    push rdi
    mov rdi, rcx
    mov eax, edx
    mov edx, eax
    shl rdx, 32
    or rax, rdx
    mov rcx, r8
    shr rcx, 1
    cld
    rep stosq
    test r8, 1
    jz .Lpal_fill32_done
    stosd
.Lpal_fill32_done:
    pop rdi
    ret

.global SipMemCompare
SipMemCompare:
    push rdi
    push rsi
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    test rcx, rcx
    jz .Lpal_memcmp_eq
    cld
    repe cmpsb
    je .Lpal_memcmp_eq
    movzx eax, byte ptr [rdi - 1]
    movzx edx, byte ptr [rsi - 1]
    sub rax, rdx
    pop rsi
    pop rdi
    ret
.Lpal_memcmp_eq:
    xor eax, eax
    pop rsi
    pop rdi
    ret

.global SipSpinPause
SipSpinPause:
    pause
    ret

.global SipMemoryFence
SipMemoryFence:
    mfence
    ret

.global SipRdtsc
SipRdtsc:
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    ret

.global SipTryCpuRandom64
SipTryCpuRandom64:
    test rcx, 6
    jz .Lpal_rng_none
    test rcx, 4
    jz .Lpal_try_rdrand
    mov r8d, 8
.Lpal_rdseed_loop:
    rdseed rax
    jc .Lpal_rng_ok
    pause
    dec r8d
    jnz .Lpal_rdseed_loop
.Lpal_try_rdrand:
    test rcx, 2
    jz .Lpal_rng_none
    mov r8d, 10
.Lpal_rdrand_loop:
    rdrand rax
    jc .Lpal_rng_ok
    pause
    dec r8d
    jnz .Lpal_rdrand_loop
.Lpal_rng_none:
    xor eax, eax
    ret
.Lpal_rng_ok:
    mov qword ptr [rdx], rax
    mov eax, 1
    ret

.global SipAes128EncryptBlockHw
SipAes128EncryptBlockHw:
    test rcx, 1
    jz .Lpal_aes_none
    movdqu xmm0, xmmword ptr [r8]
    movdqu xmm1, xmmword ptr [rdx]
    pxor xmm0, xmm1
    movdqu xmm1, xmmword ptr [rdx + 16]
    aesenc xmm0, xmm1
    movdqu xmm1, xmmword ptr [rdx + 32]
    aesenc xmm0, xmm1
    movdqu xmm1, xmmword ptr [rdx + 48]
    aesenc xmm0, xmm1
    movdqu xmm1, xmmword ptr [rdx + 64]
    aesenc xmm0, xmm1
    movdqu xmm1, xmmword ptr [rdx + 80]
    aesenc xmm0, xmm1
    movdqu xmm1, xmmword ptr [rdx + 96]
    aesenc xmm0, xmm1
    movdqu xmm1, xmmword ptr [rdx + 112]
    aesenc xmm0, xmm1
    movdqu xmm1, xmmword ptr [rdx + 128]
    aesenc xmm0, xmm1
    movdqu xmm1, xmmword ptr [rdx + 144]
    aesenc xmm0, xmm1
    movdqu xmm1, xmmword ptr [rdx + 160]
    aesenclast xmm0, xmm1
    movdqu xmmword ptr [r9], xmm0
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    mov eax, 1
    ret
.Lpal_aes_none:
    xor eax, eax
    ret

.global SipZeroVectorRegs
SipZeroVectorRegs:
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    pxor xmm4, xmm4
    pxor xmm5, xmm5
    test rcx, 4
    jz .Lpal_zvr_done
    vzeroupper
.Lpal_zvr_done:
    ret

.global __chkstk
__chkstk:
    sub rsp, 16
    mov qword ptr [rsp], r10
    mov qword ptr [rsp + 8], r11
    xor r11d, r11d
    lea r10, [rsp + 24]
    sub r10, rax
    cmovb r10, r11
    mov r11, qword ptr gs:[0x10]
    cmp r10, r11
    jae .Lchkstk_done
    and r10, -4096
.Lchkstk_loop:
    lea r11, [r11 - 4096]
    mov byte ptr [r11], 0
    cmp r10, r11
    jne .Lchkstk_loop
.Lchkstk_done:
    mov r10, qword ptr [rsp]
    mov r11, qword ptr [rsp + 8]
    add rsp, 16
    ret

.global __security_check_cookie
__security_check_cookie:
    ret

.global __GSHandlerCheck
__GSHandlerCheck:
    mov eax, 1
    ret

.global __C_specific_handler
__C_specific_handler:
    mov eax, 1
    ret

.global PalGuardCheckIcall
PalGuardCheckIcall:
    ret

.global PalGuardDispatchIcall
PalGuardDispatchIcall:
    jmp rax

.global RtlCaptureContext
RtlCaptureContext:
    mov qword ptr [rcx + 0x78], rax
    mov qword ptr [rcx + 0x80], rcx
    mov qword ptr [rcx + 0x88], rdx
    mov qword ptr [rcx + 0x90], rbx
    lea rax, [rsp + 8]
    mov qword ptr [rcx + 0x98], rax
    mov qword ptr [rcx + 0xA0], rbp
    mov qword ptr [rcx + 0xA8], rsi
    mov qword ptr [rcx + 0xB0], rdi
    mov qword ptr [rcx + 0xB8], r8
    mov qword ptr [rcx + 0xC0], r9
    mov qword ptr [rcx + 0xC8], r10
    mov qword ptr [rcx + 0xD0], r11
    mov qword ptr [rcx + 0xD8], r12
    mov qword ptr [rcx + 0xE0], r13
    mov qword ptr [rcx + 0xE8], r14
    mov qword ptr [rcx + 0xF0], r15
    mov rax, qword ptr [rsp]
    mov qword ptr [rcx + 0xF8], rax
    mov dword ptr [rcx + 0x30], 0x0010000F
    ret

.global RtlRestoreContext
RtlRestoreContext:
    mov rbx, qword ptr [rcx + 0x90]
    mov rbp, qword ptr [rcx + 0xA0]
    mov rsi, qword ptr [rcx + 0xA8]
    mov rdi, qword ptr [rcx + 0xB0]
    mov r12, qword ptr [rcx + 0xD8]
    mov r13, qword ptr [rcx + 0xE0]
    mov r14, qword ptr [rcx + 0xE8]
    mov r15, qword ptr [rcx + 0xF0]
    mov r8,  qword ptr [rcx + 0xB8]
    mov r9,  qword ptr [rcx + 0xC0]
    mov r10, qword ptr [rcx + 0xC8]
    mov r11, qword ptr [rcx + 0xD0]
    mov rsp, qword ptr [rcx + 0x98]
    mov rax, qword ptr [rcx + 0xF8]
    mov rdx, qword ptr [rcx + 0x88]
    push rax
    mov rax, qword ptr [rcx + 0x78]
    mov rcx, qword ptr [rcx + 0x80]
    ret

.section .rdata,"dr"
.p2align 3
.global __imp_RtlCaptureContext
__imp_RtlCaptureContext:
    .quad RtlCaptureContext

.global __imp_RtlRestoreContext
__imp_RtlRestoreContext:
    .quad RtlRestoreContext
