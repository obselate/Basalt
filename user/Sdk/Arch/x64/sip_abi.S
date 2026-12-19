.intel_syntax noprefix

.section .modules$A,"dr"
.p2align 3
.global __modules_a
__modules_a:
    .quad 0

.section .modules$Z,"dr"
.p2align 3
.global __modules_z
__modules_z:
    .quad 0

.section .bss,"bw"
.p2align 3
.Lsip_boot_ep:
    .quad 0

.text

.extern SipMain
.extern SipRuntimeInitialize
.extern SipCidResolve

.global SipStart
SipStart:
    mov r12, rdi
    mov r13, rsi
    mov qword ptr [rip + .Lsip_boot_ep], rdi
    and rsp, -16
    sub rsp, 32
    lea rcx, [rip + __modules_a]
    lea rdx, [rip + __modules_z]
    call SipRuntimeInitialize
    mov rcx, r12
    mov rdx, r13
    call SipMain
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
.Lsip_trap:
    ud2

.global SipGetBootstrapEndpoint
SipGetBootstrapEndpoint:
    mov rax, qword ptr [rip + .Lsip_boot_ep]
    ret

.global SipSetStdioAddress
SipSetStdioAddress:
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
    jz .Lsip_skip_out0
    mov qword ptr [rbx], rdx
.Lsip_skip_out0:
    test r12, r12
    jz .Lsip_skip_out1
    mov qword ptr [r12], r8
.Lsip_skip_out1:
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
    jz .Lfill32_done
    stosd
.Lfill32_done:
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
    jz .Lmemcmp_eq
    cld
    repe cmpsb
    je .Lmemcmp_eq
    movzx eax, byte ptr [rdi - 1]
    movzx edx, byte ptr [rsi - 1]
    sub rax, rdx
    pop rsi
    pop rdi
    ret
.Lmemcmp_eq:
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
    jz .Lsip_rng_none
    test rcx, 4
    jz .Lsip_try_rdrand
    mov r8d, 8
.Lsip_rdseed_loop:
    rdseed rax
    jc .Lsip_rng_ok
    pause
    dec r8d
    jnz .Lsip_rdseed_loop
.Lsip_try_rdrand:
    test rcx, 2
    jz .Lsip_rng_none
    mov r8d, 10
.Lsip_rdrand_loop:
    rdrand rax
    jc .Lsip_rng_ok
    pause
    dec r8d
    jnz .Lsip_rdrand_loop
.Lsip_rng_none:
    xor eax, eax
    ret
.Lsip_rng_ok:
    mov qword ptr [rdx], rax
    mov eax, 1
    ret

.global SipAes128EncryptBlockHw
SipAes128EncryptBlockHw:
    test rcx, 1
    jz .Lsip_aes_none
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
.Lsip_aes_none:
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
    jz .Lsip_zvr_done
    vzeroupper
.Lsip_zvr_done:
    ret

.global RhpAssignRef
.global RhpAssignRefEDX
.global RhpAssignRefAVLocation
.global RhpCheckedAssignRef
.global RhpCheckedAssignRefEDX
.global RhpCheckedAssignRefAVLocation
RhpAssignRef:
RhpAssignRefEDX:
RhpAssignRefAVLocation:
RhpCheckedAssignRef:
RhpCheckedAssignRefEDX:
RhpCheckedAssignRefAVLocation:
    mov qword ptr [rcx], rdx
    ret

.global RhpByRefAssignRef
RhpByRefAssignRef:
    movsq
    ret

.global RhpCheckedLockCmpXchg
RhpCheckedLockCmpXchg:
    mov rax, r8
    lock cmpxchg qword ptr [rcx], rdx
    ret

.global RhpCheckedXchg
RhpCheckedXchg:
    mov rax, rdx
    xchg qword ptr [rcx], rax
    ret

.global RhpStackProbe
RhpStackProbe:
    mov rax, rsp
    and rax, -4096
.Lstack_probe_loop:
    sub rax, 4096
    test dword ptr [rax], eax
    cmp rax, r11
    jg .Lstack_probe_loop
    ret

.global RhpInterfaceDispatch
.global RhpInterfaceDispatchGuarded
RhpInterfaceDispatch:
RhpInterfaceDispatchGuarded:
    mov r10, qword ptr [rcx]
    cmp qword ptr [r11], r10
    jne .Lcid_miss
    mov rax, qword ptr [r11 + 8]
    jmp rax
.Lcid_miss:
    sub rsp, 136
    mov qword ptr [rsp + 32], rcx
    mov qword ptr [rsp + 40], rdx
    mov qword ptr [rsp + 48], r8
    mov qword ptr [rsp + 56], r9
    movups xmmword ptr [rsp + 64], xmm0
    movups xmmword ptr [rsp + 80], xmm1
    movups xmmword ptr [rsp + 96], xmm2
    movups xmmword ptr [rsp + 112], xmm3
    mov rdx, r11
    call SipCidResolve
    movups xmm3, xmmword ptr [rsp + 112]
    movups xmm2, xmmword ptr [rsp + 96]
    movups xmm1, xmmword ptr [rsp + 80]
    movups xmm0, xmmword ptr [rsp + 64]
    mov r9, qword ptr [rsp + 56]
    mov r8, qword ptr [rsp + 48]
    mov rdx, qword ptr [rsp + 40]
    mov rcx, qword ptr [rsp + 32]
    add rsp, 136
    test rax, rax
    jz .Lcid_fail
    jmp rax
.Lcid_fail:
    ud2

.global RhpDispatchResolve
RhpDispatchResolve:
    jmp SipCidResolve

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
    ud2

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
