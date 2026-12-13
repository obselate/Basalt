.intel_syntax noprefix
.text

.global SipStart
SipStart:
    mov rcx, rdi
    mov rdx, rsi
    sub rsp, 40
    call SipMain
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
.Lsip_trap:
    ud2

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
