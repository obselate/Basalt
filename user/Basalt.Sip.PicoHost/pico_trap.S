.intel_syntax noprefix
.text

.extern PicoTrapHandle

.global PicoTrapEntryStub
PicoTrapEntryStub:
    sub rsp, 560
    vmovdqu ymmword ptr [rsp + 0x20],  ymm0
    vmovdqu ymmword ptr [rsp + 0x40],  ymm1
    vmovdqu ymmword ptr [rsp + 0x60],  ymm2
    vmovdqu ymmword ptr [rsp + 0x80],  ymm3
    vmovdqu ymmword ptr [rsp + 0xA0],  ymm4
    vmovdqu ymmword ptr [rsp + 0xC0],  ymm5
    vmovdqu ymmword ptr [rsp + 0xE0],  ymm6
    vmovdqu ymmword ptr [rsp + 0x100], ymm7
    vmovdqu ymmword ptr [rsp + 0x120], ymm8
    vmovdqu ymmword ptr [rsp + 0x140], ymm9
    vmovdqu ymmword ptr [rsp + 0x160], ymm10
    vmovdqu ymmword ptr [rsp + 0x180], ymm11
    vmovdqu ymmword ptr [rsp + 0x1A0], ymm12
    vmovdqu ymmword ptr [rsp + 0x1C0], ymm13
    vmovdqu ymmword ptr [rsp + 0x1E0], ymm14
    vmovdqu ymmword ptr [rsp + 0x200], ymm15
    mov qword ptr [rsp + 0x220], rax
    pushfq
    pop rdx
    mov qword ptr [rax + 0xD0], rdx
    mov rcx, rax
    vzeroupper
    call PicoTrapHandle
    mov rcx, qword ptr [rsp + 0x220]
    mov dword ptr [rcx + 0x98], 0
    test rax, rax
    jnz .Lpico_guest_terminated
    vmovdqu ymm0,  ymmword ptr [rsp + 0x20]
    vmovdqu ymm1,  ymmword ptr [rsp + 0x40]
    vmovdqu ymm2,  ymmword ptr [rsp + 0x60]
    vmovdqu ymm3,  ymmword ptr [rsp + 0x80]
    vmovdqu ymm4,  ymmword ptr [rsp + 0xA0]
    vmovdqu ymm5,  ymmword ptr [rsp + 0xC0]
    vmovdqu ymm6,  ymmword ptr [rsp + 0xE0]
    vmovdqu ymm7,  ymmword ptr [rsp + 0x100]
    vmovdqu ymm8,  ymmword ptr [rsp + 0x120]
    vmovdqu ymm9,  ymmword ptr [rsp + 0x140]
    vmovdqu ymm10, ymmword ptr [rsp + 0x160]
    vmovdqu ymm11, ymmword ptr [rsp + 0x180]
    vmovdqu ymm12, ymmword ptr [rsp + 0x1A0]
    vmovdqu ymm13, ymmword ptr [rsp + 0x1C0]
    vmovdqu ymm14, ymmword ptr [rsp + 0x1E0]
    vmovdqu ymm15, ymmword ptr [rsp + 0x200]
    push qword ptr [rcx + 0x88]
    popfq
    mov rax, qword ptr [rcx + 0x00]
    mov rdx, qword ptr [rcx + 0x08]
    mov rbx, qword ptr [rcx + 0x18]
    mov rbp, qword ptr [rcx + 0x20]
    mov rsi, qword ptr [rcx + 0x28]
    mov rdi, qword ptr [rcx + 0x30]
    mov r8,  qword ptr [rcx + 0x38]
    mov r9,  qword ptr [rcx + 0x40]
    mov r10, qword ptr [rcx + 0x48]
    mov r11, qword ptr [rcx + 0x50]
    mov r12, qword ptr [rcx + 0x58]
    mov r13, qword ptr [rcx + 0x60]
    mov r14, qword ptr [rcx + 0x68]
    mov r15, qword ptr [rcx + 0x70]
    mov rsp, qword ptr [rcx + 0x80]
    jmp qword ptr [rcx + 0x78]

.Lpico_guest_terminated:
    vzeroupper
    mov rax, qword ptr [rcx + 0xA8]
    wrfsbase rax
    mov rax, qword ptr [rcx + 0xB0]
    wrgsbase rax
    mov rsp, qword ptr [rcx + 0xA0]
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    xor eax, eax
    ret

.global PicoEnterGuest
PicoEnterGuest:
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    mov qword ptr [r8 + 0xA0], rsp
    rdfsbase rax
    mov qword ptr [r8 + 0xA8], rax
    rdgsbase rax
    mov qword ptr [r8 + 0xB0], rax
    mov rax, qword ptr [r8 + 0xC0]
    test rax, rax
    jz .Lpico_skip_guest_fs
    wrfsbase rax
.Lpico_skip_guest_fs:
    mov rax, qword ptr [r8 + 0xC8]
    test rax, rax
    jz .Lpico_skip_guest_gs
    wrgsbase rax
.Lpico_skip_guest_gs:
    mov r11, rcx
    mov rsp, rdx
    xor eax, eax
    xor ebx, ebx
    xor ecx, ecx
    xor edx, edx
    xor esi, esi
    xor edi, edi
    xor ebp, ebp
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r12d, r12d
    xor r13d, r13d
    xor r14d, r14d
    xor r15d, r15d
    jmp r11

.global PicoGetTrapEntryStubAddr
PicoGetTrapEntryStubAddr:
    lea rax, [rip + PicoTrapEntryStub]
    ret

.global PicoReadFsBase
PicoReadFsBase:
    rdfsbase rax
    ret

.global PicoWriteFsBase
PicoWriteFsBase:
    wrfsbase rcx
    ret

.global PicoReadGsBase
PicoReadGsBase:
    rdgsbase rax
    ret

.global PicoWriteGsBase
PicoWriteGsBase:
    wrgsbase rcx
    ret

.global PicoRdtsc
PicoRdtsc:
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    ret

PicoAdvSpoofGuest:
    xor ebx, ebx
.Ladv_spoof_loop:
    mov rax, rbx
    mov rdi, 4096
    xor esi, esi
    mov rcx, 0x00007FFFFFFF0002
    syscall
    cmp rax, 0x5A5A
    jne .Ladv_spoof_fail
    inc rbx
    cmp rbx, 15
    jb .Ladv_spoof_loop
    std
    mov rax, 0x1337
    mov rcx, 0x00007FFFFFFF0002
    syscall
    cld
    cmp rax, 0x5A5A
    jne .Ladv_spoof_fail
    mov rax, 231
    xor edi, edi
    syscall
    ud2
.Ladv_spoof_fail:
    cld
    mov rax, 231
    mov rdi, 1
    syscall
    ud2

.global PicoGetAdvSpoofGuestAddr
PicoGetAdvSpoofGuestAddr:
    lea rax, [rip + PicoAdvSpoofGuest]
    ret

PicoAdvBadRspGuest:
    mov rsp, 0xDEADBEEFCAFE0000
    mov rax, 0xBAD057AC
    syscall
    ud2

.global PicoGetAdvBadRspGuestAddr
PicoGetAdvBadRspGuestAddr:
    lea rax, [rip + PicoAdvBadRspGuest]
    ret

PicoBounceGuest:
    mov rbx, 1000
.Lbounce_loop:
    mov rax, 0xB00C
    syscall
    dec rbx
    jnz .Lbounce_loop
    mov rax, 231
    xor edi, edi
    syscall
    ud2

.global PicoGetBounceGuestAddr
PicoGetBounceGuestAddr:
    lea rax, [rip + PicoBounceGuest]
    ret
