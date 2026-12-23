.intel_syntax noprefix
.text

.extern PicoTrapHandle

.section .data,"dw"
.balign 4
.Lpico_avx_state:
    .byte 0

.text
.global PicoTrapEntryStub
PicoTrapEntryStub:
    cmp qword ptr [rax], 0xB00C
    je .Lpico_fast_bounce
    mov r10, rsp
    and rsp, -32
    sub rsp, 576
    mov qword ptr [rsp + 0x220], rax
    mov qword ptr [rsp + 0x228], r10
    cmp byte ptr [rip + .Lpico_avx_state], 0
    jne .Lpico_avx_probed
    push rbx
    mov eax, 1
    xor ecx, ecx
    cpuid
    and ecx, 0x18000000
    cmp ecx, 0x18000000
    jne .Lpico_set_no_avx
    xor ecx, ecx
    xgetbv
    and eax, 6
    cmp eax, 6
    jne .Lpico_set_no_avx
    mov byte ptr [rip + .Lpico_avx_state], 2
    jmp .Lpico_probe_done
.Lpico_set_no_avx:
    mov byte ptr [rip + .Lpico_avx_state], 1
.Lpico_probe_done:
    pop rbx
    mov rax, qword ptr [rsp + 0x220]
.Lpico_avx_probed:
    cmp byte ptr [rip + .Lpico_avx_state], 2
    jne .Lpico_save_xmm
    vmovdqa ymmword ptr [rsp + 0x20],  ymm0
    vmovdqa ymmword ptr [rsp + 0x40],  ymm1
    vmovdqa ymmword ptr [rsp + 0x60],  ymm2
    vmovdqa ymmword ptr [rsp + 0x80],  ymm3
    vmovdqa ymmword ptr [rsp + 0xA0],  ymm4
    vmovdqa ymmword ptr [rsp + 0xC0],  ymm5
    vmovdqa ymmword ptr [rsp + 0xE0],  ymm6
    vmovdqa ymmword ptr [rsp + 0x100], ymm7
    vmovdqa ymmword ptr [rsp + 0x120], ymm8
    vmovdqa ymmword ptr [rsp + 0x140], ymm9
    vmovdqa ymmword ptr [rsp + 0x160], ymm10
    vmovdqa ymmword ptr [rsp + 0x180], ymm11
    vmovdqa ymmword ptr [rsp + 0x1A0], ymm12
    vmovdqa ymmword ptr [rsp + 0x1C0], ymm13
    vmovdqa ymmword ptr [rsp + 0x1E0], ymm14
    vmovdqa ymmword ptr [rsp + 0x200], ymm15
    jmp .Lpico_vec_saved
.Lpico_save_xmm:
    movdqa xmmword ptr [rsp + 0x20],  xmm0
    movdqa xmmword ptr [rsp + 0x40],  xmm1
    movdqa xmmword ptr [rsp + 0x60],  xmm2
    movdqa xmmword ptr [rsp + 0x80],  xmm3
    movdqa xmmword ptr [rsp + 0xA0],  xmm4
    movdqa xmmword ptr [rsp + 0xC0],  xmm5
    movdqa xmmword ptr [rsp + 0xE0],  xmm6
    movdqa xmmword ptr [rsp + 0x100], xmm7
    movdqa xmmword ptr [rsp + 0x120], xmm8
    movdqa xmmword ptr [rsp + 0x140], xmm9
    movdqa xmmword ptr [rsp + 0x160], xmm10
    movdqa xmmword ptr [rsp + 0x180], xmm11
    movdqa xmmword ptr [rsp + 0x1A0], xmm12
    movdqa xmmword ptr [rsp + 0x1C0], xmm13
    movdqa xmmword ptr [rsp + 0x1E0], xmm14
    movdqa xmmword ptr [rsp + 0x200], xmm15
.Lpico_vec_saved:
    xor edx, edx
    cmp qword ptr [rax], 0x1337
    jne .Lpico_skip_pushfq
    pushfq
    pop rdx
.Lpico_skip_pushfq:
    mov qword ptr [rax + 0xD0], rdx
    mov rcx, rax
    cmp byte ptr [rip + .Lpico_avx_state], 2
    jne .Lpico_skip_vzero_call
    vzeroupper
.Lpico_skip_vzero_call:
    call PicoTrapHandle
    mov rcx, qword ptr [rsp + 0x220]
    mov dword ptr [rcx + 0x98], 0
    test rax, rax
    jnz .Lpico_guest_terminated
    cmp byte ptr [rip + .Lpico_avx_state], 2
    jne .Lpico_restore_xmm
    vmovdqa ymm0,  ymmword ptr [rsp + 0x20]
    vmovdqa ymm1,  ymmword ptr [rsp + 0x40]
    vmovdqa ymm2,  ymmword ptr [rsp + 0x60]
    vmovdqa ymm3,  ymmword ptr [rsp + 0x80]
    vmovdqa ymm4,  ymmword ptr [rsp + 0xA0]
    vmovdqa ymm5,  ymmword ptr [rsp + 0xC0]
    vmovdqa ymm6,  ymmword ptr [rsp + 0xE0]
    vmovdqa ymm7,  ymmword ptr [rsp + 0x100]
    vmovdqa ymm8,  ymmword ptr [rsp + 0x120]
    vmovdqa ymm9,  ymmword ptr [rsp + 0x140]
    vmovdqa ymm10, ymmword ptr [rsp + 0x160]
    vmovdqa ymm11, ymmword ptr [rsp + 0x180]
    vmovdqa ymm12, ymmword ptr [rsp + 0x1A0]
    vmovdqa ymm13, ymmword ptr [rsp + 0x1C0]
    vmovdqa ymm14, ymmword ptr [rsp + 0x1E0]
    vmovdqa ymm15, ymmword ptr [rsp + 0x200]
    jmp .Lpico_vec_restored
.Lpico_restore_xmm:
    movdqa xmm0,  xmmword ptr [rsp + 0x20]
    movdqa xmm1,  xmmword ptr [rsp + 0x40]
    movdqa xmm2,  xmmword ptr [rsp + 0x60]
    movdqa xmm3,  xmmword ptr [rsp + 0x80]
    movdqa xmm4,  xmmword ptr [rsp + 0xA0]
    movdqa xmm5,  xmmword ptr [rsp + 0xC0]
    movdqa xmm6,  xmmword ptr [rsp + 0xE0]
    movdqa xmm7,  xmmword ptr [rsp + 0x100]
    movdqa xmm8,  xmmword ptr [rsp + 0x120]
    movdqa xmm9,  xmmword ptr [rsp + 0x140]
    movdqa xmm10, xmmword ptr [rsp + 0x160]
    movdqa xmm11, xmmword ptr [rsp + 0x180]
    movdqa xmm12, xmmword ptr [rsp + 0x1A0]
    movdqa xmm13, xmmword ptr [rsp + 0x1C0]
    movdqa xmm14, xmmword ptr [rsp + 0x1E0]
    movdqa xmm15, xmmword ptr [rsp + 0x200]
.Lpico_vec_restored:
    test dword ptr [rcx + 0x88], 0x400
    jz .Lpico_df_clear
    std
    jmp .Lpico_resume_regs
.Lpico_df_clear:
    cld
.Lpico_resume_regs:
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

.Lpico_fast_bounce:
    mov rcx, rax
    mov qword ptr [rcx + 0x00], 0
    mov dword ptr [rcx + 0x98], 0
    mov rax, qword ptr [rcx + 0x00]
    mov rdx, qword ptr [rcx + 0x08]
    mov r11, qword ptr [rcx + 0x50]
    mov rsp, qword ptr [rcx + 0x80]
    jmp qword ptr [rcx + 0x78]

.Lpico_guest_terminated:
    cmp byte ptr [rip + .Lpico_avx_state], 2
    jne .Lpico_skip_vzero_term
    vzeroupper
.Lpico_skip_vzero_term:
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
