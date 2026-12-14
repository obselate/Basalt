.intel_syntax noprefix

.section .rodata,"a"
.p2align 12
str_traversal_path: .asciz "../bin/appelf.elf"
str_cfg_path: .asciz "linux.cfg"
str_wl_display_connect: .asciz "wl_display_connect"
str_wl_compositor_create_surface: .asciz "wl_compositor_create_surface"
str_vkCreateInstance: .asciz "vkCreateInstance"
str_vkGetInstanceProcAddr: .asciz "vkGetInstanceProcAddr"
str_vkEnumeratePhysicalDevices: .asciz "vkEnumeratePhysicalDevices"
str_vkCreateDevice: .asciz "vkCreateDevice"
str_vkCreateWaylandSurfaceKHR: .asciz "vkCreateWaylandSurfaceKHR"
str_vkCreateSwapchainKHR: .asciz "vkCreateSwapchainKHR"
str_vkGetSwapchainImagesKHR: .asciz "vkGetSwapchainImagesKHR"
str_vkAllocateCommandBuffers: .asciz "vkAllocateCommandBuffers"
str_vkBeginCommandBuffer: .asciz "vkBeginCommandBuffer"
str_vkCmdBeginRendering: .asciz "vkCmdBeginRendering"
str_vkCmdDispatch: .asciz "vkCmdDispatch"
str_vkCmdPipelineBarrier: .asciz "vkCmdPipelineBarrier"
str_vkCmdBindVertexBuffers: .asciz "vkCmdBindVertexBuffers"
str_vkCmdDraw: .asciz "vkCmdDraw"
str_vkCmdEndRendering: .asciz "vkCmdEndRendering"
str_vkEndCommandBuffer: .asciz "vkEndCommandBuffer"
str_vkQueueSubmit: .asciz "vkQueueSubmit"
str_vkQueuePresentKHR: .asciz "vkQueuePresentKHR"

.p2align 3
linux_out_digest:
    .quad 0x4B565F58554E494C
    .quad 0x000000000000005A

.section .data,"aw"
.p2align 12
fn_dlsym: .quad 0
fn_wl_connect: .quad 0
fn_wl_surface: .quad 0
fn_vkCreateInstance: .quad 0
fn_vkGetInstanceProcAddr: .quad 0
fn_vkEnumPhys: .quad 0
fn_vkCreateDevice: .quad 0
fn_vkCreateWaylandSurf: .quad 0
fn_vkCreateSwapchain: .quad 0
fn_vkGetSwapImages: .quad 0
fn_vkAllocCmd: .quad 0
fn_vkBeginCmd: .quad 0
fn_vkCmdBeginRend: .quad 0
fn_vkCmdDispatch: .quad 0
fn_vkCmdBarrier: .quad 0
fn_vkCmdBindVb: .quad 0
fn_vkCmdDraw: .quad 0
fn_vkCmdEndRend: .quad 0
fn_vkEndCmd: .quad 0
fn_vkQueueSubmit: .quad 0
fn_vkQueuePresent: .quad 0

linux_ts:
    .quad 0
    .quad 0
linux_stat_buf:
    .zero 144
linux_cfg_buf:
    .zero 16
linux_pread_word:
    .long 0
    .long 0

worker_tid:
    .long 0
    .long 0
futex_word:
    .long 0
    .long 0
worker_done:
    .long 0
    .long 0

.p2align 3
linux_tri_verts:
    .zero 36
    .long 0
vb_ptr_arr:
    .quad 0
vb_off_arr:
    .quad 0

vk_inst: .quad 0
vk_phys_cnt: .long 0
    .long 0
vk_phys: .quad 0
vk_dev: .quad 0
vk_surf: .quad 0
vk_swap: .quad 0
vk_img_cnt: .long 0
    .long 0
vk_img: .quad 0
vk_cmd: .quad 0

.p2align 3
wl_surf_ci:
    .long 1000006000
    .long 0
    .quad 0
    .long 0
    .long 0
    .quad 0
    .quad 0

.p2align 3
vk_swap_ci:
    .long 1000001000
    .long 0
    .quad 0
    .long 0
    .long 0
    .quad 0
    .long 1
    .long 44
    .long 0
    .long 260
    .long 180
    .zero 56

.p2align 3
vk_color_att:
    .long 1000044001
    .long 0
    .quad 0
    .quad 0
    .long 2
    .long 0
    .quad 0
    .long 0
    .long 1
    .long 0
    .long 0
    .zero 16

.p2align 3
vk_render_info:
    .long 1000044000
    .long 0
    .quad 0
    .long 0
    .long 0
    .long 0
    .long 260
    .long 180
    .long 1
    .long 0
    .long 1
    .quad 0

quit_byte_buf:
    .quad 0

.section .text,"ax"
.p2align 12
.global _start
_start:
    mov rbx, qword ptr [rsp]
    cmp rbx, 1
    jne .Lfail

    lea rsi, [rsp + 8]
.Lskip_argv:
    mov rax, qword ptr [rsi]
    add rsi, 8
    test rax, rax
    jnz .Lskip_argv
.Lskip_envp:
    mov rax, qword ptr [rsi]
    add rsi, 8
    test rax, rax
    jnz .Lskip_envp

    xor r15d, r15d
.Lscan_auxv:
    mov rax, qword ptr [rsi]
    mov rdx, qword ptr [rsi + 8]
    add rsi, 16
    test rax, rax
    jz .Lauxv_done
    cmp rax, 0xBA5A
    jne .Lscan_auxv
    mov r15, rdx
    jmp .Lscan_auxv
.Lauxv_done:
    test r15, r15
    jz .Lfail
    mov qword ptr [rip + fn_dlsym], r15

    and rsp, -16

    mov eax, 9
    xor edi, edi
    mov esi, 4096
    mov edx, 7
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -13
    jne .Lfail

    mov eax, 9
    xor edi, edi
    mov esi, 16384
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    test rax, rax
    jle .Lfail
    mov r12, rax

    mov rdx, 0x1122334455667788
    mov qword ptr [r12], rdx
    mov eax, 158
    mov edi, 0x1002
    mov rsi, r12
    syscall
    test rax, rax
    jnz .Lfail
    cmp qword ptr fs:[0], rdx
    jne .Lfail

    mov eax, 228
    mov edi, 1
    lea rsi, [rip + linux_ts]
    syscall
    test rax, rax
    jnz .Lfail
    mov rax, qword ptr [rip + linux_ts]
    or rax, qword ptr [rip + linux_ts + 8]
    jz .Lfail

    mov eax, 257
    mov rdi, -100
    lea rsi, [rip + str_traversal_path]
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, -13
    jne .Lfail

    mov eax, 257
    mov rdi, -100
    lea rsi, [rip + str_cfg_path]
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, 3
    jl .Lfail
    mov r13, rax

    mov eax, 5
    mov rdi, r13
    lea rsi, [rip + linux_stat_buf]
    syscall
    test rax, rax
    jnz .Lfail
    cmp qword ptr [rip + linux_stat_buf + 0x30], 16
    jne .Lfail

    mov eax, 0
    mov rdi, r13
    lea rsi, [rip + linux_cfg_buf]
    mov edx, 16
    syscall
    cmp rax, 16
    jne .Lfail

    mov eax, 17
    mov rdi, r13
    lea rsi, [rip + linux_pread_word]
    mov edx, 4
    xor r10d, r10d
    syscall
    cmp rax, 4
    jne .Lfail
    mov eax, dword ptr [rip + linux_pread_word]
    cmp eax, dword ptr [rip + linux_cfg_buf]
    jne .Lfail

    mov eax, 8
    mov rdi, r13
    xor esi, esi
    xor edx, edx
    syscall
    test rax, rax
    jnz .Lfail

    mov eax, 9
    xor edi, edi
    mov esi, 4096
    mov edx, 1
    mov r10d, 2
    mov r8, r13
    xor r9d, r9d
    syscall
    test rax, rax
    jle .Lfail
    mov r14, rax
    mov eax, dword ptr [r14]
    cmp eax, dword ptr [rip + linux_cfg_buf]
    jne .Lfail

    mov eax, 11
    mov rdi, r14
    mov esi, 4096
    syscall
    test rax, rax
    jnz .Lfail

    mov eax, 3
    mov rdi, r13
    syscall
    test rax, rax
    jnz .Lfail

    lea rsi, [r12 + 16384 - 16]
    lea r8, [r12 + 4096]
    mov eax, 56
    mov edi, 0x003D0F00
    lea rdx, [rip + worker_tid]
    lea r10, [rip + worker_tid]
    syscall
    test rax, rax
    jl .Lfail
    jz .Lclone_child

.Lwait_worker_futex:
    mov eax, dword ptr [rip + futex_word]
    test eax, eax
    jnz .Lwait_worker_cleartid
    mov eax, 202
    lea rdi, [rip + futex_word]
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    syscall
    jmp .Lwait_worker_futex

.Lwait_worker_cleartid:
    mov edx, dword ptr [rip + worker_tid]
    test edx, edx
    jz .Lworker_joined
    mov eax, 202
    lea rdi, [rip + worker_tid]
    xor esi, esi
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    syscall
    jmp .Lwait_worker_cleartid

.Lclone_child:
    mov eax, 186
    syscall
    cmp rax, 1001
    je .Lchild_exit
    lea rbx, [rip + linux_tri_verts]
    mov dword ptr [rbx + 0], 140
    mov dword ptr [rbx + 4], 20
    mov dword ptr [rbx + 8], 0xFF22D3EE
    mov dword ptr [rbx + 12], 244
    mov dword ptr [rbx + 16], 160
    mov dword ptr [rbx + 20], 0xFF34D399
    mov dword ptr [rbx + 24], 128
    mov dword ptr [rbx + 28], 160
    mov dword ptr [rbx + 32], 0xFF3B82F6
    mov dword ptr [rip + worker_done], 1
    mfence
    mov dword ptr [rip + futex_word], 1
    mfence
    mov eax, 202
    lea rdi, [rip + futex_word]
    mov esi, 1
    mov edx, 1
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    syscall
.Lchild_exit:
    mov eax, 60
    xor edi, edi
    syscall
    ud2

.Lworker_joined:
    cmp dword ptr [rip + worker_done], 1
    jne .Lfail

    xor edi, edi
    lea rsi, [rip + str_wl_display_connect]
    call qword ptr [rip + fn_dlsym]
    test rax, rax
    jz .Lfail
    mov qword ptr [rip + fn_wl_connect], rax

    xor edi, edi
    lea rsi, [rip + str_wl_compositor_create_surface]
    call qword ptr [rip + fn_dlsym]
    test rax, rax
    jz .Lfail
    mov qword ptr [rip + fn_wl_surface], rax

    xor edi, edi
    lea rsi, [rip + str_vkCreateInstance]
    call qword ptr [rip + fn_dlsym]
    test rax, rax
    jz .Lfail
    mov qword ptr [rip + fn_vkCreateInstance], rax

    xor edi, edi
    lea rsi, [rip + str_vkGetInstanceProcAddr]
    call qword ptr [rip + fn_dlsym]
    test rax, rax
    jz .Lfail
    mov qword ptr [rip + fn_vkGetInstanceProcAddr], rax

    xor edi, edi
    call qword ptr [rip + fn_wl_connect]
    test rax, rax
    jz .Lfail
    mov qword ptr [rip + wl_surf_ci + 0x18], rax

    mov rdi, rax
    call qword ptr [rip + fn_wl_surface]
    test rax, rax
    jz .Lfail
    mov qword ptr [rip + wl_surf_ci + 0x20], rax

    xor edi, edi
    xor esi, esi
    lea rdx, [rip + vk_inst]
    call qword ptr [rip + fn_vkCreateInstance]
    test eax, eax
    jnz .Lfail

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkEnumeratePhysicalDevices]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkEnumPhys], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkCreateDevice]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkCreateDevice], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkCreateWaylandSurfaceKHR]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkCreateWaylandSurf], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkCreateSwapchainKHR]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkCreateSwapchain], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkGetSwapchainImagesKHR]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkGetSwapImages], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkAllocateCommandBuffers]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkAllocCmd], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkBeginCommandBuffer]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkBeginCmd], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkCmdBeginRendering]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkCmdBeginRend], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkCmdDispatch]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkCmdDispatch], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkCmdPipelineBarrier]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkCmdBarrier], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkCmdBindVertexBuffers]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkCmdBindVb], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkCmdDraw]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkCmdDraw], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkCmdEndRendering]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkCmdEndRend], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkEndCommandBuffer]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkEndCmd], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkQueueSubmit]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkQueueSubmit], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + str_vkQueuePresentKHR]
    call qword ptr [rip + fn_vkGetInstanceProcAddr]
    mov qword ptr [rip + fn_vkQueuePresent], rax

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + vk_phys_cnt]
    lea rdx, [rip + vk_phys]
    call qword ptr [rip + fn_vkEnumPhys]
    test eax, eax
    jnz .Lfail

    mov rdi, qword ptr [rip + vk_phys]
    xor esi, esi
    xor edx, edx
    lea rcx, [rip + vk_dev]
    call qword ptr [rip + fn_vkCreateDevice]
    test eax, eax
    jnz .Lfail

    mov rdi, qword ptr [rip + vk_inst]
    lea rsi, [rip + wl_surf_ci]
    xor edx, edx
    lea rcx, [rip + vk_surf]
    call qword ptr [rip + fn_vkCreateWaylandSurf]
    test eax, eax
    jnz .Lfail

    mov rax, qword ptr [rip + vk_surf]
    mov qword ptr [rip + vk_swap_ci + 0x18], rax
    mov eax, dword ptr [rip + linux_cfg_buf + 8]
    mov dword ptr [rip + vk_swap_ci + 0x2C], eax
    mov eax, dword ptr [rip + linux_cfg_buf + 12]
    mov dword ptr [rip + vk_swap_ci + 0x30], eax

    mov rdi, qword ptr [rip + vk_dev]
    lea rsi, [rip + vk_swap_ci]
    xor edx, edx
    lea rcx, [rip + vk_swap]
    call qword ptr [rip + fn_vkCreateSwapchain]
    test eax, eax
    jnz .Lfail

    mov rdi, qword ptr [rip + vk_dev]
    mov rsi, qword ptr [rip + vk_swap]
    lea rdx, [rip + vk_img_cnt]
    lea rcx, [rip + vk_img]
    call qword ptr [rip + fn_vkGetSwapImages]
    test eax, eax
    jnz .Lfail

    mov rdi, qword ptr [rip + vk_dev]
    xor esi, esi
    lea rdx, [rip + vk_cmd]
    call qword ptr [rip + fn_vkAllocCmd]
    test eax, eax
    jnz .Lfail

    mov rax, qword ptr [rip + vk_img]
    mov qword ptr [rip + vk_color_att + 0x10], rax
    mov eax, dword ptr [rip + linux_cfg_buf + 4]
    mov dword ptr [rip + vk_color_att + 0x34], eax
    lea rax, [rip + vk_color_att]
    mov qword ptr [rip + vk_render_info + 0x30], rax

    mov rdi, qword ptr [rip + vk_cmd]
    xor esi, esi
    call qword ptr [rip + fn_vkBeginCmd]
    test eax, eax
    jnz .Lfail

    mov rdi, qword ptr [rip + vk_cmd]
    lea rsi, [rip + vk_render_info]
    call qword ptr [rip + fn_vkCmdBeginRend]

    mov rdi, qword ptr [rip + vk_cmd]
    mov esi, (12 << 16) | 112
    mov edx, (12 << 16) | 112
    mov ecx, dword ptr [rip + linux_cfg_buf + 0]
    call qword ptr [rip + fn_vkCmdDispatch]

    mov rdi, qword ptr [rip + vk_cmd]
    mov esi, 1
    mov edx, 2
    xor ecx, ecx
    xor r8d, r8d
    xor r9d, r9d
    call qword ptr [rip + fn_vkCmdBarrier]

    lea rax, [rip + linux_tri_verts]
    mov qword ptr [rip + vb_ptr_arr], rax
    mov qword ptr [rip + vb_off_arr], 0
    mov rdi, qword ptr [rip + vk_cmd]
    xor esi, esi
    mov edx, 1
    lea rcx, [rip + vb_ptr_arr]
    lea r8, [rip + vb_off_arr]
    call qword ptr [rip + fn_vkCmdBindVb]

    mov rdi, qword ptr [rip + vk_cmd]
    mov esi, 3
    mov edx, 1
    xor ecx, ecx
    xor r8d, r8d
    call qword ptr [rip + fn_vkCmdDraw]

    mov rdi, qword ptr [rip + vk_cmd]
    call qword ptr [rip + fn_vkCmdEndRend]

    mov rdi, qword ptr [rip + vk_cmd]
    call qword ptr [rip + fn_vkEndCmd]
    test eax, eax
    jnz .Lfail

    xor edi, edi
    mov esi, 1
    xor edx, edx
    xor ecx, ecx
    call qword ptr [rip + fn_vkQueueSubmit]
    test eax, eax
    jnz .Lfail

    xor edi, edi
    xor esi, esi
    call qword ptr [rip + fn_vkQueuePresent]
    test eax, eax
    jnz .Lfail

    mov eax, 1
    mov edi, 1
    lea rsi, [rip + linux_out_digest]
    mov edx, 16
    syscall
    cmp rax, 16
    jne .Lfail

    mov eax, 0
    xor edi, edi
    lea rsi, [rip + quit_byte_buf]
    mov edx, 1
    syscall

    mov eax, 11
    mov rdi, r12
    mov esi, 16384
    syscall

    mov eax, 231
    xor edi, edi
    syscall
    ud2

.Lfail:
    mov eax, 231
    mov edi, 1
    syscall
    ud2
