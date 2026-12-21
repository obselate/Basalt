.intel_syntax noprefix

.extern __imp_RtlGetVersion
.extern __imp_CloseHandle
.extern __imp_CreateFileA
.extern __imp_CreateThread
.extern __imp_ExitProcess
.extern __imp_GetCurrentThreadId
.extern __imp_GetFileSizeEx
.extern __imp_GetModuleHandleA
.extern __imp_GetProcAddress
.extern __imp_QueryPerformanceCounter
.extern __imp_ReadFile
.extern __imp_VirtualAlloc
.extern __imp_VirtualFree
.extern __imp_WaitForSingleObject
.extern __imp_WaitOnAddress
.extern __imp_WakeByAddressAll
.extern __imp_WriteFile
.extern __imp_CreateWindowExW
.extern __imp_DestroyWindow
.extern __imp_vkCreateInstance
.extern __imp_vkEnumeratePhysicalDevices
.extern __imp_vkCreateDevice
.extern __imp_vkCreateWin32SurfaceKHR
.extern __imp_vkCreateSwapchainKHR
.extern __imp_vkGetSwapchainImagesKHR
.extern __imp_vkAllocateCommandBuffers
.extern __imp_vkBeginCommandBuffer
.extern __imp_vkCmdBeginRendering
.extern __imp_vkCmdClearAttachments
.extern __imp_vkCmdBindVertexBuffers
.extern __imp_vkCmdDraw
.extern __imp_vkCmdEndRendering
.extern __imp_vkEndCommandBuffer
.extern __imp_vkQueueSubmit
.extern __imp_vkQueuePresentKHR

.section .rdata,"dr"
.p2align 3
str_vulkan_dll: .asciz "vulkan-1.dll"
str_vkGetInstanceProcAddr: .asciz "vkGetInstanceProcAddr"
str_traversal_path: .asciz "../bin/apppe.exe"
str_cfg_path: .asciz "win64.cfg"

.p2align 3
win64_out_digest:
    .quad 0x4B565F34364E4957
    .quad 0x0000000000000057

.section .data,"dw"
.p2align 3
os_ver_info:
    .long 284
    .zero 280
raw_qpc: .quad 0
raw_qpf: .quad 0
api_qpc: .quad 0
file_size_out: .quad 0
bytes_rw_out: .long 0
    .long 0
cfg_alloc_ptr: .quad 0
win_worker_tid: .long 0
    .long 0
win_wait_word: .long 0
win_zero_cmp: .long 0
win_worker_done: .long 0
    .long 0

.p2align 3
win_tri_verts:
    .zero 36
    .long 0
win_vb_ptr: .quad 0
win_vb_off: .quad 0

win_hwnd: .quad 0
win_vk_inst: .quad 0
win_vk_phys_cnt: .long 1
    .long 0
win_vk_phys: .quad 0
win_vk_dev: .quad 0
win_vk_surf: .quad 0
win_vk_swap: .quad 0
win_vk_img_cnt: .long 1
    .long 0
win_vk_img: .quad 0
win_vk_cmd: .quad 0

.p2align 3
win32_surf_ci:
    .long 1000009000
    .long 0
    .quad 0
    .long 0
    .long 0
    .quad 0
    .quad 0

.p2align 3
win_swap_ci:
    .long 1000001000
    .long 0
    .quad 0
    .long 0
    .long 0
    .quad 0
    .long 1
    .long 44
    .long 0
    .long 280
    .long 184
    .zero 56

.p2align 3
win_color_att:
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
win_render_info:
    .long 1000044000
    .long 0
    .quad 0
    .long 0
    .long 0
    .long 0
    .long 280
    .long 184
    .long 1
    .long 0
    .long 1
    .quad 0

.p2align 3
win_clear_att:
    .long 1
    .long 0
    .long 0
    .long 0
    .long 0
    .long 0

.p2align 3
win_clear_rect:
    .long 14
    .long 14
    .long 252
    .long 24
    .long 0
    .long 1

win_quit_buf:
    .quad 0

.section .text,"xr"
.p2align 4
WinWorkerProc:
    sub rsp, 40
    call qword ptr [rip + __imp_GetCurrentThreadId]
    cmp eax, 4001
    je .Lworker_ret
    lea rax, [rip + win_tri_verts]
    mov dword ptr [rax + 0], 140
    mov dword ptr [rax + 4], 48
    mov dword ptr [rax + 8], 0xFFF97316
    mov dword ptr [rax + 12], 248
    mov dword ptr [rax + 16], 164
    mov dword ptr [rax + 20], 0xFFA855F7
    mov dword ptr [rax + 24], 32
    mov dword ptr [rax + 28], 164
    mov dword ptr [rax + 32], 0xFFEC4899
    mov dword ptr [rip + win_worker_done], 1
    mfence
    mov dword ptr [rip + win_wait_word], 1
    mfence
    lea rcx, [rip + win_wait_word]
    call qword ptr [rip + __imp_WakeByAddressAll]
.Lworker_ret:
    xor eax, eax
    add rsp, 40
    ret

.p2align 4
.global WinAppMain
WinAppMain:
    sub rsp, 120

    mov rax, qword ptr gs:[0x30]
    test rax, rax
    jz .Lwin_fail
    mov rcx, qword ptr gs:[0x60]
    test rcx, rcx
    jz .Lwin_fail
    mov rdx, qword ptr [rcx + 0x18]
    test rdx, rdx
    jz .Lwin_fail
    lea r8, [rdx + 0x10]
    mov r9, qword ptr [r8]
    xor eax, eax
.Lcount_ldr:
    cmp r9, r8
    je .Lldr_done
    inc eax
    mov r9, qword ptr [r9]
    cmp eax, 16
    jb .Lcount_ldr
.Lldr_done:
    cmp eax, 4
    jne .Lwin_fail

    lea rcx, [rip + str_vulkan_dll]
    call qword ptr [rip + __imp_GetModuleHandleA]
    test rax, rax
    jz .Lwin_fail

    mov rcx, rax
    lea rdx, [rip + str_vkGetInstanceProcAddr]
    call qword ptr [rip + __imp_GetProcAddress]
    test rax, rax
    jz .Lwin_fail

    lea rcx, [rip + os_ver_info]
    call qword ptr [rip + __imp_RtlGetVersion]
    test eax, eax
    jnz .Lwin_fail
    cmp dword ptr [rip + os_ver_info + 4], 10
    jne .Lwin_fail

    lea rcx, [rip + raw_qpc]
    lea rdx, [rip + raw_qpf]
    mov r10, rcx
    mov eax, 0x0031
    syscall
    test eax, eax
    jnz .Lwin_fail
    cmp qword ptr [rip + raw_qpc], 0
    je .Lwin_fail

    lea rcx, [rip + api_qpc]
    call qword ptr [rip + __imp_QueryPerformanceCounter]
    test eax, eax
    jz .Lwin_fail

    xor ecx, ecx
    mov edx, 4096
    mov r8d, 0x3000
    mov r9d, 0x40
    call qword ptr [rip + __imp_VirtualAlloc]
    test rax, rax
    jnz .Lwin_fail

    lea rcx, [rip + str_traversal_path]
    mov edx, 0x80000000
    mov r8d, 1
    xor r9d, r9d
    mov qword ptr [rsp + 0x20], 3
    mov qword ptr [rsp + 0x28], 0x80
    mov qword ptr [rsp + 0x30], 0
    call qword ptr [rip + __imp_CreateFileA]
    cmp rax, -1
    jne .Lwin_fail

    lea rcx, [rip + str_cfg_path]
    mov edx, 0x80000000
    mov r8d, 1
    xor r9d, r9d
    mov qword ptr [rsp + 0x20], 3
    mov qword ptr [rsp + 0x28], 0x80
    mov qword ptr [rsp + 0x30], 0
    call qword ptr [rip + __imp_CreateFileA]
    cmp rax, -1
    je .Lwin_fail
    mov r12, rax

    mov rcx, r12
    lea rdx, [rip + file_size_out]
    call qword ptr [rip + __imp_GetFileSizeEx]
    test eax, eax
    jz .Lwin_fail
    cmp qword ptr [rip + file_size_out], 16
    jne .Lwin_fail

    xor ecx, ecx
    mov edx, 4096
    mov r8d, 0x3000
    mov r9d, 0x04
    call qword ptr [rip + __imp_VirtualAlloc]
    test rax, rax
    jz .Lwin_fail
    mov qword ptr [rip + cfg_alloc_ptr], rax
    mov r13, rax

    mov rcx, r12
    mov rdx, r13
    mov r8d, 16
    lea r9, [rip + bytes_rw_out]
    mov qword ptr [rsp + 0x20], 0
    call qword ptr [rip + __imp_ReadFile]
    test eax, eax
    jz .Lwin_fail
    cmp dword ptr [rip + bytes_rw_out], 16
    jne .Lwin_fail

    mov rcx, r12
    call qword ptr [rip + __imp_CloseHandle]
    test eax, eax
    jz .Lwin_fail

    xor ecx, ecx
    xor edx, edx
    lea r8, [rip + WinWorkerProc]
    xor r9d, r9d
    mov qword ptr [rsp + 0x20], 0
    lea rax, [rip + win_worker_tid]
    mov qword ptr [rsp + 0x28], rax
    call qword ptr [rip + __imp_CreateThread]
    test rax, rax
    jz .Lwin_fail
    mov r14, rax

.Lwin_wait_addr:
    cmp dword ptr [rip + win_wait_word], 0
    jne .Lwin_wait_thread
    lea rcx, [rip + win_wait_word]
    lea rdx, [rip + win_zero_cmp]
    mov r8d, 4
    mov r9d, 0xFFFFFFFF
    call qword ptr [rip + __imp_WaitOnAddress]
    jmp .Lwin_wait_addr

.Lwin_wait_thread:
    mov rcx, r14
    mov edx, 0xFFFFFFFF
    call qword ptr [rip + __imp_WaitForSingleObject]
    test eax, eax
    jnz .Lwin_fail
    cmp dword ptr [rip + win_worker_done], 1
    jne .Lwin_fail

    mov rcx, r14
    call qword ptr [rip + __imp_CloseHandle]
    test eax, eax
    jz .Lwin_fail

    xor ecx, ecx
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp + 0x20], 256
    mov qword ptr [rsp + 0x28], 148
    mov eax, dword ptr [r13 + 8]
    mov qword ptr [rsp + 0x30], rax
    mov eax, dword ptr [r13 + 12]
    mov qword ptr [rsp + 0x38], rax
    mov qword ptr [rsp + 0x40], 0
    mov qword ptr [rsp + 0x48], 0
    mov qword ptr [rsp + 0x50], 0
    mov qword ptr [rsp + 0x58], 0
    call qword ptr [rip + __imp_CreateWindowExW]
    test rax, rax
    jz .Lwin_fail
    mov qword ptr [rip + win_hwnd], rax
    mov qword ptr [rip + win32_surf_ci + 0x20], rax

    xor ecx, ecx
    xor edx, edx
    lea r8, [rip + win_vk_inst]
    call qword ptr [rip + __imp_vkCreateInstance]
    test eax, eax
    jnz .Lwin_fail

    mov rcx, qword ptr [rip + win_vk_inst]
    lea rdx, [rip + win_vk_phys_cnt]
    lea r8, [rip + win_vk_phys]
    call qword ptr [rip + __imp_vkEnumeratePhysicalDevices]
    test eax, eax
    jnz .Lwin_fail

    mov rcx, qword ptr [rip + win_vk_phys]
    xor edx, edx
    xor r8d, r8d
    lea r9, [rip + win_vk_dev]
    call qword ptr [rip + __imp_vkCreateDevice]
    test eax, eax
    jnz .Lwin_fail

    mov rcx, qword ptr [rip + win_vk_inst]
    lea rdx, [rip + win32_surf_ci]
    xor r8d, r8d
    lea r9, [rip + win_vk_surf]
    call qword ptr [rip + __imp_vkCreateWin32SurfaceKHR]
    test eax, eax
    jnz .Lwin_fail

    mov rax, qword ptr [rip + win_vk_surf]
    mov qword ptr [rip + win_swap_ci + 0x18], rax
    mov eax, dword ptr [r13 + 8]
    mov dword ptr [rip + win_swap_ci + 0x2C], eax
    mov eax, dword ptr [r13 + 12]
    mov dword ptr [rip + win_swap_ci + 0x30], eax

    mov rcx, qword ptr [rip + win_vk_dev]
    lea rdx, [rip + win_swap_ci]
    xor r8d, r8d
    lea r9, [rip + win_vk_swap]
    call qword ptr [rip + __imp_vkCreateSwapchainKHR]
    test eax, eax
    jnz .Lwin_fail

    mov rcx, qword ptr [rip + win_vk_dev]
    mov rdx, qword ptr [rip + win_vk_swap]
    lea r8, [rip + win_vk_img_cnt]
    lea r9, [rip + win_vk_img]
    call qword ptr [rip + __imp_vkGetSwapchainImagesKHR]
    test eax, eax
    jnz .Lwin_fail

    mov rcx, qword ptr [rip + win_vk_dev]
    xor edx, edx
    lea r8, [rip + win_vk_cmd]
    call qword ptr [rip + __imp_vkAllocateCommandBuffers]
    test eax, eax
    jnz .Lwin_fail

    mov rax, qword ptr [rip + win_vk_img]
    mov qword ptr [rip + win_color_att + 0x10], rax
    mov eax, dword ptr [r13 + 0]
    mov dword ptr [rip + win_color_att + 0x34], eax
    mov eax, dword ptr [r13 + 4]
    mov dword ptr [rip + win_clear_att + 8], eax
    lea rax, [rip + win_color_att]
    mov qword ptr [rip + win_render_info + 0x30], rax

    mov rcx, qword ptr [rip + win_vk_cmd]
    xor edx, edx
    call qword ptr [rip + __imp_vkBeginCommandBuffer]
    test eax, eax
    jnz .Lwin_fail

    mov rcx, qword ptr [rip + win_vk_cmd]
    lea rdx, [rip + win_render_info]
    call qword ptr [rip + __imp_vkCmdBeginRendering]

    mov rcx, qword ptr [rip + win_vk_cmd]
    mov edx, 1
    lea r8, [rip + win_clear_att]
    mov r9d, 1
    lea rax, [rip + win_clear_rect]
    mov qword ptr [rsp + 0x20], rax
    call qword ptr [rip + __imp_vkCmdClearAttachments]

    lea rax, [rip + win_tri_verts]
    mov qword ptr [rip + win_vb_ptr], rax
    mov qword ptr [rip + win_vb_off], 0
    mov rcx, qword ptr [rip + win_vk_cmd]
    xor edx, edx
    mov r8d, 1
    lea r9, [rip + win_vb_ptr]
    lea rax, [rip + win_vb_off]
    mov qword ptr [rsp + 0x20], rax
    call qword ptr [rip + __imp_vkCmdBindVertexBuffers]

    mov rcx, qword ptr [rip + win_vk_cmd]
    mov edx, 3
    mov r8d, 1
    xor r9d, r9d
    mov qword ptr [rsp + 0x20], 0
    call qword ptr [rip + __imp_vkCmdDraw]

    mov rcx, qword ptr [rip + win_vk_cmd]
    call qword ptr [rip + __imp_vkCmdEndRendering]

    mov rcx, qword ptr [rip + win_vk_cmd]
    call qword ptr [rip + __imp_vkEndCommandBuffer]
    test eax, eax
    jnz .Lwin_fail

    xor ecx, ecx
    mov edx, 1
    xor r8d, r8d
    xor r9d, r9d
    call qword ptr [rip + __imp_vkQueueSubmit]
    test eax, eax
    jnz .Lwin_fail

    xor ecx, ecx
    xor edx, edx
    call qword ptr [rip + __imp_vkQueuePresentKHR]
    test eax, eax
    jnz .Lwin_fail

    mov rcx, r13
    xor edx, edx
    mov r8d, 0x8000
    call qword ptr [rip + __imp_VirtualFree]
    test eax, eax
    jz .Lwin_fail

    mov rcx, -11
    lea rdx, [rip + win64_out_digest]
    mov r8d, 16
    lea r9, [rip + bytes_rw_out]
    mov qword ptr [rsp + 0x20], 0
    call qword ptr [rip + __imp_WriteFile]
    test eax, eax
    jz .Lwin_fail

    mov rcx, -10
    lea rdx, [rip + win_quit_buf]
    mov r8d, 1
    lea r9, [rip + bytes_rw_out]
    mov qword ptr [rsp + 0x20], 0
    call qword ptr [rip + __imp_ReadFile]

    mov rcx, qword ptr [rip + win_hwnd]
    call qword ptr [rip + __imp_DestroyWindow]

    xor ecx, ecx
    call qword ptr [rip + __imp_ExitProcess]
    ud2

.Lwin_fail:
    mov ecx, 1
    call qword ptr [rip + __imp_ExitProcess]
    ud2
