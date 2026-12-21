.intel_syntax noprefix
.text

.extern PicoTrapHandle
.extern PicoWorkerMain
.extern PicoLinux_Dlsym
.extern PicoWl_DisplayConnect
.extern PicoWl_CompositorCreateSurface
.extern PicoWin_NtClose
.extern PicoWin_NtQueryPerformanceCounter
.extern PicoWin_RtlGetVersion
.extern PicoWin_AcquireSRWLockExclusive
.extern PicoWin_CloseHandle
.extern PicoWin_CreateEventA
.extern PicoWin_CreateEventW
.extern PicoWin_CreateFileA
.extern PicoWin_CreateThread
.extern PicoWin_DeleteFileA
.extern PicoWin_ExitProcess
.extern PicoWin_FreeLibrary
.extern PicoWin_GetCommandLineA
.extern PicoWin_GetCurrentProcessId
.extern PicoWin_GetCurrentThreadId
.extern PicoWin_GetFileSizeEx
.extern PicoWin_GetLastError
.extern PicoWin_GetModuleHandleA
.extern PicoWin_GetModuleHandleW
.extern PicoWin_GetProcAddress
.extern PicoWin_GetProcessHeap
.extern PicoWin_GetStdHandle
.extern PicoWin_GetSystemTimeAsFileTime
.extern PicoWin_HeapAlloc
.extern PicoWin_HeapFree
.extern PicoWin_HeapReAlloc
.extern PicoWin_InitializeSRWLock
.extern PicoWin_LoadLibraryA
.extern PicoWin_LoadLibraryExA
.extern PicoWin_LoadLibraryExW
.extern PicoWin_LoadLibraryW
.extern PicoWin_QueryPerformanceCounter
.extern PicoWin_QueryPerformanceFrequency
.extern PicoWin_ReadFile
.extern PicoWin_ReleaseSRWLockExclusive
.extern PicoWin_SetEvent
.extern PicoWin_SetFilePointerEx
.extern PicoWin_SetLastError
.extern PicoWin_Sleep
.extern PicoWin_TlsAlloc
.extern PicoWin_TlsFree
.extern PicoWin_TlsGetValue
.extern PicoWin_TlsSetValue
.extern PicoWin_VirtualAlloc
.extern PicoWin_VirtualFree
.extern PicoWin_WaitForSingleObject
.extern PicoWin_WaitOnAddress
.extern PicoWin_WakeByAddressAll
.extern PicoWin_WriteFile
.extern PicoWin_CreateWindowExW
.extern PicoWin_DestroyWindow
.extern PicoVk_AllocateCommandBuffers
.extern PicoVk_BeginCommandBuffer
.extern PicoVk_CmdBeginRendering
.extern PicoVk_CmdBindVertexBuffers
.extern PicoVk_CmdClearAttachments
.extern PicoVk_CmdDispatch
.extern PicoVk_CmdDraw
.extern PicoVk_CmdEndRendering
.extern PicoVk_CmdPipelineBarrier
.extern PicoVk_CreateDevice
.extern PicoVk_CreateInstance
.extern PicoVk_CreateSwapchainKHR
.extern PicoVk_CreateWaylandSurfaceKHR
.extern PicoVk_CreateWin32SurfaceKHR
.extern PicoVk_EndCommandBuffer
.extern PicoVk_EnumeratePhysicalDevices
.extern PicoVk_GetInstanceProcAddr
.extern PicoVk_GetSwapchainImagesKHR
.extern PicoVk_QueuePresentKHR
.extern PicoVk_QueueSubmit
.extern PicoCrt_calloc
.extern PicoCrt_free
.extern PicoCrt_malloc
.extern PicoCrt_memcmp
.extern PicoCrt_memcpy
.extern PicoCrt_memmove
.extern PicoCrt_memset
.extern PicoCrt_realloc
.extern PicoCrt_strcmp
.extern PicoCrt_strlen
.extern PicoDxgi_CreateDXGIFactory1
.extern PicoDxgi_CreateDXGIFactory2
.extern PicoD3d12_CreateDevice
.extern PicoD3d12_GetDebugInterface
.extern PicoDx12_QueryInterface
.extern PicoDx12_AddRef
.extern PicoDx12_Release
.extern PicoDx12_StubOk
.extern PicoDx12_StubVoid
.extern PicoDxgi_EnumAdapters1
.extern PicoDxgiAdapter_GetDesc
.extern PicoDxgiAdapter_GetDesc1
.extern PicoDxgi_CreateSwapChainForHwnd
.extern PicoDxgiSwap_Present
.extern PicoDxgiSwap_GetBuffer
.extern PicoDxgiSwap_GetCurrentBackBufferIndex
.extern PicoD3d12Dev_CreateCommandQueue
.extern PicoD3d12Dev_CreateCommandAllocator
.extern PicoD3d12Dev_CreateGraphicsPipelineState
.extern PicoD3d12Dev_CreateCommandList
.extern PicoD3d12Dev_CreateDescriptorHeap
.extern PicoD3d12Dev_GetDescriptorHandleIncrementSize
.extern PicoD3d12Dev_CreateRootSignature
.extern PicoD3d12Dev_CreateCommittedResource
.extern PicoD3d12Dev_CreateFence
.extern PicoD3d12Heap_GetCPUStart
.extern PicoD3d12Queue_ExecuteCommandLists
.extern PicoD3d12Queue_Signal
.extern PicoD3d12List_Close
.extern PicoD3d12List_Reset
.extern PicoD3d12List_IASetVertexBuffers
.extern PicoD3d12List_ClearRenderTargetView
.extern PicoD3d12List_DrawInstanced
.extern PicoD3d12List_Dispatch
.extern PicoD3d12Res_Map
.extern PicoD3d12Res_GetGPUVirtualAddress
.extern PicoD3d12Fence_GetCompletedValue
.extern PicoD3d12Fence_SetEventOnCompletion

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

.global PicoEnterLinuxCloneChild
PicoEnterLinuxCloneChild:
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    mov qword ptr [rcx + 0xA0], rsp
    rdfsbase rax
    mov qword ptr [rcx + 0xA8], rax
    rdgsbase rax
    mov qword ptr [rcx + 0xB0], rax
    mov rax, qword ptr [rcx + 0xC0]
    test rax, rax
    jz .Lpico_clone_skip_fs
    wrfsbase rax
.Lpico_clone_skip_fs:
    mov dword ptr [rcx + 0x98], 0
    xor eax, eax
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

.global PicoEnterWinThread
PicoEnterWinThread:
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
    mov rax, qword ptr [r8 + 0xC8]
    test rax, rax
    jz .Lpico_winth_skip_gs
    wrgsbase rax
.Lpico_winth_skip_gs:
    mov r11, rcx
    mov rsp, rdx
    mov rcx, r9
    xor eax, eax
    xor ebx, ebx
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

.global PicoCallWinDllMain
PicoCallWinDllMain:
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
    mov rax, qword ptr [r8 + 0xC8]
    test rax, rax
    jz .Lpico_dllmain_skip_gs
    wrgsbase rax
.Lpico_dllmain_skip_gs:
    mov r11, rcx
    mov rsp, rdx
    mov rcx, r9
    mov edx, 1
    xor r8d, r8d
    xor eax, eax
    xor ebx, ebx
    xor esi, esi
    xor edi, edi
    xor ebp, ebp
    xor r9d, r9d
    xor r10d, r10d
    xor r12d, r12d
    xor r13d, r13d
    xor r14d, r14d
    xor r15d, r15d
    jmp r11

.global PicoInvokeWinDllMainDirect
PicoInvokeWinDllMainDirect:
    sub rsp, 40
    mov rax, rcx
    mov rcx, rdx
    mov edx, 1
    xor r8d, r8d
    call rax
    add rsp, 40
    ret

.global PicoInvokeWinDllMainReason
PicoInvokeWinDllMainReason:
    sub rsp, 40
    mov rax, rcx
    mov rcx, rdx
    mov edx, r8d
    xor r8d, r8d
    call rax
    add rsp, 40
    ret

.global PicoWinThreadExitThunk
PicoWinThreadExitThunk:
    mov edx, eax
    mov rcx, -2
    mov r10, rcx
    mov eax, 0x0053
    syscall
    ud2

.global PicoTriggerProcessExit
PicoTriggerProcessExit:
    mov edx, ecx
    mov rcx, -1
    mov r10, rcx
    mov eax, 0x002C
    syscall
    ud2

.global PicoWorkerThreadStart
PicoWorkerThreadStart:
    mov rcx, rdi
    and rsp, -16
    sub rsp, 32
    call PicoWorkerMain
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
    ud2

.global PicoGetTrapEntryStubAddr
PicoGetTrapEntryStubAddr:
    lea rax, [rip + PicoTrapEntryStub]
    ret

.global PicoGetWorkerThreadStartAddr
PicoGetWorkerThreadStartAddr:
    lea rax, [rip + PicoWorkerThreadStart]
    ret

.global PicoGetWinThreadExitThunkAddr
PicoGetWinThreadExitThunkAddr:
    lea rax, [rip + PicoWinThreadExitThunk]
    ret

.global PicoGetWinExportTableAddr
PicoGetWinExportTableAddr:
    lea rax, [rip + PicoWinExportTable]
    ret

.global PicoGetWinExportNameTableAddr
PicoGetWinExportNameTableAddr:
    lea rax, [rip + PicoWinExportNameTable]
    ret

.global PicoGetWinDllNameTableAddr
PicoGetWinDllNameTableAddr:
    lea rax, [rip + PicoWinDllNameTable]
    ret

.global PicoGetSysvVulkanTableAddr
PicoGetSysvVulkanTableAddr:
    lea rax, [rip + PicoSysvVulkanTable]
    ret

.global PicoGetSysvVulkanNameTableAddr
PicoGetSysvVulkanNameTableAddr:
    lea rax, [rip + PicoSysvVulkanNameTable]
    ret

.global PicoGetSysvDlsymAddr
PicoGetSysvDlsymAddr:
    lea rax, [rip + PicoSysv_Dlsym]
    ret

.global PicoGetDx12VtableTableAddr
PicoGetDx12VtableTableAddr:
    lea rax, [rip + PicoDx12VtableTable]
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

.macro DEFINE_SYSV_THUNK sysv_sym, win64_sym
.global \sysv_sym
\sysv_sym:
    sub rsp, 56
    mov qword ptr [rsp + 32], r8
    mov qword ptr [rsp + 40], r9
    mov r9, rcx
    mov r8, rdx
    mov rdx, rsi
    mov rcx, rdi
    call \win64_sym
    add rsp, 56
    ret
.endm

DEFINE_SYSV_THUNK PicoSysv_Dlsym, PicoLinux_Dlsym
DEFINE_SYSV_THUNK PicoSysv_wl_display_connect, PicoWl_DisplayConnect
DEFINE_SYSV_THUNK PicoSysv_wl_compositor_create_surface, PicoWl_CompositorCreateSurface
DEFINE_SYSV_THUNK PicoSysv_vkAllocateCommandBuffers, PicoVk_AllocateCommandBuffers
DEFINE_SYSV_THUNK PicoSysv_vkBeginCommandBuffer, PicoVk_BeginCommandBuffer
DEFINE_SYSV_THUNK PicoSysv_vkCmdBeginRendering, PicoVk_CmdBeginRendering
DEFINE_SYSV_THUNK PicoSysv_vkCmdBindVertexBuffers, PicoVk_CmdBindVertexBuffers
DEFINE_SYSV_THUNK PicoSysv_vkCmdClearAttachments, PicoVk_CmdClearAttachments
DEFINE_SYSV_THUNK PicoSysv_vkCmdDispatch, PicoVk_CmdDispatch
DEFINE_SYSV_THUNK PicoSysv_vkCmdDraw, PicoVk_CmdDraw
DEFINE_SYSV_THUNK PicoSysv_vkCmdEndRendering, PicoVk_CmdEndRendering
DEFINE_SYSV_THUNK PicoSysv_vkCmdPipelineBarrier, PicoVk_CmdPipelineBarrier
DEFINE_SYSV_THUNK PicoSysv_vkCreateDevice, PicoVk_CreateDevice
DEFINE_SYSV_THUNK PicoSysv_vkCreateInstance, PicoVk_CreateInstance
DEFINE_SYSV_THUNK PicoSysv_vkCreateSwapchainKHR, PicoVk_CreateSwapchainKHR
DEFINE_SYSV_THUNK PicoSysv_vkCreateWaylandSurfaceKHR, PicoVk_CreateWaylandSurfaceKHR
DEFINE_SYSV_THUNK PicoSysv_vkCreateWin32SurfaceKHR, PicoVk_CreateWin32SurfaceKHR
DEFINE_SYSV_THUNK PicoSysv_vkEndCommandBuffer, PicoVk_EndCommandBuffer
DEFINE_SYSV_THUNK PicoSysv_vkEnumeratePhysicalDevices, PicoVk_EnumeratePhysicalDevices
DEFINE_SYSV_THUNK PicoSysv_vkGetInstanceProcAddr, PicoVk_GetInstanceProcAddr
DEFINE_SYSV_THUNK PicoSysv_vkGetSwapchainImagesKHR, PicoVk_GetSwapchainImagesKHR
DEFINE_SYSV_THUNK PicoSysv_vkQueuePresentKHR, PicoVk_QueuePresentKHR
DEFINE_SYSV_THUNK PicoSysv_vkQueueSubmit, PicoVk_QueueSubmit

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

.section .rdata,"dr"
.p2align 3
PicoWinExportTable:
    .quad PicoWin_NtClose
    .quad PicoWin_NtQueryPerformanceCounter
    .quad PicoWin_RtlGetVersion
    .quad PicoWin_AcquireSRWLockExclusive
    .quad PicoWin_CloseHandle
    .quad PicoWin_CreateEventA
    .quad PicoWin_CreateEventW
    .quad PicoWin_CreateFileA
    .quad PicoWin_CreateThread
    .quad PicoWin_DeleteFileA
    .quad PicoWin_ExitProcess
    .quad PicoWin_FreeLibrary
    .quad PicoWin_GetCommandLineA
    .quad PicoWin_GetCurrentProcessId
    .quad PicoWin_GetCurrentThreadId
    .quad PicoWin_GetFileSizeEx
    .quad PicoWin_GetLastError
    .quad PicoWin_GetModuleHandleA
    .quad PicoWin_GetModuleHandleW
    .quad PicoWin_GetProcAddress
    .quad PicoWin_GetProcessHeap
    .quad PicoWin_GetStdHandle
    .quad PicoWin_GetSystemTimeAsFileTime
    .quad PicoWin_HeapAlloc
    .quad PicoWin_HeapFree
    .quad PicoWin_HeapReAlloc
    .quad PicoWin_InitializeSRWLock
    .quad PicoWin_LoadLibraryA
    .quad PicoWin_LoadLibraryExA
    .quad PicoWin_LoadLibraryExW
    .quad PicoWin_LoadLibraryW
    .quad PicoWin_QueryPerformanceCounter
    .quad PicoWin_QueryPerformanceFrequency
    .quad PicoWin_ReadFile
    .quad PicoWin_ReleaseSRWLockExclusive
    .quad PicoWin_SetEvent
    .quad PicoWin_SetFilePointerEx
    .quad PicoWin_SetLastError
    .quad PicoWin_Sleep
    .quad PicoWin_TlsAlloc
    .quad PicoWin_TlsFree
    .quad PicoWin_TlsGetValue
    .quad PicoWin_TlsSetValue
    .quad PicoWin_VirtualAlloc
    .quad PicoWin_VirtualFree
    .quad PicoWin_WaitForSingleObject
    .quad PicoWin_WaitOnAddress
    .quad PicoWin_WakeByAddressAll
    .quad PicoWin_WriteFile
    .quad PicoWin_CreateWindowExW
    .quad PicoWin_DestroyWindow
    .quad PicoVk_AllocateCommandBuffers
    .quad PicoVk_BeginCommandBuffer
    .quad PicoVk_CmdBeginRendering
    .quad PicoVk_CmdBindVertexBuffers
    .quad PicoVk_CmdClearAttachments
    .quad PicoVk_CmdDispatch
    .quad PicoVk_CmdDraw
    .quad PicoVk_CmdEndRendering
    .quad PicoVk_CmdPipelineBarrier
    .quad PicoVk_CreateDevice
    .quad PicoVk_CreateInstance
    .quad PicoVk_CreateSwapchainKHR
    .quad PicoVk_CreateWaylandSurfaceKHR
    .quad PicoVk_CreateWin32SurfaceKHR
    .quad PicoVk_EndCommandBuffer
    .quad PicoVk_EnumeratePhysicalDevices
    .quad PicoVk_GetInstanceProcAddr
    .quad PicoVk_GetSwapchainImagesKHR
    .quad PicoVk_QueuePresentKHR
    .quad PicoVk_QueueSubmit
    .quad PicoCrt_calloc
    .quad PicoCrt_free
    .quad PicoCrt_malloc
    .quad PicoCrt_memcmp
    .quad PicoCrt_memcpy
    .quad PicoCrt_memmove
    .quad PicoCrt_memset
    .quad PicoCrt_realloc
    .quad PicoCrt_strcmp
    .quad PicoCrt_strlen
    .quad PicoDxgi_CreateDXGIFactory1
    .quad PicoDxgi_CreateDXGIFactory2
    .quad PicoD3d12_CreateDevice
    .quad PicoD3d12_GetDebugInterface

.p2align 3
PicoSysvVulkanTable:
    .quad PicoSysv_vkAllocateCommandBuffers
    .quad PicoSysv_vkBeginCommandBuffer
    .quad PicoSysv_vkCmdBeginRendering
    .quad PicoSysv_vkCmdBindVertexBuffers
    .quad PicoSysv_vkCmdClearAttachments
    .quad PicoSysv_vkCmdDispatch
    .quad PicoSysv_vkCmdDraw
    .quad PicoSysv_vkCmdEndRendering
    .quad PicoSysv_vkCmdPipelineBarrier
    .quad PicoSysv_vkCreateDevice
    .quad PicoSysv_vkCreateInstance
    .quad PicoSysv_vkCreateSwapchainKHR
    .quad PicoSysv_vkCreateWaylandSurfaceKHR
    .quad PicoSysv_vkCreateWin32SurfaceKHR
    .quad PicoSysv_vkEndCommandBuffer
    .quad PicoSysv_vkEnumeratePhysicalDevices
    .quad PicoSysv_vkGetInstanceProcAddr
    .quad PicoSysv_vkGetSwapchainImagesKHR
    .quad PicoSysv_vkQueuePresentKHR
    .quad PicoSysv_vkQueueSubmit
    .quad PicoSysv_wl_display_connect
    .quad PicoSysv_wl_compositor_create_surface

.p2align 3
PicoWinDllNameTable:
    .quad .Ldll_ntdll
    .quad .Ldll_kernelbase
    .quad .Ldll_user32
    .quad .Ldll_vulkan1
    .quad .Ldll_ucrtbase
    .quad .Ldll_kernel32
    .quad .Ldll_dxgi
    .quad .Ldll_d3d12

.p2align 3
PicoWinExportNameTable:
    .quad .Lsym_NtClose
    .quad .Lsym_NtQueryPerformanceCounter
    .quad .Lsym_RtlGetVersion
    .quad .Lsym_AcquireSRWLockExclusive
    .quad .Lsym_CloseHandle
    .quad .Lsym_CreateEventA
    .quad .Lsym_CreateEventW
    .quad .Lsym_CreateFileA
    .quad .Lsym_CreateThread
    .quad .Lsym_DeleteFileA
    .quad .Lsym_ExitProcess
    .quad .Lsym_FreeLibrary
    .quad .Lsym_GetCommandLineA
    .quad .Lsym_GetCurrentProcessId
    .quad .Lsym_GetCurrentThreadId
    .quad .Lsym_GetFileSizeEx
    .quad .Lsym_GetLastError
    .quad .Lsym_GetModuleHandleA
    .quad .Lsym_GetModuleHandleW
    .quad .Lsym_GetProcAddress
    .quad .Lsym_GetProcessHeap
    .quad .Lsym_GetStdHandle
    .quad .Lsym_GetSystemTimeAsFileTime
    .quad .Lsym_HeapAlloc
    .quad .Lsym_HeapFree
    .quad .Lsym_HeapReAlloc
    .quad .Lsym_InitializeSRWLock
    .quad .Lsym_LoadLibraryA
    .quad .Lsym_LoadLibraryExA
    .quad .Lsym_LoadLibraryExW
    .quad .Lsym_LoadLibraryW
    .quad .Lsym_QueryPerformanceCounter
    .quad .Lsym_QueryPerformanceFrequency
    .quad .Lsym_ReadFile
    .quad .Lsym_ReleaseSRWLockExclusive
    .quad .Lsym_SetEvent
    .quad .Lsym_SetFilePointerEx
    .quad .Lsym_SetLastError
    .quad .Lsym_Sleep
    .quad .Lsym_TlsAlloc
    .quad .Lsym_TlsFree
    .quad .Lsym_TlsGetValue
    .quad .Lsym_TlsSetValue
    .quad .Lsym_VirtualAlloc
    .quad .Lsym_VirtualFree
    .quad .Lsym_WaitForSingleObject
    .quad .Lsym_WaitOnAddress
    .quad .Lsym_WakeByAddressAll
    .quad .Lsym_WriteFile
    .quad .Lsym_CreateWindowExW
    .quad .Lsym_DestroyWindow
    .quad .Lsym_vkAllocateCommandBuffers
    .quad .Lsym_vkBeginCommandBuffer
    .quad .Lsym_vkCmdBeginRendering
    .quad .Lsym_vkCmdBindVertexBuffers
    .quad .Lsym_vkCmdClearAttachments
    .quad .Lsym_vkCmdDispatch
    .quad .Lsym_vkCmdDraw
    .quad .Lsym_vkCmdEndRendering
    .quad .Lsym_vkCmdPipelineBarrier
    .quad .Lsym_vkCreateDevice
    .quad .Lsym_vkCreateInstance
    .quad .Lsym_vkCreateSwapchainKHR
    .quad .Lsym_vkCreateWaylandSurfaceKHR
    .quad .Lsym_vkCreateWin32SurfaceKHR
    .quad .Lsym_vkEndCommandBuffer
    .quad .Lsym_vkEnumeratePhysicalDevices
    .quad .Lsym_vkGetInstanceProcAddr
    .quad .Lsym_vkGetSwapchainImagesKHR
    .quad .Lsym_vkQueuePresentKHR
    .quad .Lsym_vkQueueSubmit
    .quad .Lsym_calloc
    .quad .Lsym_free
    .quad .Lsym_malloc
    .quad .Lsym_memcmp
    .quad .Lsym_memcpy
    .quad .Lsym_memmove
    .quad .Lsym_memset
    .quad .Lsym_realloc
    .quad .Lsym_strcmp
    .quad .Lsym_strlen
    .quad .Lsym_CreateDXGIFactory1
    .quad .Lsym_CreateDXGIFactory2
    .quad .Lsym_D3D12CreateDevice
    .quad .Lsym_D3D12GetDebugInterface

.p2align 3
PicoSysvVulkanNameTable:
    .quad .Lsym_vkAllocateCommandBuffers
    .quad .Lsym_vkBeginCommandBuffer
    .quad .Lsym_vkCmdBeginRendering
    .quad .Lsym_vkCmdBindVertexBuffers
    .quad .Lsym_vkCmdClearAttachments
    .quad .Lsym_vkCmdDispatch
    .quad .Lsym_vkCmdDraw
    .quad .Lsym_vkCmdEndRendering
    .quad .Lsym_vkCmdPipelineBarrier
    .quad .Lsym_vkCreateDevice
    .quad .Lsym_vkCreateInstance
    .quad .Lsym_vkCreateSwapchainKHR
    .quad .Lsym_vkCreateWaylandSurfaceKHR
    .quad .Lsym_vkCreateWin32SurfaceKHR
    .quad .Lsym_vkEndCommandBuffer
    .quad .Lsym_vkEnumeratePhysicalDevices
    .quad .Lsym_vkGetInstanceProcAddr
    .quad .Lsym_vkGetSwapchainImagesKHR
    .quad .Lsym_vkQueuePresentKHR
    .quad .Lsym_vkQueueSubmit
    .quad .Lsym_wl_display_connect
    .quad .Lsym_wl_compositor_create_surface

.Ldll_ntdll: .asciz "ntdll.dll"
.Ldll_kernelbase: .asciz "kernelbase.dll"
.Ldll_user32: .asciz "user32.dll"
.Ldll_vulkan1: .asciz "vulkan-1.dll"
.Ldll_ucrtbase: .asciz "ucrtbase.dll"
.Ldll_kernel32: .asciz "kernel32.dll"
.Lsym_NtClose: .asciz "NtClose"
.Lsym_NtQueryPerformanceCounter: .asciz "NtQueryPerformanceCounter"
.Lsym_RtlGetVersion: .asciz "RtlGetVersion"
.Lsym_AcquireSRWLockExclusive: .asciz "AcquireSRWLockExclusive"
.Lsym_CloseHandle: .asciz "CloseHandle"
.Lsym_CreateFileA: .asciz "CreateFileA"
.Lsym_CreateThread: .asciz "CreateThread"
.Lsym_DeleteFileA: .asciz "DeleteFileA"
.Lsym_ExitProcess: .asciz "ExitProcess"
.Lsym_FreeLibrary: .asciz "FreeLibrary"
.Lsym_GetCommandLineA: .asciz "GetCommandLineA"
.Lsym_GetCurrentProcessId: .asciz "GetCurrentProcessId"
.Lsym_GetCurrentThreadId: .asciz "GetCurrentThreadId"
.Lsym_GetFileSizeEx: .asciz "GetFileSizeEx"
.Lsym_GetLastError: .asciz "GetLastError"
.Lsym_GetModuleHandleA: .asciz "GetModuleHandleA"
.Lsym_GetProcAddress: .asciz "GetProcAddress"
.Lsym_GetProcessHeap: .asciz "GetProcessHeap"
.Lsym_GetStdHandle: .asciz "GetStdHandle"
.Lsym_GetSystemTimeAsFileTime: .asciz "GetSystemTimeAsFileTime"
.Lsym_HeapAlloc: .asciz "HeapAlloc"
.Lsym_HeapFree: .asciz "HeapFree"
.Lsym_HeapReAlloc: .asciz "HeapReAlloc"
.Lsym_InitializeSRWLock: .asciz "InitializeSRWLock"
.Lsym_LoadLibraryA: .asciz "LoadLibraryA"
.Lsym_QueryPerformanceCounter: .asciz "QueryPerformanceCounter"
.Lsym_QueryPerformanceFrequency: .asciz "QueryPerformanceFrequency"
.Lsym_ReadFile: .asciz "ReadFile"
.Lsym_ReleaseSRWLockExclusive: .asciz "ReleaseSRWLockExclusive"
.Lsym_SetFilePointerEx: .asciz "SetFilePointerEx"
.Lsym_SetLastError: .asciz "SetLastError"
.Lsym_Sleep: .asciz "Sleep"
.Lsym_TlsAlloc: .asciz "TlsAlloc"
.Lsym_TlsFree: .asciz "TlsFree"
.Lsym_TlsGetValue: .asciz "TlsGetValue"
.Lsym_TlsSetValue: .asciz "TlsSetValue"
.Lsym_VirtualAlloc: .asciz "VirtualAlloc"
.Lsym_VirtualFree: .asciz "VirtualFree"
.Lsym_WaitForSingleObject: .asciz "WaitForSingleObject"
.Lsym_WaitOnAddress: .asciz "WaitOnAddress"
.Lsym_WakeByAddressAll: .asciz "WakeByAddressAll"
.Lsym_WriteFile: .asciz "WriteFile"
.Lsym_CreateWindowExW: .asciz "CreateWindowExW"
.Lsym_DestroyWindow: .asciz "DestroyWindow"
.Lsym_vkAllocateCommandBuffers: .asciz "vkAllocateCommandBuffers"
.Lsym_vkBeginCommandBuffer: .asciz "vkBeginCommandBuffer"
.Lsym_vkCmdBeginRendering: .asciz "vkCmdBeginRendering"
.Lsym_vkCmdBindVertexBuffers: .asciz "vkCmdBindVertexBuffers"
.Lsym_vkCmdClearAttachments: .asciz "vkCmdClearAttachments"
.Lsym_vkCmdDispatch: .asciz "vkCmdDispatch"
.Lsym_vkCmdDraw: .asciz "vkCmdDraw"
.Lsym_vkCmdEndRendering: .asciz "vkCmdEndRendering"
.Lsym_vkCmdPipelineBarrier: .asciz "vkCmdPipelineBarrier"
.Lsym_vkCreateDevice: .asciz "vkCreateDevice"
.Lsym_vkCreateInstance: .asciz "vkCreateInstance"
.Lsym_vkCreateSwapchainKHR: .asciz "vkCreateSwapchainKHR"
.Lsym_vkCreateWaylandSurfaceKHR: .asciz "vkCreateWaylandSurfaceKHR"
.Lsym_vkCreateWin32SurfaceKHR: .asciz "vkCreateWin32SurfaceKHR"
.Lsym_vkEndCommandBuffer: .asciz "vkEndCommandBuffer"
.Lsym_vkEnumeratePhysicalDevices: .asciz "vkEnumeratePhysicalDevices"
.Lsym_vkGetInstanceProcAddr: .asciz "vkGetInstanceProcAddr"
.Lsym_vkGetSwapchainImagesKHR: .asciz "vkGetSwapchainImagesKHR"
.Lsym_vkQueuePresentKHR: .asciz "vkQueuePresentKHR"
.Lsym_vkQueueSubmit: .asciz "vkQueueSubmit"
.Lsym_calloc: .asciz "calloc"
.Lsym_free: .asciz "free"
.Lsym_malloc: .asciz "malloc"
.Lsym_memcmp: .asciz "memcmp"
.Lsym_memcpy: .asciz "memcpy"
.Lsym_memmove: .asciz "memmove"
.Lsym_memset: .asciz "memset"
.Lsym_realloc: .asciz "realloc"
.Lsym_strcmp: .asciz "strcmp"
.Lsym_strlen: .asciz "strlen"
.Lsym_wl_display_connect: .asciz "wl_display_connect"
.Lsym_wl_compositor_create_surface: .asciz "wl_compositor_create_surface"
.Ldll_dxgi: .asciz "dxgi.dll"
.Ldll_d3d12: .asciz "d3d12.dll"
.Lsym_CreateEventA: .asciz "CreateEventA"
.Lsym_CreateEventW: .asciz "CreateEventW"
.Lsym_GetModuleHandleW: .asciz "GetModuleHandleW"
.Lsym_LoadLibraryExA: .asciz "LoadLibraryExA"
.Lsym_LoadLibraryExW: .asciz "LoadLibraryExW"
.Lsym_LoadLibraryW: .asciz "LoadLibraryW"
.Lsym_SetEvent: .asciz "SetEvent"
.Lsym_CreateDXGIFactory1: .asciz "CreateDXGIFactory1"
.Lsym_CreateDXGIFactory2: .asciz "CreateDXGIFactory2"
.Lsym_D3D12CreateDevice: .asciz "D3D12CreateDevice"
.Lsym_D3D12GetDebugInterface: .asciz "D3D12GetDebugInterface"

.p2align 3
PicoDx12VtableTable:
    .quad PicoVt_IDXGIFactory4
    .quad PicoVt_IDXGIAdapter1
    .quad PicoVt_IDXGISwapChain3
    .quad PicoVt_ID3D12Device
    .quad PicoVt_ID3D12CommandQueue
    .quad PicoVt_ID3D12CommandAllocator
    .quad PicoVt_ID3D12GraphicsCommandList
    .quad PicoVt_ID3D12Resource
    .quad PicoVt_ID3D12Fence
    .quad PicoVt_ID3D12DescriptorHeap

.p2align 3
PicoVt_IDXGIFactory4:
    .quad PicoDx12_QueryInterface
    .quad PicoDx12_AddRef
    .quad PicoDx12_Release
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDxgi_EnumAdapters1
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDxgi_EnumAdapters1
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDxgi_CreateSwapChainForHwnd
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk

.p2align 3
PicoVt_IDXGIAdapter1:
    .quad PicoDx12_QueryInterface
    .quad PicoDx12_AddRef
    .quad PicoDx12_Release
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDxgiAdapter_GetDesc
    .quad PicoDx12_StubOk
    .quad PicoDxgiAdapter_GetDesc1

.p2align 3
PicoVt_IDXGISwapChain3:
    .quad PicoDx12_QueryInterface
    .quad PicoDx12_AddRef
    .quad PicoDx12_Release
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDxgiSwap_Present
    .quad PicoDxgiSwap_GetBuffer
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDxgiSwap_Present
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDxgiSwap_GetCurrentBackBufferIndex
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk

.p2align 3
PicoVt_ID3D12Device:
    .quad PicoDx12_QueryInterface
    .quad PicoDx12_AddRef
    .quad PicoDx12_Release
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoD3d12Dev_CreateCommandQueue
    .quad PicoD3d12Dev_CreateCommandAllocator
    .quad PicoD3d12Dev_CreateGraphicsPipelineState
    .quad PicoD3d12Dev_CreateGraphicsPipelineState
    .quad PicoD3d12Dev_CreateCommandList
    .quad PicoDx12_StubOk
    .quad PicoD3d12Dev_CreateDescriptorHeap
    .quad PicoD3d12Dev_GetDescriptorHandleIncrementSize
    .quad PicoD3d12Dev_CreateRootSignature
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoD3d12Dev_CreateCommittedResource
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoD3d12Dev_CreateFence
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubOk

.p2align 3
PicoVt_ID3D12CommandQueue:
    .quad PicoDx12_QueryInterface
    .quad PicoDx12_AddRef
    .quad PicoDx12_Release
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoD3d12Queue_ExecuteCommandLists
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoD3d12Queue_Signal
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk

.p2align 3
PicoVt_ID3D12CommandAllocator:
    .quad PicoDx12_QueryInterface
    .quad PicoDx12_AddRef
    .quad PicoDx12_Release
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk

.p2align 3
PicoVt_ID3D12GraphicsCommandList:
    .quad PicoDx12_QueryInterface
    .quad PicoDx12_AddRef
    .quad PicoDx12_Release
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoD3d12List_Close
    .quad PicoD3d12List_Reset
    .quad PicoDx12_StubVoid
    .quad PicoD3d12List_DrawInstanced
    .quad PicoDx12_StubVoid
    .quad PicoD3d12List_Dispatch
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoD3d12List_IASetVertexBuffers
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoD3d12List_ClearRenderTargetView
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubVoid

.p2align 3
PicoVt_ID3D12Resource:
    .quad PicoDx12_QueryInterface
    .quad PicoDx12_AddRef
    .quad PicoDx12_Release
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoD3d12Res_Map
    .quad PicoDx12_StubVoid
    .quad PicoDx12_StubOk
    .quad PicoD3d12Res_GetGPUVirtualAddress
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk

.p2align 3
PicoVt_ID3D12Fence:
    .quad PicoDx12_QueryInterface
    .quad PicoDx12_AddRef
    .quad PicoDx12_Release
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoD3d12Fence_GetCompletedValue
    .quad PicoD3d12Fence_SetEventOnCompletion
    .quad PicoDx12_StubOk

.p2align 3
PicoVt_ID3D12DescriptorHeap:
    .quad PicoDx12_QueryInterface
    .quad PicoDx12_AddRef
    .quad PicoDx12_Release
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoDx12_StubOk
    .quad PicoD3d12Heap_GetCPUStart
    .quad PicoD3d12Heap_GetCPUStart
