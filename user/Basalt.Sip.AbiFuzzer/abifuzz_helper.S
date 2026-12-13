.intel_syntax noprefix
.text

.extern AbiFuzzSiblingEntry

.global AbiFuzzSiblingStub
AbiFuzzSiblingStub:
    mov rcx, rdi
    sub rsp, 40
    call AbiFuzzSiblingEntry
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
.Laf_sib_trap:
    ud2

.global AbiFuzzGetSiblingStubAddr
AbiFuzzGetSiblingStubAddr:
    lea rax, [rip + AbiFuzzSiblingStub]
    ret

.global AbiFuzzTriggerKnownFreezeFault
AbiFuzzTriggerKnownFreezeFault:
    mov rbx, 0xBA5A1706B0000001
    mov r12, 0xBA5A170612000002
    mov r13, 0xBA5A170613000003
    mov r14, 0xBA5A170614000004
    mov r15, 0xBA5A170615000005
.global AbiFuzzKnownFreezeFaultRip
AbiFuzzKnownFreezeFaultRip:
    mov rax, qword ptr [rcx]
    ret

.global AbiFuzzGetKnownFreezeFaultRip
AbiFuzzGetKnownFreezeFaultRip:
    lea rax, [rip + AbiFuzzKnownFreezeFaultRip]
    ret

.global AbiFuzzSacrificialChildStart
AbiFuzzSacrificialChildStart:
    xor eax, eax
    mov rdi, 4096
    xor esi, esi
    syscall
    mov rax, 0x0FE0
    mov rax, qword ptr [rax]
    ud2
.global AbiFuzzSacrificialChildEnd
AbiFuzzSacrificialChildEnd:

.global AbiFuzzGetSacrificialChildStart
AbiFuzzGetSacrificialChildStart:
    lea rax, [rip + AbiFuzzSacrificialChildStart]
    ret

.global AbiFuzzGetSacrificialChildEnd
AbiFuzzGetSacrificialChildEnd:
    lea rax, [rip + AbiFuzzSacrificialChildEnd]
    ret
