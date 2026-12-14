.intel_syntax noprefix
.text

.global RingBenchWorkerStub
RingBenchWorkerStub:
    mov rcx, rdi
    and rsp, -16
    sub rsp, 32
    call RingBenchWorkerEntry
    mov rax, 8
    mov rdi, 0xBA5A1708E8170001
    mov r11, 0x00007FFFFFFF0000
    call r11
.Lrb_worker_trap:
    ud2

.global SipGetWorkerStubAddr
SipGetWorkerStubAddr:
    lea rax, [rip + RingBenchWorkerStub]
    ret
