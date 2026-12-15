.text

.extern RingBenchWorkerEntry

.global RingBenchWorkerStub
RingBenchWorkerStub:
    mov x29, xzr
    bl RingBenchWorkerEntry
    mov x8, #8
    movz x0, #0x0001
    movk x0, #0xE817, lsl #16
    movk x0, #0x1708, lsl #32
    movk x0, #0xBA5A, lsl #48
    movz x16, #0x0000
    movk x16, #0xFFFF, lsl #16
    movk x16, #0x7FFF, lsl #32
    blr x16
.Lrb_worker_trap:
    udf #0

.global SipGetWorkerStubAddr
SipGetWorkerStubAddr:
    adr x0, RingBenchWorkerStub
    ret
