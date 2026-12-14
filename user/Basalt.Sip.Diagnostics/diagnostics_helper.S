.intel_syntax noprefix

.text

.global DiagGetCurrentRip
DiagGetCurrentRip:
    lea rax, [rip]
    ret
