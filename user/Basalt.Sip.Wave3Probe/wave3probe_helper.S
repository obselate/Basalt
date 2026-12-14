.intel_syntax noprefix

.text

.global Wave3GetCurrentRip
Wave3GetCurrentRip:
    lea rax, [rip]
    ret
