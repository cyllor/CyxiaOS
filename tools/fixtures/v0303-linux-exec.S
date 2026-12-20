// Fixed-address Linux entry. Exit 12 means a misaligned SP. Codes 13..27
// identify the first incorrect stack word, counting from argc through AT_NULL.
.text
.p2align 2
.global _start
.type _start, %function
_start:
    mov x19, #12
    mov x9, sp
    tst x9, #15
    b.ne .Lfailed
    adr x10, expected_stack
    mov x11, #15
.Lcheck_stack:
    add x19, x19, #1
    ldr x12, [x9], #8
    ldr x13, [x10], #8
    cmp x12, x13
    b.ne .Lfailed
    subs x11, x11, #1
    b.ne .Lcheck_stack
.size _start, . - _start

// Fall through to the unmodified 10-SVC thread workload. Its failure path
// exits with the phase in x19. The check above never changes SP.
#define _start linux_thread_body
#include "v0303-linux-thread.S"
#undef _start

.section .rodata, "a", %progbits
.p2align 3
.global expected_stack
.type expected_stack, %object
expected_stack:
    .quad 0, 0, 0                  // argc, argv terminator, envp terminator
    .quad 3, 0x01000040           // AT_PHDR
    .quad 4, 56                   // AT_PHENT
    .quad 5, 1                    // AT_PHNUM
    .quad 6, 4096                 // AT_PAGESZ
    .quad 9, 0x01001000           // AT_ENTRY
    .quad 0, 0                    // AT_NULL
.size expected_stack, . - expected_stack
