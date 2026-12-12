// Standalone dynamic AArch64 test. The real interpreter must bind both PLT
// relocations to separate DSOs. Only their combined result can exit cleanly.
.text
#if defined(FIRST)
.global first_value
.type first_value, %function
first_value:
    mov w0, #19
    ret
#elif defined(SECOND)
.global second_value
.type second_value, %function
second_value:
    mov w0, #23
    ret
#else
.global _start
.type _start, %function
_start:
    bl first_value
    mov w19, w0
    bl second_value
    add w0, w19, w0
    cmp w0, #42
    b.ne failure
    // Distinct from the native owner's IPC tables. Confirm both signed
    // limits, fill exactly descriptors 3..63, then close every FILE view.
    sub sp, sp, #16
    mov x0, #0
    mov x1, #7
    mov x2, #0
    mov x3, sp
    mov x8, #261
    svc #0
    cbnz x0, failure
    ldp x9, x10, [sp]
    add sp, sp, #16
    cmp x9, #64
    b.ne failure
    cmp x10, #64
    b.ne failure
    mov x19, #3
open_next:
    mov x0, #-100
    adr x1, library_path
    mov x2, #0
    mov x3, #0
    mov x8, #56
    svc #0
    cmp x19, #64
    b.eq at_limit
    cmp x0, x19
    b.ne failure
    add x19, x19, #1
    b open_next
at_limit:
    cmn x0, #24
    b.ne failure
close_next:
    sub x19, x19, #1
    mov x0, x19
    mov x8, #57
    svc #0
    cbnz x0, failure
    cmp x19, #3
    b.ne close_next
    bl check_browser_vm
    cbnz w0, finish
    mov x0, #1
    adr x1, greeting
    mov x2, #19
    mov x8, #64
    svc #0
    cmp x0, #19
    b.ne failure
    mov x0, #0
    b finish
failure:
    mov x0, #1
finish:
    mov x8, #93
    svc #0
    brk #0
library_path:
    .asciz "/lib/aarch64-linux-gnu/libfirst.so"
greeting:
    .ascii "cyxia-libraries:42\n"
#endif
.section .note.GNU-stack,"",%progbits
