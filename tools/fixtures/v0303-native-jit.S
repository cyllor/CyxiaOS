// Isolated AArch64 native-owner trial, STATIC_SELF_CONTAINED (no libc/V8).
// Executes generated code, rewrites the same physical frame, executes again.
.macro syscall number
    mov x8, #\number
    svc #0
.endm
.macro phase number
    mov x19, #\number
.endm
.macro expect value
    mov x9, #\value
    cmp x0, x9
    b.ne .Lfailed
.endm
.macro owner command
    mov x9, #\command
    str x9, [x24, #16]
    add x23, x23, #1
    str x23, [x24, #24]
    str xzr, [x24, #104]
    str xzr, [x24, #112]
    str xzr, [x24, #168]
    mov x0, #1023
    mov x1, #0x5943
    movk x1, #0xd000, lsl #16
    mov x2, x24
    syscall 29
    cbnz x0, .Lfailed
    ldr x9, [x24, #104]
    cbnz x9, .Lfailed
.endm
.macro no_range
    str xzr, [x24, #152]
    str xzr, [x24, #160]
.endm
.macro code_range
    str x20, [x24, #152]
    mov x9, #8
    str x9, [x24, #160]
.endm
.macro clear_ticket
    str xzr, [x24, #128]
    str xzr, [x24, #136]
    str xzr, [x24, #144]
.endm
.text
.p2align 2
.global _start
.type _start, %function
_start:
    sub sp, sp, #4096
    mov x24, sp
    mov x9, x24
    add x10, x24, #4096
.Lzero:
    stp xzr, xzr, [x9], #16
    cmp x9, x10
    b.ne .Lzero
    mov x9, #0x5231
    movk x9, #0x574e, lsl #16
    movk x9, #0x584f, lsl #32
    movk x9, #0x4359, lsl #48
    str x9, [x24]
    mov x9, #1
    str x9, [x24, #8]
    mov x23, xzr
    phase 1
    owner 1                         // Loader-installed protected session.
    phase 2
    owner 2                         // Revalidate browser/initial template.
    phase 3
    no_range
    clear_ticket
    owner 4                         // First native BeginWrite.
    phase 4
    mov x0, xzr
    mov x1, #4096
    mov x2, #3
    mov x3, #0x22
    mov x4, #-1
    mov x5, xzr
    syscall 222
    cmp x0, #0
    b.le .Lfailed
    mov x20, x0
    phase 5
    mov w9, #0x0540                  // mov w0, #42
    movk w9, #0x5280, lsl #16
    mov w10, #0x03c0                 // ret
    movk w10, #0xd65f, lsl #16
    stp w9, w10, [x20]              // Real RW/NX first-touch fault.
    phase 6
    code_range
    owner 7                         // Exact native object registration.
    phase 7
    owner 6                         // Dirty hint cannot reopen execution.
    phase 8
    no_range
    owner 5                         // Native BBM/cache/TLB/target ACK.
    phase 9
    blr x20
    expect 42
    phase 10
    mov x0, x20
    mov x1, #4096
    mov x2, #3
    syscall 226
    expect -13                      // Generic protect cannot bypass owner.
    phase 11
    mov x0, x20
    mov x1, #4096
    syscall 215
    expect -13                      // Generic unmap cannot retire live code.
    phase 12
    no_range
    clear_ticket
    owner 4                         // RX revoked before second RW epoch.
    phase 13
    mov w9, #0x00e0                  // mov w0, #7
    movk w9, #0x5280, lsl #16
    str w9, [x20]
    phase 14
    code_range
    owner 6
    phase 15
    no_range
    owner 5                         // Fresh generation and fresh CPU ACKs.
    phase 16
    blr x20
    expect 7
    phase 17
    mov x0, xzr
    syscall 93                      // Full native context teardown and GC.
    brk #0
.size _start, . - _start
.Lfailed:
    mov x0, x19
    syscall 93
    brk #0
