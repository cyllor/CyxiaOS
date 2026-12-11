// Whole private-page JIT retirement. No libc/V8 liveness claims.
// Keep one page executable while nine pages retire in two bounded batches.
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
    owner 1                         // Protected session, installed by loader.
    phase 2
    owner 2                         // Protected initial sandbox template.
    phase 3
    no_range
    clear_ticket
    owner 4
    phase 4
    mov x0, xzr
    mov x1, #40960
    mov x2, #3
    mov x3, #0x22
    mov x4, #-1
    mov x5, xzr
    syscall 222
    cmp x0, #0
    b.le .Lfailed
    mov x20, x0
    add x21, x20, #9, lsl #12
    phase 5
    mov w9, #0x0540                  // mov w0, #42
    movk w9, #0x5280, lsl #16
    mov w10, #0x03c0                 // ret
    movk w10, #0xd65f, lsl #16
    mov x22, x20
    mov x25, #9
.Lfill_pages:
    stp w9, w10, [x22]
    add x22, x22, #4096
    subs x25, x25, #1
    b.ne .Lfill_pages
    mov w9, #0x00e0                  // mov w0, #7
    movk w9, #0x5280, lsl #16
    stp w9, w10, [x21]
    phase 6
    mov x22, x20
    mov x25, #9
.Lregister_pages:
    str x22, [x24, #152]
    mov x9, #8
    str x9, [x24, #160]
    owner 7
    add x22, x22, #4096
    subs x25, x25, #1
    b.ne .Lregister_pages
    phase 7
    str x21, [x24, #152]
    owner 7
    phase 8
    no_range
    owner 5
    phase 9
    blr x20
    expect 42
    blr x21
    expect 7
    phase 10
    str x20, [x24, #152]
    mov x9, #36864
    str x9, [x24, #160]
    owner 9                         // Exact stop -> invalidation -> ACK -> free.
    phase 11
    blr x21                         // Other published code remains executable.
    expect 7
    phase 12
    mov x0, x20
    mov x1, #36864
    mov x2, #3
    syscall 226
    expect -13                      // Retired VA cannot become RW or executable.
    phase 13
    mov x0, x20
    mov x1, #36864
    mov x2, #3
    mov x3, #0x22
    movk x3, #0x10, lsl #16          // MAP_FIXED_NOREPLACE
    mov x4, #-1
    mov x5, xzr
    syscall 222
    expect -17                      // No VA alias for a recycled physical page.
    phase 14
    mov x0, x20
    mov x1, #36864
    syscall 215
    expect 0                        // Free acknowledges, VA guard survives.
    phase 15
    no_range
    clear_ticket
    owner 4                         // More JIT work is admitted in this VM.
    phase 16
    mov w9, #0x0120                  // mov w0, #9
    movk w9, #0x5280, lsl #16
    str w9, [x21]
    phase 17
    no_range
    owner 5
    phase 18
    blr x21
    expect 9
    phase 19
    mov x0, xzr
    syscall 93
    brk #0
.size _start, . - _start
.Lfailed:
    mov x0, x19
    syscall 93
    brk #0
