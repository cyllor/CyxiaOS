// Actual CPU2/CPU3 shared-root JIT trial. Both contexts execute generated code.
// The peer never makes an SVC while publication stops and invalidates its root.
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
.macro address reg, name
    adrp \reg, \name
    add \reg, \reg, :lo12:\name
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
    address x25, shared_cells
    address x1, child_stack_top
    add x2, x25, #40
    mov x3, xzr
    add x4, x25, #44
    mov x0, #0x0f00
    movk x0, #0x0131, lsl #16 // VM/FS/FILES/SIGHAND/THREAD + TID/clear.
    syscall 220
    cbz x0, .Lpeer
    cmp x0, #0
    b.lt .Lfailed
.Lwait_ready:
    ldar x9, [x25]
    cbz x9, .Lwait_ready     // Requires a different CPU to reach EL0.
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
    add x9, x25, #8
    stlr x20, [x9]
.Lwait_42:
    add x9, x25, #16
    ldar x9, [x9]
    cmp x9, #42
    b.ne .Lwait_42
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
.Lwait_7:
    add x9, x25, #16
    ldar x9, [x9]
    cmp x9, #7
    b.ne .Lwait_7
    mov x9, #1
    add x10, x25, #24
    stlr x9, [x10]
.Lwait_exit:
    add x0, x25, #44
    ldar w2, [x0]
    cbz w2, .Lpeer_exited
    mov x1, #128
    mov x3, xzr
    syscall 98
    cbz x0, .Lwait_exit
    cmn x0, #11
    b.eq .Lwait_exit
    b .Lfailed
.Lpeer_exited:
    phase 17
    mov x0, xzr
    syscall 93                      // Full native context teardown and GC.
    brk #0
.Lpeer:
    phase 18
    mov x9, #1
    stlr x9, [x25]
.Lpeer_loop:
    add x9, x25, #24
    ldar x9, [x9]
    cbnz x9, .Lpeer_done
    add x9, x25, #8
    ldar x20, [x9]
    cbz x20, .Lpeer_loop
    blr x20
    cmp x0, #42
    b.eq .Lpeer_result
    cmp x0, #7
    b.ne .Lfailed
.Lpeer_result:
    add x9, x25, #16
    stlr x0, [x9]
    b .Lpeer_loop
.Lpeer_done:
    mov x0, xzr
    syscall 93
    brk #0
.size _start, . - _start
.Lfailed:
    mov x0, x19
    syscall 93
    brk #0

.data
.p2align 12
shared_cells: .zero 64
.p2align 4
child_stack: .zero 8192
child_stack_top:
