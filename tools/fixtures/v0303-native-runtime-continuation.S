// Two successive real thread lifetimes plus a blocked pipe read whose FD is
// closed and reused by the other thread. The independent runtime report must
// prove an actual pipe wait; reaching exit(0) alone is not the oracle.
.macro call nr
    mov x8, #\nr
    svc #0
.endm
.macro phase n
    mov x19, #\n
.endm
.macro expect value
    mov x9, #\value
    cmp x0, x9
    b.ne .Lfailed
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
    phase 1
    address x20, cells
    mov x0, x20
    mov x1, xzr
    call 59
    expect 0
    ldp w9, w10, [x20]
    cbnz w9, .Lfailed
    cmp w10, #1
    b.ne .Lfailed
    phase 2
    mov w9, #1
    str w9, [x20, #24]
    address x1, thread_stack_top
    add x2, x20, #8
    address x3, child_tls
    add x4, x20, #12
    mov x0, #0x0f00
    movk x0, #0x013d, lsl #16
    call 220
    cbz x0, .Lthread
    cmp x0, #0
    b.lt .Lfailed
    mov x22, x0
    phase 3
    mov x0, xzr
    add x1, x20, #16
    mov x2, #1
    call 63
    expect 1
    ldrb w9, [x20, #16]
    cmp w9, #0x61
    b.ne .Lfailed
    phase 4
    mov x0, xzr
    add x1, x20, #17
    mov x2, #1
    call 63
    expect -11            // The same integer now names a different empty pipe.
    phase 5
.Ljoin_first:
    ldr w2, [x20, #12]
    cbz w2, .Ljoined_first
    add x0, x20, #12
    mov x1, #128
    mov x3, xzr
    call 98
    cbz x0, .Ljoin_first
    cmn x0, #11
    b.eq .Ljoin_first
    b .Lfailed
.Ljoined_first:
    phase 6
    mov x0, x22
    mov x1, xzr
    call 130
    expect -3             // Retired TID cannot designate a later lifetime.
    phase 7
    mov w9, #2
    str w9, [x20, #24]
    address x1, thread_stack_top
    add x2, x20, #8
    address x3, child_tls
    add x4, x20, #12
    mov x0, #0x0f00
    movk x0, #0x013d, lsl #16
    call 220
    cbz x0, .Lthread
    cmp x0, #0
    b.lt .Lfailed
    add x9, x22, #1
    cmp x0, x9
    b.ne .Lfailed
    mov x23, x0
    phase 8
    mov x0, x22
    mov x1, xzr
    call 130
    expect -3
    phase 9
.Ljoin_second:
    ldr w2, [x20, #12]
    cbz w2, .Ljoined_second
    add x0, x20, #12
    mov x1, #128
    mov x3, xzr
    call 98
    cbz x0, .Ljoin_second
    cmn x0, #11
    b.eq .Ljoin_second
    b .Lfailed
.Ljoined_second:
    ldr w9, [x20, #28]
    cmp w9, #2
    b.ne .Lfailed
    phase 10
    mov x0, x23
    mov x1, xzr
    call 130
    expect -3
    mov x0, xzr
    call 94
    b .Lfailed
.Lthread:
    phase 11
    mrs x9, tpidr_el0
    address x10, child_tls
    cmp x9, x10
    b.ne .Lfailed
    call 178
    mov x21, x0
    call 172
    cmp x0, x21
    b.eq .Lfailed
    ldr w9, [x20, #24]
    cmp w9, #2
    b.eq .Lsecond
    phase 12
    mov x21, #8
.Lyield_parent:
    call 124
    subs x21, x21, #1
    b.ne .Lyield_parent
    phase 13
    mov x0, xzr
    call 57
    expect 0
    add x0, x20, #32
    mov x1, #0x800
    call 59
    expect 0
    ldp w9, w10, [x20, #32]
    cbnz w9, .Lfailed
    cmp w10, #2
    b.ne .Lfailed
    phase 14
    mov x0, #1
    address x1, payload
    mov x2, #1
    call 64
    expect 1              // Old read OFD stays live solely through its lease.
    mov w9, #1
    str w9, [x20, #28]
    mov x0, xzr
    call 93
    b .Lfailed
.Lsecond:
    phase 15
    mov w9, #2
    str w9, [x20, #28]
    mov x0, xzr
    call 93
    b .Lfailed
.size _start, .-_start
.Lfailed:
    mov x0, x19
    call 94
    b .Lfailed
.data
.p2align 12
cells: .zero 48
payload: .byte 0x61
.p2align 3
child_tls: .quad 0x1234
.p2align 4
thread_stack: .zero 8192
thread_stack_top:
