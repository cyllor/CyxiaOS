// Each signed image has exactly one Linux derivation right. No owner RPC.
.macro call nr
    mov x8, #\nr
    svc #0
.endm
.macro expect value
    mov x9, #\value
    cmp x0, x9
    b.ne .Lfailed
.endm
.macro phase n
    mov x19, #\n
.endm
.macro address reg, name
    adrp \reg, \name
    add \reg, \reg, :lo12:\name
.endm
.macro derive flags
    mov x0, #\flags
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    call 220
.endm
.macro send_byte
    mov x0, #1
    add x1, x20, #16
    mov x2, #1
    call 64
    expect 1
.endm
.macro receive_byte
    mov x0, xzr
    add x1, x20, #17
    mov x2, #1
    call 63
    expect 1
    ldrb w9, [x20, #17]
    cmp w9, #0x5a
    b.ne .Lfailed
.endm

.text
.p2align 2
.global _start
.type _start, %function
_start:
    phase 1
    address x20, cells
    ldr x9, [sp]
#if EXEC
    cmp x9, #1
    b.eq .Lexeced
#endif
    cbnz x9, .Lfailed
    call 172
    mov x21, x0
    cbz x21, .Lfailed
    mov x0, x20
    mov x1, xzr
    call 59
    expect 0
    ldp w9, w10, [x20]
    cbnz w9, .Lfailed
    cmp w10, #1
    b.ne .Lfailed
    phase 2
    mov x9, #33
    str x9, [x20, #8]
#if VFORK
    derive 17
    expect -1
#else
    derive 0x4111
    expect -95
#endif
    phase 3
#if VFORK
    derive 0x4111
#else
    derive 17
#endif
    cbz x0, .Lchild
    cmp x0, xzr
    b.lt .Lfailed
    mov x22, x0
    cmp x22, x21
    b.eq .Lfailed
    phase 4
#if VFORK
    // Before any further syscall the parent must already see the last
    // pre-exec/exit write, including the one after the failed execve.
    ldr x9, [x20, #8]
    cmp x9, #44
    b.ne .Lfailed
#endif
#if VFORK && !EXEC
    receive_byte
#else
    // The new image needs this byte in order to exit. Resuming the parent
    // only at exit instead of exec commit deadlocks the exec case.
    send_byte
#endif
    phase 5
    mov x0, x22
    add x1, x20, #20
    mov x2, xzr
    mov x3, xzr
    call 260
    cmp x0, x22
    b.ne .Lfailed
    ldr w9, [x20, #20]
    mov w10, #0x2500
    cmp w9, w10
    b.ne .Lfailed
    phase 6
    mov x0, x22
    mov x1, xzr
    mov x2, #1
    mov x3, xzr
    call 260
    expect -10
    ldr x9, [x20, #8]
#if VFORK
    cmp x9, #44
#else
    cmp x9, #33
#endif
    b.ne .Lfailed
    phase 7
    mov x0, xzr
    mov x1, #1
    call 25
    expect 0                 // The child's descriptor flags are private.
    mov x0, xzr
    mov x1, #3
    call 25
    expect 2048              // Its open-file description is shared.
    mov x0, xzr
    call 94
    b .Lfailed
.Lchild:
    phase 8
    call 172
    cbz x0, .Lfailed
    cmp x0, x21
    b.eq .Lfailed
    call 173
    cmp x0, x21
    b.ne .Lfailed
    ldr x9, [x20, #8]
    cmp x9, #33
    b.ne .Lfailed
    phase 9
#if VFORK
    address x0, missing
    address x1, argv
    mov x2, xzr
    call 221
    expect -2
    call 124                 // Give an incorrectly awakened parent a turn.
#endif
    mov x9, #44
    str x9, [x20, #8]
#if EXEC
    address x0, path
    address x1, argv
    str x0, [x1]
    add x2, x1, #8
    call 221
    b .Lfailed
.Lexeced:
    // Fresh data plus the original stable PID. The inherited pipe is still
    // live, so a premature shared-root teardown cannot pass this branch.
    ldr x9, [x20, #8]
    cbnz x9, .Lfailed
    mov x9, #55
    str x9, [x20, #8]
#endif
    phase 10
#if VFORK && !EXEC
    send_byte
#else
    receive_byte
#endif
    phase 11
    mov x0, xzr
    mov x1, #2
    mov x2, #1
    call 25
    expect 0
    mov x0, xzr
    mov x1, #4
    mov x2, #2048
    call 25
    expect 0
    mov x0, #37
    call 93
    b .Lfailed
.size _start, .-_start
.Lfailed:
    mov x0, x19
    call 94
    b .Lfailed
.data
.p2align 12
cells: .zero 16
    .byte 0x5a
    .zero 7
argv: .zero 16
path: .asciz "/proc/self/exe"
missing: .asciz "/missing"
