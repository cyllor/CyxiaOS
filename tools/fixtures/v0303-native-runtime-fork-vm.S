// Signed independent-root anonymous fork: copied contents, lazy zero pages, RO protection and OFD identity.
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
.macro owner cmd
    mov x9, #\cmd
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
    call 29
    cbnz x0, .Lfailed
    ldr x9, [x24, #104]
    cbnz x9, .Lfailed
.endm
.text
.p2align 2
.global _start
.type _start, %function
_start:
    adrp x24, message
    add x24, x24, :lo12:message
    mov x9, #0x5231
    movk x9, #0x574e, lsl #16
    movk x9, #0x584f, lsl #32
    movk x9, #0x4359, lsl #48
    str x9, [x24]
    mov x9, #1
    str x9, [x24, #8]
    mov x23, xzr
    phase 1
    owner 1
    ldr x28, [x24, #48]
    mov x9, #1
    str x9, [x24, #176]       // Initial signed Zygote role, kind 0.
    phase 2
    owner 2
    phase 3
    adrp x20, pipes
    add x20, x20, :lo12:pipes
    mov x0, x20
    mov x1, xzr
    call 59
    expect 0
    ldp w9, w10, [x20]
    cbnz w9, .Lfailed
    cmp w10, #1
    b.ne .Lfailed
    phase 4
    add x0, x20, #8
    mov x1, xzr
    call 59
    expect 0
    phase 5
    mov x0, xzr
    mov x1, #4
    mov x2, #2048
    call 25                  // O_NONBLOCK is shared OFD state.
    expect 0
    phase 6
    adrp x21, canary
    add x21, x21, :lo12:canary
    mov x9, #33
    str x9, [x21]
    // Three inherited VM pages: private populated RW, untouched lazy RW,
    // and populated read-only. The child's writes must never alter the parent.
    mov x0, xzr
    mov x1, #12288
    mov x2, #3
    mov x3, #34
    mov x4, #-1
    mov x5, xzr
    call 222
    tbnz x0, #63, .Lfailed
    mov x25, x0
    mov x9, #0x1234
    str x9, [x25]
    add x26, x25, #8192
    mov x9, #0x5678
    str x9, [x26]
    mov x0, x26
    mov x1, #4096
    mov x2, #1
    call 226
    expect 0
    mov x9, #1
    str x9, [x24, #176]      // argc
    str x9, [x24, #200]      // fork
    mov x9, #2
    str x9, [x24, #184]      // descriptor count
    str x9, [x24, #192]      // Renderer
    mov x9, #68
    str x9, [x24, #120]      // 2 descriptors + "app\0"
    str wzr, [x24, #256]
    str wzr, [x24, #260]
    mov w9, #3
    str w9, [x24, #264]      // child fork-control read fd 0
    mov w9, #1
    str w9, [x24, #268]
    str w9, [x24, #288]
    str w9, [x24, #292]
    str w9, [x24, #300]
    mov w9, #4
    str w9, [x24, #296]      // parent-write fd 1 must be excluded
    mov w9, #0x7061
    movk w9, #0x70, lsl #16
    str w9, [x24, #320]
    owner 3
    ldr x22, [x24, #168]
    cbz x22, .Lchild
    phase 7
    mov x0, #1
    adrp x1, byte
    add x1, x1, :lo12:byte
    mov x2, #1
    call 64
    expect 1
    phase 8
    mov x0, x22
    add x1, x20, #16
    mov x2, xzr
    mov x3, xzr
    call 260
    cmp x0, x22
    b.ne .Lfailed
    ldr w9, [x20, #16]
    cbnz w9, .Lfailed
    phase 9
    ldr x9, [x21]
    cmp x9, #33              // Child private writable backing cannot alias.
    b.ne .Lfailed
    ldr x9, [x25]
    mov x10, #0x1234
    cmp x9, x10
    b.ne .Lfailed
    add x27, x25, #4096
    ldr x9, [x27]            // Parent's untouched page is still its own zero.
    cbnz x9, .Lfailed
    ldr x9, [x26]
    mov x10, #0x5678
    cmp x9, x10
    b.ne .Lfailed
    mov x0, xzr
    mov x1, #3
    call 25
    expect 0                // Child's F_SETFL changed the real shared OFD.
    mov x0, xzr
    call 94
    b .Lfailed
.Lchild:
    phase 10
    str xzr, [x24, #120]
    owner 1
    ldr x9, [x24, #48]
    cmp x9, x28
    b.eq .Lfailed           // Protected child session differs after fork.
    phase 11
    mov x0, #1
    mov x1, #1
    call 25
    expect -9               // Parent-write control FD not inherited.
    phase 12
    mov x0, #2
    mov x1, #1
    call 25
    expect -9               // Other actual parent pipe not whitelisted.
    phase 13
    mov x0, xzr
    mov x1, #3
    call 25
    expect 2048
    mov x0, xzr
    mov x1, #4
    mov x2, xzr
    call 25
    expect 0
    phase 14
    mov x0, xzr
    add x1, x20, #24
    mov x2, #1
    call 63
    expect 1
    ldrb w9, [x20, #24]
    cmp w9, #0x5a
    b.ne .Lfailed
    ldr x9, [x25]
    mov x10, #0x1234
    cmp x9, x10
    b.ne .Lfailed
    mov x9, #44
    str x9, [x25]            // Real copied anonymous page is child-private.
    add x27, x25, #4096
    ldr x9, [x27]            // Child demand fault creates a private zero page.
    cbnz x9, .Lfailed
    mov x9, #77
    str x9, [x27]
    ldr x9, [x26]
    mov x10, #0x5678
    cmp x9, x10
    b.ne .Lfailed
    mov x9, #44
    str x9, [x21]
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
message: .zero 4096
pipes: .zero 32
canary: .quad 0
byte: .byte 0x5a
