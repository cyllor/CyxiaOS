// PUBLIC three-process profile: Browser execs Zygote; Zygote forks Renderer.
.macro call nr
    mov x8, #\nr
    svc #0
.endm
.macro phase n
    mov x19, #\n
.endm
.macro expect n
    mov x9, #\n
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
.type _start,%function
_start:
    adrp x24, message
    add x24, x24, :lo12:message
    adrp x20, storage
    add x20, x20, :lo12:storage
    mov x9, #0x5231
    movk x9, #0x574e, lsl #16
    movk x9, #0x584f, lsl #32
    movk x9, #0x4359, lsl #48
    str x9, [x24]
    mov x9, #1
    str x9, [x24,#8]
    mov x23, xzr
    phase 1
    owner 1
    // Only the protected exec argument stack selects the Zygote branch.
    ldr x9, [sp]
    cmp x9, #1
    b.ne .Lbrowser
    ldr x9, [sp,#8]
    cbz x9, .Lbrowser
    ldrb w9,[x9]
    cmp w9,#90
    b.eq .Lzygote
.Lbrowser:
    phase 2
    str xzr,[x24,#176]
    owner 2
    mov x0,x20
    mov x1,xzr
    call 59
    expect 0
    ldp w9,w10,[x20]
    cbnz w9,.Lfailed
    cmp w10,#1
    b.ne .Lfailed
    // FD 1 is a real pipe description shared through two derivations.
    mov x9,#1
    str x9,[x24,#176]
    str x9,[x24,#184]
    str x9,[x24,#192]
    str xzr,[x24,#200]
    mov x9,#34
    str x9,[x24,#120]
    mov w9,#1
    str w9,[x24,#256]
    str w9,[x24,#260]
    str w9,[x24,#264]
    str w9,[x24,#268]
    mov w9,#90
    strh w9,[x24,#288]
    phase 3
    owner 3
    ldr x22,[x24,#168]
    cbz x22,.Lfailed
    phase 4
    mov x0,xzr
    add x1,x20,#16
    mov x2,#1
    call 63
    expect 1
    ldrb w9,[x20,#16]
    cmp w9,#0x5a
    b.ne .Lfailed
    phase 5
    mov x0,x22
    add x1,x20,#20
    mov x2,xzr
    mov x3,xzr
    call 260
    cmp x0,x22
    b.ne .Lfailed
    ldr w9,[x20,#20]
    cbnz w9,.Lfailed
    mov x0,xzr
    call 94
    b .Lfailed
.Lzygote:
    phase 6
    mov x9,#1
    str x9,[x24,#176]
    owner 2
    call 172
    mov x26,x0
    call 173
    cbz x0,.Lfailed
    mov x0,xzr
    mov x1,#4096
    mov x2,#3
    mov x3,#34
    mov x4,#-1
    mov x5,xzr
    call 222
    tbnz x0,#63,.Lfailed
    mov x25,x0
    mov x9,#0x1234
    str x9,[x25]
    mov x0,x25
    mov x1,#4096
    mov x2,#1
    call 226
    expect 0
    mov x0,x25
    mov x1,#4096
    mov x2,#3
    call 226
    expect 0
    phase 7
    mov x9,#1
    str x9,[x24,#176]
    str x9,[x24,#184]
    str x9,[x24,#200]
    mov x9,#2
    str x9,[x24,#192]
    mov x9,#34
    str x9,[x24,#120]
    mov w9,#1
    str w9,[x24,#256]
    str w9,[x24,#260]
    str w9,[x24,#264]
    str w9,[x24,#268]
    mov w9,#82
    strh w9,[x24,#288]
    owner 3
    ldr x22,[x24,#168]
    cbz x22,.Lrenderer
    phase 8
    mov x0,x22
    add x1,x20,#20
    mov x2,xzr
    mov x3,xzr
    call 260
    cmp x0,x22
    b.ne .Lfailed
    ldr w9,[x20,#20]
    cbnz w9,.Lfailed
    ldr x9,[x25]
    mov x10,#0x1234
    cmp x9,x10
    b.ne .Lfailed
    mov x0,x25
    mov x1,#4096
    call 215
    expect 0
    mov x0,xzr
    call 93
    b .Lfailed
.Lrenderer:
    phase 9
    str xzr,[x24,#120]
    owner 1
    mov x9,#2
    str x9,[x24,#176]
    mov x9,#1
    str x9,[x24,#184]
    owner 2
    call 173
    cmp x0,x26
    b.ne .Lfailed
    mov x0,xzr
    mov x1,#1
    call 25
    expect -9
    ldr x9,[x25]
    mov x10,#0x1234
    cmp x9,x10
    b.ne .Lfailed
    mov x9,#0x55
    str x9,[x25]
    phase 10
    mov x0,x25
    mov x1,#4096
    mov x2,#1
    call 226
    expect 0
    mov x0,xzr
    mov x1,#4096
    mov x2,#3
    mov x3,#34
    mov x4,#-1
    mov x5,xzr
    call 222
    tbnz x0,#63,.Lfailed
    mov x27,x0
    ldr x9,[x27]
    cbnz x9,.Lfailed
    mov x9,#0x66
    str x9,[x27]
    mov x0,x27
    mov x1,#4096
    call 215
    expect 0
    mov x0,x25
    mov x1,#4096
    call 215
    expect 0
    phase 11
    mov x0,#1
    adrp x1,byte
    add x1,x1,:lo12:byte
    mov x2,#1
    call 64
    expect 1
    mov x0,xzr
    call 93
    b .Lfailed
.size _start,.-_start
.Lfailed:
    mov x0,x19
    call 94
    b .Lfailed
.data
.p2align 12
message:.zero 4096
storage:.zero 32
byte:.byte 0x5a
