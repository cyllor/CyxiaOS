// Separate single-context Linux trial. A nonzero exit identifies the failed
// assertion. Leave one dirty anonymous page for the protected exit write.
.macro call number
    mov x8, #\number
    svc #0
.endm

.macro phase number
    mov x19, #\number
.endm

.text
.p2align 2
.global _start
.type _start, %function
_start:
    phase 1
    mov x0, #-1
    call 172              // getpid
    cmp x0, #0
    b.le .Lfailed
    cmp x0, w0, sxtw
    b.ne .Lfailed
    mov x22, x0
    phase 2
    mov x0, xzr
    call 178              // gettid
    cmp x0, x22
    b.ne .Lfailed

    phase 3
    mov x0, xzr
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    call 220              // clone is outside this single-context profile.
    cmn x0, #38
    b.ne .Lfailed
    phase 4
    mov x0, xzr
    call 221              // execve
    cmn x0, #38
    b.ne .Lfailed
    phase 5
    mov x0, #-1
    call 260              // wait4
    cmn x0, #38
    b.ne .Lfailed

    phase 6
    mov x0, xzr
    mov x1, #4096
    mov x2, #3
    mov x3, #0x22
    mov x4, #-1
    mov x5, xzr
    call 222              // mmap one private anonymous RW page
    cmp x0, #0
    b.le .Lfailed
    tst x0, #4095
    b.ne .Lfailed
    mov x20, x0
    phase 7
    ldr x9, [x20]
    cbnz x9, .Lfailed
    stp w22, w22, [x20]

    phase 8
    mov x0, x20
    call 96               // set_tid_address
    cmp x0, x22
    b.ne .Lfailed
    phase 9
    mov x0, xzr
    call 96               // NULL cancels the registration.
    cmp x0, x22
    b.ne .Lfailed
    phase 10
    add x0, x20, #4
    call 96               // Exit must use this address, not the first one.
    cmp x0, x22
    b.ne .Lfailed
    ldp w9, w10, [x20]
    cmp w9, w22
    b.ne .Lfailed
    cmp w10, w22          // Registration itself does not write.
    b.ne .Lfailed
    phase 11
    mov x0, xzr
    call 94               // exit_group
    brk #0
.size _start, . - _start
.Lfailed:
    mov x0, x19
    call 93
    brk #0
