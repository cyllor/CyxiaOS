// Static AArch64 Linux process trial. No libc, dynamic linker or native calls.
// A nonzero exit code names the failing assertion; success leaves two faulted
// anonymous pages for the real process retirement path to reclaim.

.macro call number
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

.macro anonymous protection
    mov x0, xzr
    mov x1, #4096
    mov x2, #\protection
    mov x3, #0x22
    mov x4, #-1
    mov x5, xzr
.endm

.macro mapped_result target
    cmp x0, #0
    b.le .Lfailed
    tst x0, #4095
    b.ne .Lfailed
    mov \target, x0
.endm

.text
.p2align 2
.global _start
_start:
    phase 1
    mov x9, sp
    tst x9, #15
    b.ne .Lfailed
    ldp x9, x10, [sp]
    ldr x11, [sp, #16]
    orr x9, x9, x10
    orr x9, x9, x11
    cbnz x9, .Lfailed       // argc=0, argv[0]=NULL, envp[0]=NULL.

    phase 2
    mov x0, xzr
    call 0x40              // Linux write; must not become Native ControlRPC.
    expect -38
    phase 3
    mov x0, xzr
    call 0x50              // Linux fstat; must not become a native service.
    expect -38
    phase 4
    call 233               // madvise is outside the admitted VM slice.
    expect -38

    phase 5
    anonymous 3
    mov x1, xzr
    call 222
    expect -22
    phase 6
    anonymous 5
    call 222
    expect -1              // Linux flags cannot grant native execute rights.
    phase 7
    anonymous 3
    mov x3, #0x21
    call 222
    expect -95             // Shared mappings are not this private-VM slice.

    phase 8
    anonymous 0
    // This feature inherits the browser-trial geometry: [64,128) GiB is a
    // reservable guard that cannot be committed. Request its 128 GiB sandbox
    // as a nonfixed hint; this does not test generic Linux address placement.
    mov x0, #0x20
    lsl x0, x0, #32
    call 222
    mapped_result x20
    phase 9
    mov x0, x20
    mov x1, #4096
    mov x2, #3
    call 226               // Activate still-unbacked page before its first fault.
    expect 0
    phase 10
    ldr x0, [x20]
    expect 0
    mov x21, #0x3765
    str x21, [x20]
    ldr x0, [x20]
    cmp x0, x21
    b.ne .Lfailed

    phase 11
    mov x0, x20
    mov x1, #4096
    mov x2, #3
    call 226
    expect 0
    phase 12
    mov x0, x20
    mov x1, #4096
    mov x2, #1
    call 226
    expect -95             // Existing PTE permission BBM is not faked as success.
    phase 13
    mov x0, x20
    mov x1, #4096
    call 215
    expect 0               // Pending unmap must finish before returning to EL0.
    phase 14
    mov x0, x20
    mov x1, #4096
    call 215
    expect 0               // Empty-range completion is a distinct request.

    phase 15
    anonymous 3
    call 222
    mapped_result x22
    cmp x22, x20            // Lowest free address after acknowledged retirement.
    b.ne .Lfailed
    phase 16
    ldr x0, [x22]
    expect 0               // No stale content from the former frame ownership.
    str x21, [x22]
    phase 17
    anonymous 3
    call 222
    mapped_result x23
    cmp x23, x22
    b.eq .Lfailed
    phase 18
    ldr x0, [x23]
    expect 0
    str x21, [x23]
    ldr x0, [x22]
    cmp x0, x21
    b.ne .Lfailed

    mov x0, xzr
    call 93
    // A successful exit must never resume the user context.
    brk #0
.Lfailed:
    mov x0, x19
    call 93
    brk #0
