// Static AArch64 Linux process trial. No libc, linker service or native calls.
// A nonzero exit code identifies one of the 38 assertions below.
// Success: 27 SVCs, 20 decoded VM requests, 11 necessary mapping faults.
// Keep the signed owned=1/vm=4 physical grant: the FD4 source owns two pages,
// and at most two additional private/anonymous physical pages coexist.
// Sparse mappings peak at five (shared aliases each need a Mapping reference),
// stable reservations at nine. Exit leaves file, shared and anonymous custody.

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

.macro file_mapping fd, length, protection, flags
    mov x0, xzr
    mov x1, #\length
    mov x2, #\protection
    mov x3, #\flags
    mov x4, #\fd
    mov x5, xzr
.endm

.macro mapped_result target
    cmp x0, #0
    b.le .Lfailed
    tst x0, #4095
    b.ne .Lfailed
    mov \target, x0
.endm

.macro elf_magic address
    ldr w0, [\address]
    mov w9, #0x457f
    movk w9, #0x464c, lsl #16
    cmp w0, w9
    b.ne .Lfailed
.endm

.text
.p2align 2
.global _start
.type _start, %function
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
    call 0x40              // Linux write must not become Native ControlRPC.
    expect -38
    phase 3
    mov x0, xzr
    call 0x50              // Linux fstat must not become a native service.
    expect -38
    phase 4
    call 233               // madvise remains outside the admitted VM slice.
    expect -38

    phase 5
    anonymous 3
    mov x1, xzr
    call 222
    expect -22
    phase 6
    anonymous 5
    call 222
    expect -1              // Linux EXEC bits cannot grant native JIT authority.

    phase 7
    anonymous 0
    // [64,128) GiB is the browser guard. Hint at its 128 GiB V8 reservation.
    mov x0, #0x20
    lsl x0, x0, #32
    call 222
    mapped_result x20
    phase 8
    mov x0, x20
    mov x1, #4096
    mov x2, #3
    call 226               // First activation has no committed PTE yet.
    expect 0
    phase 9
    ldr x0, [x20]          // Necessary fault 1: anonymous first touch.
    expect 0
    mov x21, #0x3765
    str x21, [x20]

    phase 10
    mov x0, x20
    mov x1, #4096
    mov x2, #1
    call 226               // Committed RW -> RO must execute real BBM.
    expect 0
    ldr x0, [x20]
    cmp x0, x21
    b.ne .Lfailed
    phase 11
    mov x0, x20
    mov x1, #4096
    mov x2, xzr
    call 226               // RO -> NONE retains its frame and contents.
    expect 0
    phase 12
    mov x0, x20
    mov x1, #4096
    mov x2, #3
    call 226               // NONE -> RW restores the same contents.
    expect 0
    ldr x0, [x20]
    cmp x0, x21
    b.ne .Lfailed
    str x21, [x20]
    phase 13
    mov x0, x20
    mov x1, #4096
    mov x2, #5
    call 226
    expect -1
    ldr x0, [x20]          // Refused EXEC must leave the old RW state intact.
    cmp x0, x21
    b.ne .Lfailed
    phase 14
    mov x0, x20
    mov x1, #4096
    call 215
    expect 0               // Do not resume before actual unmap completion.
    phase 15
    mov x0, x20
    mov x1, #4096
    call 215
    expect 0               // Empty-range completion has its own request key.

    phase 16
    anonymous 3
    call 222
    mapped_result x22
    cmp x22, x20
    b.ne .Lfailed          // Lowest free VA after acknowledged retirement.
    phase 17
    ldr x0, [x22]          // Necessary fault 2: newly allocated anonymous frame.
    expect 0               // The former owner's contents must not survive.
    str x21, [x22]
    phase 18
    mov x0, x22
    mov x1, #4096
    call 215
    expect 0

    phase 19
    anonymous 3
    mov x3, #0x21          // MAP_ANONYMOUS | MAP_SHARED now has real backing.
    call 222
    mapped_result x22
    phase 20
    ldr x0, [x22]          // Necessary fault 3: anonymous shared source.
    expect 0
    str x21, [x22]
    ldr x0, [x22]
    cmp x0, x21
    b.ne .Lfailed
    phase 21
    mov x0, x22
    mov x1, #4096
    call 215
    expect 0               // Release the unnamed source before private copies.

    phase 22
    file_mapping 3, 4096, 3, 2
    call 222               // FD3: trusted immutable signed-ELF snapshot.
    mapped_result x22
    phase 23
    elf_magic x22          // Necessary fault 4: first private copy.
    str x21, [x22]         // Private write must never modify the snapshot.
    phase 24
    file_mapping 3, 4096, 1, 2
    call 222
    mapped_result x23
    cmp x23, x22
    b.eq .Lfailed
    phase 25
    elf_magic x23          // Necessary fault 5: independent private copy.
    ldr x0, [x22]
    cmp x0, x21
    b.ne .Lfailed
    phase 26
    mov x0, x22
    mov x1, #4096
    call 215
    expect 0               // Retain the read-only copy for exit cleanup.

    phase 27
    // Preparation independently verifies that the ELF section table ends at
    // actual EOF. Compute its byte length from this unmodified mapped header.
    ldr x26, [x23, #40]     // e_shoff
    ldrh w9, [x23, #58]     // e_shentsize
    ldrh w10, [x23, #60]    // e_shnum
    madd x26, x9, x10, x26
    and x27, x26, #4095
    cbz x27, .Lfailed      // Prepared fixture must have a partial final page.
    file_mapping 3, 4096, 1, 2
    and x5, x26, #-4096
    call 222
    mapped_result x24
    phase 28
    ldrb w0, [x24, x27]    // Necessary fault 6: zero fill after EOF, in tail page.
    expect 0
    ldrb w0, [x24, #4095]
    expect 0               // Never access a page beginning wholly beyond EOF.
    phase 29
    mov x0, x24
    mov x1, #4096
    call 215
    expect 0

    phase 30
    file_mapping 4, 8192, 3, 1
    call 222               // FD4: the trusted two-page shared object.
    mapped_result x24
    phase 31
    ldr x0, [x24]          // Necessary faults 7 and 8: both first aliases.
    expect 0
    ldr x0, [x24, #4096]
    expect 0
    mov x9, #0x5211
    str x9, [x24]
    mov x9, #0x6322
    str x9, [x24, #4096]
    phase 32
    file_mapping 4, 8192, 3, 1
    call 222
    mapped_result x25
    cmp x25, x24
    b.eq .Lfailed
    phase 33
    ldr x0, [x25]          // Necessary faults 9 and 10: same frames, new aliases.
    expect 0x5211
    ldr x0, [x25, #4096]
    expect 0x6322
    mov x9, #0x7433
    str x9, [x25]
    mov x9, #0x8544
    str x9, [x25, #4096]
    ldr x0, [x24]
    expect 0x7433
    ldr x0, [x24, #4096]
    expect 0x8544
    phase 34
    mov x0, x24
    mov x1, #8192
    call 215
    expect 0
    phase 35
    ldr x0, [x25]          // One unmap must not free the other shared alias.
    expect 0x7433
    ldr x0, [x25, #4096]
    expect 0x8544

    phase 36
    anonymous 3
    call 222
    mapped_result x20
    phase 37
    ldr x0, [x20]          // Necessary fault 11: final anonymous exit obligation.
    expect 0
    str x21, [x20]
    elf_magic x23
    ldr x0, [x25]
    expect 0x7433
    ldr x0, [x25, #4096]
    expect 0x8544
    phase 38
    mov x0, xzr
    call 93               // Real retirement must clear file/shared/anon custody.
    brk #0                // A successful exit must never resume user context.
.size _start, . - _start
.Lfailed:
    mov x0, x19
    call 93
    brk #0
