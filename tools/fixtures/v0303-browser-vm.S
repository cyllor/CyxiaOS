// AAPCS64 helper for a separately signed, dynamically loaded browser trial.
// w0 is zero only after checking the sparse V8 aperture and native JIT owner.
// A nonzero result identifies the first failing phase. No libc dependencies.
// Explicit resident stress only. The original single-page fixture remains
// byte-identical by default. The signed grant also covers ELF and JIT pages.
#ifndef CYX_BROWSER_RESIDENT_PAGES
#define CYX_BROWSER_RESIDENT_PAGES 1
#endif
#if CYX_BROWSER_RESIDENT_PAGES < 1 || CYX_BROWSER_RESIDENT_PAGES > 3072
#error "resident probe must request 1..3072 anonymous pages"
#endif

.macro browser_call number
    mov x8, #\number
    svc #0
.endm
.macro browser_owner phase, command
    mov w19, #\phase
    mov x9, #\command
    str x9, [x24, #16]
    add x23, x23, #1
    str x23, [x24, #24]
    stp xzr, xzr, [x24, #104]
    str xzr, [x24, #168]
    mov x0, #1023
    mov x1, #0x5943
    movk x1, #0xd000, lsl #16
    mov x2, x24
    browser_call 29
    cbnz x0, .Lbrowser_failed
    ldr x9, [x24, #104]
    cbnz x9, .Lbrowser_failed
.endm
.macro browser_authenticate
    // Authenticate the loader-installed owner and browser role. Keep the
    // complete V8 reservation live while publishing and rewriting JIT code.
    mov x9, x24
    add x10, x24, #4096
.Lbrowser_clear:
    stp xzr, xzr, [x9], #16
    cmp x9, x10
    b.ne .Lbrowser_clear
    mov x9, #0x5231
    movk x9, #0x574e, lsl #16
    movk x9, #0x584f, lsl #32
    movk x9, #0x4359, lsl #48
    str x9, [x24]
    mov x9, #1
    str x9, [x24, #8]
    mov x23, xzr
    browser_owner 5, 1
    browser_owner 6, 2
.endm
.text
.p2align 2
.global check_browser_vm
.hidden check_browser_vm
.type check_browser_vm, %function
check_browser_vm:
    stp x29, x30, [sp, #-64]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    sub sp, sp, #4096
    mov x24, sp

    // The authenticated main, ld.so and libraries remain live concurrently.
#ifdef CYX_BROWSER_IMAGE
    // Use the native owner path used by the V8 allocator. An aligned 256 GiB
    // PROT_NONE reservation must preserve both guards through the full run.
    browser_authenticate
    mov x9, #(256 << 30)
    str x9, [x24, #160]
    mov x9, #(4 << 30)
    str x9, [x24, #200]
    mov x9, #-1
    str x9, [x24, #208]
    browser_owner 1, 10
    ldr x0, [x24, #168]
#else
    mov w19, #1
    mov x0, xzr
    mov x1, #(256 << 30)
    mov x2, xzr
    mov x3, #0x22
    mov x4, #-1
    mov x5, xzr
    browser_call 222
#endif
    mov x21, #(64 << 30)
    cmp x0, x21
    b.ne .Lbrowser_failed
    mov w19, #2
    mov x0, x21
    mov x1, #4096
    mov x2, #3
    browser_call 226
    cmn x0, #13                       // Front guard must reject RW.
    b.ne .Lbrowser_failed
#ifdef CYX_BROWSER_PROFILE
    mov w19, #30
    mov x0, #(256 << 30)
    mov x1, #4096
    mov x2, #3
    browser_call 226
    cmn x0, #13                       // First page of the trailing guard.
    b.ne .Lbrowser_failed
#endif
    mov w19, #3
    mov x22, #(128 << 30)
    mov x0, x22
#if CYX_BROWSER_RESIDENT_PAGES == 1
    mov x1, #4096
#else
    mov x1, #CYX_BROWSER_RESIDENT_PAGES
    lsl x1, x1, #12
#endif
    mov x2, #3
    browser_call 226
    cbnz x0, .Lbrowser_failed
    mov w19, #4
#if CYX_BROWSER_RESIDENT_PAGES == 1
    ldr x9, [x22]
    cbnz x9, .Lbrowser_failed
    mov x9, #0x7356
    str x9, [x22]
    ldr x10, [x22]
    cmp x9, x10
    b.ne .Lbrowser_failed

#else
    // Touch both ends of every distinct physical page. Unique sentinels
    // catch accidental aliasing. Verify them again after JIT retirement.
    mov x11, x22
    mov x12, #CYX_BROWSER_RESIDENT_PAGES
.Lfill_resident:
    ldr x9, [x11]
    ldr x10, [x11, #4088]
    orr x9, x9, x10
    cbnz x9, .Lbrowser_failed
    mvn x10, x12
    str x12, [x11]
    str x10, [x11, #4088]
    add x11, x11, #4096
    subs x12, x12, #1
    b.ne .Lfill_resident
#endif

#ifndef CYX_BROWSER_IMAGE
    browser_authenticate
#endif
#ifdef CYX_BROWSER_IMAGE
    // Exercise OS::AllocateShared without an FD, check zero fill, and release
    // the mapping and backing before obtaining any JIT write authority.
    mov x9, #4096
    str x9, [x24, #160]
    str x9, [x24, #200]
    mov x9, #2
    str x9, [x24, #184]
    mov x9, #1
    str x9, [x24, #224]
    browser_owner 21, 10
    ldr x20, [x24, #168]
    mov x9, #(352 << 30)
    cmp x20, x9
#ifdef CYX_BROWSER_PROFILE
    b.lo .Lbrowser_failed
    mov x9, #(368 << 30)
    cmp x20, x9
    b.hs .Lbrowser_failed
    tst x20, #4095
    b.ne .Lbrowser_failed
#else
    b.ne .Lbrowser_failed
#endif
    ldr x9, [x20]
    cbnz x9, .Lbrowser_failed
    str x21, [x20]
    ldr x9, [x20]
    cmp x9, x21
    b.ne .Lbrowser_failed
    str x20, [x24, #152]
    mov x9, #1
    stp x9, xzr, [x24, #176]
    str xzr, [x24, #224]
    browser_owner 22, 10
    ldr x9, [x24, #168]
    cmp x9, x20
    b.ne .Lbrowser_failed
    stp xzr, xzr, [x24, #152]
    str xzr, [x24, #176]
#endif
    browser_owner 7, 4                // BeginWrite creates one protected ticket.

#ifdef CYX_BROWSER_IMAGE
    mov x9, #8192
#else
    mov x9, #4096
#endif
    str x9, [x24, #160]
    mov x9, #4
    str x9, [x24, #184]              // kManagedJit, initially RW/NX only.
    mov x9, #65536
    str x9, [x24, #200]
    mov x9, #-1
    str x9, [x24, #208]
    browser_owner 8, 10
    ldr x20, [x24, #168]
    mov x9, #(32 << 30)
    cmp x20, x9
    b.ne .Lbrowser_failed
    stp xzr, xzr, [x24, #176]
    stp xzr, xzr, [x24, #200]

#ifdef CYX_BROWSER_PROFILE
    // WritableJitAllocation registers an object before the first store.
    // Neither of the two RW/NX pages has been touched by EL0 yet.
    mov x9, #8
    stp x20, x9, [x24, #152]
    browser_owner 9, 7
    add x11, x20, #4096
    str x11, [x24, #152]
    browser_owner 23, 7
#endif
    mov w9, #0x0540                   // mov w0, #42
    movk w9, #0x5280, lsl #16
    mov w10, #0x03c0                  // ret
    movk w10, #0xd65f, lsl #16
    stp w9, w10, [x20]
#ifdef CYX_BROWSER_IMAGE
    add x11, x20, #4096
    stp w9, w10, [x11]
#endif
    mov x9, #8
    stp x20, x9, [x24, #152]
#ifndef CYX_BROWSER_PROFILE
    browser_owner 9, 7                // Register the private resident code.
#endif
    browser_owner 10, 6               // Flush is a hint, not permission.
#ifdef CYX_BROWSER_IMAGE
    add x11, x20, #4096
    str x11, [x24, #152]
#ifndef CYX_BROWSER_PROFILE
    browser_owner 23, 7
#endif
    browser_owner 24, 6
#endif
    stp xzr, xzr, [x24, #152]
    browser_owner 11, 5               // EndWrite completes BBM and publication.
    mov w19, #12
    blr x20
    cmp w0, #42
    b.ne .Lbrowser_failed

    stp xzr, xzr, [x24, #128]
    str xzr, [x24, #144]
    browser_owner 13, 4
    mov w9, #0x00e0                   // mov w0, #7
    movk w9, #0x5280, lsl #16
    str w9, [x20]
    browser_owner 14, 5
    mov w19, #15
    blr x20
    cmp w0, #7
    b.ne .Lbrowser_failed

#ifdef CYX_BROWSER_IMAGE
    mov x9, #8
    stp x20, x9, [x24, #152]
    browser_owner 25, 8
    add x11, x20, #4096
    blr x11
    cmp w0, #42
    b.ne .Lbrowser_failed
    mov x9, #8192
#else
    mov x9, #4096
#endif
    stp x20, x9, [x24, #152]
    browser_owner 16, 9               // Whole-page retirement keeps VA guarded.
    mov w19, #17
    mov x0, x20
    mov x1, #4096
    mov x2, #3
    browser_call 226
    cmn x0, #13
    b.ne .Lbrowser_failed
    mov w19, #18
    mov x0, x20
#ifdef CYX_BROWSER_IMAGE
    mov x1, #8192
#else
    mov x1, #4096
#endif
    browser_call 215
    cbnz x0, .Lbrowser_failed
    mov w19, #19
#if CYX_BROWSER_RESIDENT_PAGES == 1
    ldr x9, [x22]
    mov x10, #0x7356
    cmp x9, x10
    b.ne .Lbrowser_failed
#else
    mov x11, x22
    mov x12, #CYX_BROWSER_RESIDENT_PAGES
.Lcheck_resident:
    ldr x9, [x11]
    ldr x10, [x11, #4088]
    cmp x9, x12
    b.ne .Lbrowser_failed
    mvn x10, x10
    cmp x10, x12
    b.ne .Lbrowser_failed
    add x11, x11, #4096
    subs x12, x12, #1
    b.ne .Lcheck_resident
#endif
#ifdef CYX_BROWSER_PROFILE
    // Only after the original resident and JIT checks have succeeded.
    // Discard keeps RW. Reading the dirty page must now fault in zeroes.
    stp xzr, xzr, [x24, #128]
    str xzr, [x24, #144]
    mov x9, #4096
    stp x22, x9, [x24, #152]
    str x9, [x24, #200]
    mov x9, #-1
    str x9, [x24, #208]
    mov x9, #4
    stp x9, xzr, [x24, #176]
    browser_owner 31, 10
    ldr x9, [x24, #168]
    cmp x9, x22
    b.ne .Lbrowser_failed
    mov w19, #32
    ldr x9, [x22]
    ldr x10, [x22, #4088]
    orr x9, x9, x10
    cbnz x9, .Lbrowser_failed
    str x21, [x22]
    str x22, [x22, #4088]

    // Decommit followed by recommit must not resurrect the old contents.
    mov x9, #5
    str x9, [x24, #176]
    browser_owner 33, 10
    ldr x9, [x24, #168]
    cmp x9, x22
    b.ne .Lbrowser_failed
    mov x9, #3
    mov x10, #2
    stp x9, x10, [x24, #176]
    browser_owner 34, 10
    ldr x9, [x24, #168]
    cmp x9, x22
    b.ne .Lbrowser_failed
    mov w19, #35
    ldr x9, [x22]
    ldr x10, [x22, #4088]
    orr x9, x9, x10
    cbnz x9, .Lbrowser_failed
    // The Linux syscall must reach the same authenticated VM as the owner.
    mov w19, #36
    str x22, [x22]
    str x21, [x22, #4088]
    mov x0, x22
    mov x1, #4096
    mov x2, #4                        // MADV_DONTNEED
    browser_call 233
    cbnz x0, .Lbrowser_failed
    ldr x9, [x22]
    ldr x10, [x22, #4088]
    orr x9, x9, x10
    cbnz x9, .Lbrowser_failed
    // Restore both sentinels and page residency before the release sample.
    mov x9, #CYX_BROWSER_RESIDENT_PAGES
    mvn x10, x9
    str x9, [x22]
    str x10, [x22, #4088]
#endif
    mov w19, #20
    mov x0, x21
    mov x1, #(256 << 30)
    browser_call 215
    cbnz x0, .Lbrowser_failed
    mov w19, wzr
.Lbrowser_failed:
    mov w0, w19
    add sp, sp, #4096
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x29, x30, [sp], #64
    ret
.size check_browser_vm, . - check_browser_vm
.section .note.GNU-stack,"",%progbits
