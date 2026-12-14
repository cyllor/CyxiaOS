// Standalone dynamic AArch64 test. The real interpreter must bind all PLT
// relocations to separate DSOs. Only their combined result can exit cleanly.
#if defined(CYX_BROWSER_IMAGE)
#define FD_LIMIT 128
#else
#define FD_LIMIT 64
#endif
.text
#if defined(FIRST)
.global first_value
.type first_value, %function
first_value:
    mov w0, #19
    ret
#elif defined(SECOND)
.global second_value
.type second_value, %function
second_value:
    mov w0, #23
    ret
#elif defined(EXTRA_SYMBOL)
.global EXTRA_SYMBOL
.type EXTRA_SYMBOL, %function
EXTRA_SYMBOL:
    mov w0, #EXTRA_VALUE
    ret
#else
.global _start
.type _start, %function
_start:
    bl first_value
    mov w19, w0
    bl second_value
    add w0, w19, w0
    cmp w0, #42
    b.ne failure
#if defined(CYX_BROWSER_IMAGE)
    bl third_value
    cmp w0, #3
    b.ne failure
    bl fourth_value
    cmp w0, #4
    b.ne failure
    bl fifth_value
    cmp w0, #5
    b.ne failure
    bl sixth_value
    cmp w0, #6
    b.ne failure

    // Issue one unaligned pread spanning the two independently granted FILE
    // inodes. Neither the path nor the offset gives authority to the next part.
    mov x0, #-100
    adr x1, cross_file
    mov x2, xzr
    mov x3, xzr
    mov x8, #56
    svc #0
    cmp x0, #3
    b.ne failure
    // One aligned pread must deliver all 16 separately ACKed fragments.
    sub sp, sp, #4096
    mov x1, sp
    mov x2, #4096
    mov x3, xzr
    mov x8, #67
    svc #0
    cmp x0, #4096
    b.ne failure
    ldr w9, [sp]
    add sp, sp, #4096
    mov w10, #0x457f
    movk w10, #0x464c, lsl #16
    cmp w9, w10
    b.ne failure
    mov x0, #3
    sub sp, sp, #16
    mov x1, sp
    mov x2, #16
#if defined(CYX_LARGE_ELF)
    mov x3, #(8 << 20)
    sub x3, x3, #8
#else
    mov x3, #4088
#endif
    mov x8, #67
    svc #0
    cmp x0, #16
    b.ne failure
    ldp x9, x10, [sp]
    add sp, sp, #16
    adr x11, cross_bytes
    ldp x12, x13, [x11]
    cmp x9, x12
    b.ne failure
    cmp x10, x13
    b.ne failure
    mov x0, #3
    mov x8, #57
    svc #0
    cbnz x0, failure
#endif
    // Confirm the signed descriptor limit, fill exactly descriptors
    // 3..FD_LIMIT-1, then close every FILE view through the native OFD owner.
    sub sp, sp, #16
    mov x0, #0
    mov x1, #7
    mov x2, #0
    mov x3, sp
    mov x8, #261
    svc #0
    cbnz x0, failure
    ldp x9, x10, [sp]
    add sp, sp, #16
    cmp x9, #FD_LIMIT
    b.ne failure
    cmp x10, #FD_LIMIT
    b.ne failure
    mov x19, #3
open_next:
    mov x0, #-100
    adr x1, library_path
    mov x2, #0
    mov x3, #0
    mov x8, #56
    svc #0
    cmp x19, #FD_LIMIT
    b.eq at_limit
    cmp x0, x19
    b.ne failure
    add x19, x19, #1
    b open_next
at_limit:
    cmn x0, #24
    b.ne failure
close_next:
    sub x19, x19, #1
    mov x0, x19
    mov x8, #57
    svc #0
    cbnz x0, failure
    cmp x19, #3
    b.ne close_next
    bl check_browser_vm
    cbnz w0, finish
#if defined(CYX_DYNAMIC_THREAD)
    // Parent and worker execute the actual interpreter-resolved image. Keep
    // the worker stack below the parent's local words and install TLS.
#if defined(CYX_DYNAMIC_CHANNEL)
    // Two stopped contexts use disjoint msghdr/iov/control and pollfd
    // windows. Only the pipe right, byte payloads and futex words are shared.
    .macro checked nr, result
        mov x8, #\nr
        svc #0
        cmp x0, #\result
        b.ne failure
    .endm
    .macro close_name fd
        mov x0, #\fd
        checked 57, 0
    .endm
    .macro channel_poll fd, off, result
        add x0, x21, #\off
        mov w9, #\fd
        str w9, [x0]
        mov w9, #1
        str w9, [x0, #4]
        mov x1, #1
        add x2, x21, #16
        mov x3, xzr
        mov x4, #8
        checked 73, \result
        ldrh w9, [x21, #(\off + 6)]
        cmp w9, #\result
        b.ne failure
    .endm
    .macro channel_message fd, off, right
        add x1, x21, #\off
        add x9, x1, #64
        mov x10, #1
        stp x9, x10, [x1, #16]
        add x11, x1, #80
        stp x11, x10, [x9]
        .if \right
            add x9, x1, #96
            mov x10, #24
            stp x9, x10, [x1, #32]
        .else
            stp xzr, xzr, [x1, #32]
        .endif
        mov x0, #\fd
        mov x2, xzr
    .endm
#if defined(CYX_DYNAMIC_EPOLL)
    .macro epoll_wait timeout, result
        mov x0, #8
        add x1, x21, #400
        mov x2, #1
        mov x3, #\timeout
        add x4, x21, #440
        mov x5, #8
        checked 22, \result
    .endm
    .macro epoll_rearm
        mov x0, #8
        mov x1, #3
        mov x2, #5
        add x3, x21, #384
        checked 21, 0
    .endm
#endif
    sub sp, sp, #512
    mov x21, sp
    mov x10, #512
.Lclear_channel:
    sub x10, x10, #16
    add x9, x21, x10
    stp xzr, xzr, [x9]
    cbnz x10, .Lclear_channel

    // Dynamic FILE must skip native names; native IPC must skip FILE.
    mov x0, #-100
    adr x1, library_path
    mov x2, xzr
    checked 56, 3
    mov x0, #1
    mov x1, #0x801
    mov x2, xzr
    add x3, x21, #40
    checked 199, 0
    ldp w9, w10, [x21, #40]
    cmp w9, #4
    b.ne failure
    cmp w10, #5
    b.ne failure
    add x0, x21, #48
    mov x1, #0x800
    checked 59, 0
    ldp w9, w10, [x21, #48]
    cmp w9, #6
    b.ne failure
    cmp w10, #7
    b.ne failure
    mov x0, #-100
    adr x1, library_path
    mov x2, xzr
    checked 56, 8
    close_name 8
    mov x9, #1
    str x9, [x21, #24]
    channel_poll 4, 64, 0
    mov x9, #30
    stp x9, xzr, [x21, #16]
    channel_message 4, 96, 1
    mov w10, #0xa5
    strb w10, [x11]
    mov x10, #20
    str x10, [x9]
    mov x10, #1
    movk x10, #1, lsl #32
    str x10, [x9, #8]
    mov x10, #7
    str x10, [x9, #16]
    checked 211, 1
#if defined(CYX_DYNAMIC_EPOLL)
    // The real worker shares this table; the subscription belongs to the
    // existing epoll OFD and watches the actual local stream readiness.
    mov x0, xzr
    checked 20, 8
    mov w9, #1
    movk w9, #0x4000, lsl #16
    str w9, [x21, #384]
    mov x9, #0x3210
    movk x9, #0x7654, lsl #16
    movk x9, #0xba98, lsl #32
    movk x9, #0xfedc, lsl #48
    str x9, [x21, #392]
    mov x0, #8
    mov x1, #1
    mov x2, #5
    add x3, x21, #384
    checked 21, 0
    // A real non-null temporary mask must be copied by the protected owner
    // and restored on every normal completion, including a zero timeout.
    mov x9, #512
    str x9, [x21, #440]
#endif
    // Keep the sender's fd7 occupied until epoll gets fd8. The queued SCM
    // reference keeps the original OFD alive after close and lets recvmsg
    // install it in the now-free shared fd7 slot.
    close_name 7
#else
    sub sp, sp, #64
    mov x21, sp
    stp xzr, xzr, [x21]
#endif
    mov x8, #172
    svc #0
    mov x22, x0
    // CLONE_VM|FS|FILES|SIGHAND|THREAD|SETTLS|PARENT_SETTID|CHILD_CLEARTID.
    mov x0, #0x0f00
    movk x0, #0x39, lsl #16
    sub x1, sp, #512
    mov x2, x21
    add x3, x21, #32
    mov x4, x21
    mov x8, #220
    svc #0
    tbnz x0, #63, failure
    cbz x0, .Lthread
    mov x23, x0
    cmp x23, x22
    b.eq failure
#if defined(CYX_DYNAMIC_CHANNEL)
    channel_poll 4, 64, 1
    channel_message 4, 96, 0
    checked 212, 1
    ldrb w9, [x21, #176]
    cmp w9, #0x5a
    b.ne failure
    mov x0, #6
    add x1, x21, #56
    mov x2, #1
    checked 63, 1
    ldrb w9, [x21, #56]
    cmp w9, #0xb6
    b.ne failure
    close_name 6
#if defined(CYX_DYNAMIC_EPOLL)
    // A second, independently checked stream byte releases the worker's
    // epoll. Keep shared names alive until CHILD_CLEARTID proves it exited.
    mov w9, #0x69
    strb w9, [x21, #432]
    mov x0, #4
    add x1, x21, #432
    mov x2, #1
    checked 64, 1
#else
    close_name 5
    close_name 4
    close_name 3
#endif
#endif
.Ljoin:
    ldar w2, [x21]
    cbz w2, .Ljoined
    cmp x2, x23
    b.ne failure
    mov x0, x21
    mov x1, #128
    mov x3, xzr
    mov x8, #98
    svc #0
    cbz x0, .Ljoin
    cmn x0, #11
    b.eq .Ljoin
    b failure
.Lthread:
    mov x8, #178
    svc #0
    ldr w9, [x21]
    cmp x0, x9
    b.ne failure
    mov x23, x0
    mov x8, #172
    svc #0
    cmp x0, x22
    b.ne failure
    mrs x9, tpidr_el0
    add x10, x21, #32
    cmp x9, x10
    b.ne failure
    // Shared FILE operations do not authorize new FILE names or VM/JIT ownership.
    mov x0, #-100
    adr x1, library_path
    mov x8, #56
    svc #0
    cmn x0, #95
    b.ne failure
    mov x0, #1023
    mov x8, #29
    svc #0
    cmn x0, #13
    b.ne failure
    bl first_value
    mov w19, w0
    bl second_value
    add w0, w19, w0
    cmp w0, #42
    b.ne failure
    add x9, x21, #8
    stlr x23, [x9]
#if defined(CYX_DYNAMIC_CHANNEL)
    // The worker cannot create a new channel; existing names retain their owner.
    mov x8, #199
    svc #0
    cmn x0, #38
    b.ne failure
    channel_poll 5, 72, 1
    channel_message 5, 256, 1
    mov x2, #0x40000000
    checked 212, 1
    ldrb w9, [x21, #336]
    cmp w9, #0xa5
    b.ne failure
    ldr w9, [x21, #368]
    cmp w9, #7
    b.ne failure
    mov w9, #0xb6
    strb w9, [x21, #336]
    mov x0, #7
    add x1, x21, #336
    mov x2, #1
    checked 64, 1
    close_name 7
    channel_message 5, 256, 0
    mov w9, #0x5a
    strb w9, [x11]
    checked 211, 1
#if defined(CYX_DYNAMIC_EPOLL)
    epoll_wait 30000, 1
    ldr w9, [x21, #400]
    cmp w9, #1
    b.ne failure
    ldr x9, [x21, #408]
    ldr x10, [x21, #392]
    cmp x9, x10
    b.ne failure
    // ONESHOT must stay disabled while the byte is still unread. MOD then
    // re-enables the same subscription, preserving the full 64-bit token.
    epoll_wait 0, 0
    epoll_rearm
    epoll_wait 0, 1
    ldr x9, [x21, #408]
    cmp x9, x10
    b.ne failure
    mov x0, #5
    add x1, x21, #433
    mov x2, #1
    checked 63, 1
    ldrb w9, [x21, #433]
    cmp w9, #0x69
    b.ne failure
    epoll_rearm
    epoll_wait 0, 0
    close_name 8
    mov x0, xzr
    mov x1, xzr
    add x2, x21, #448
    mov x3, #8
    checked 135, 0
    ldr x9, [x21, #448]
    cbnz x9, failure
    // FILE operations share the original FD table/OFD. The worker's READ
    // resumes under its own context and keeps the original OFD lease.
    mov x0, #3
    checked 23, 6
    mov x0, #6
    mov x1, #7
    mov x2, xzr
    checked 62, 7
    mov x0, #6
    add x1, x21, #435
    mov x2, #1
    checked 63, 1
    mov x0, #3
    mov x1, #2
    mov x2, #1
    checked 25, 0
    close_name 6
    // clear_tid alone only proves exit. Publish success after the final
    // explicit close so a failed worker cannot pass through root cleanup.
    mov x9, #1
    add x10, x21, #456
    stlr x9, [x10]
#endif
#endif
    mov x0, xzr
    b finish
.Ljoined:
    add x9, x21, #8
    ldar x9, [x9]
    cmp x9, x23
    b.ne failure
#if defined(CYX_DYNAMIC_CHANNEL)
#if defined(CYX_DYNAMIC_EPOLL)
    add x9, x21, #456
    ldar x9, [x9]
    cmp x9, #1
    b.ne failure
    mov x0, #3
    mov x1, xzr
    mov x2, #1
    checked 62, 8
    mov x0, #3
    mov x1, #1
    mov x2, xzr
    checked 25, 1
    mov x0, #3
    add x1, x21, #434
    mov x2, #1
    checked 63, 1
    mov x0, #3
    mov x1, xzr
    mov x2, #1
    checked 62, 9
    close_name 3
    mov x0, #-100
    adr x1, library_path
    mov x2, xzr
    checked 56, 3
    mov x0, #3
    mov x1, xzr
    mov x2, #1
    checked 62, 0
    mov x0, #3
    mov x1, #1
    mov x2, xzr
    checked 25, 0
    close_name 3
    close_name 5
    close_name 4
#endif
    add sp, sp, #512
#else
    add sp, sp, #64
#endif
#endif
    mov x0, #1
    adr x1, greeting
    mov x2, #19
    mov x8, #64
    svc #0
    cmp x0, #19
    b.ne failure
    mov x0, #0
    b finish
failure:
    mov x0, #1
finish:
    mov x8, #93
    svc #0
    brk #0
#if defined(CYX_BROWSER_IMAGE)
.p2align 3
cross_bytes:
#if defined(CYX_LARGE_ELF)
    .space 16, 0x2a
cross_file:
    .asciz "/app/library-probe"
    // A non-allocated ELF section stresses FILE hashing and byte-range reads
    // independently of the anonymous-memory experiment. No LOAD is faked.
    .pushsection .cyx.file_probe,"",%progbits
    .space 8388608, 0x2a
    .popsection
#else
    // Exact bytes [4088,4104) from the pinned AArch64 interpreter.
    .byte 0x81,0x01,0x00,0x54,0x94,0xc2,0x2f,0x91,0x83,0x06,0x40,0xf9,0xc3,0x02,0x00,0xb4
cross_file:
    .asciz "/lib/ld-linux-aarch64.so.1"
#endif
#endif
library_path:
    .asciz "/lib/aarch64-linux-gnu/libfirst.so"
greeting:
    .ascii "cyxia-libraries:42\n"
#endif
.section .note.GNU-stack,"",%progbits
