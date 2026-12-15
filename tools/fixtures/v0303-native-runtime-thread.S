// Native CLONE/TLS/futex/clear_child_tid then signed self-image exec.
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
.macro check_environment offset, name
    ldr x9, [sp, #\offset]
    cbz x9, .Lfailed
    address x10, \name
.Lcheck_env_\@:
    ldrb w11, [x9], #1
    ldrb w12, [x10], #1
    cmp w11, w12
    b.ne .Lfailed
    cbnz w11, .Lcheck_env_\@
.endm
// Ordinary signal delivery only: this legacy profile does not admit
// epoll/ppoll. The handler and real rt_sigreturn must restore this context.
.macro signal_round blocked, normal, alternate, number
    address x27, signal_state
    mov x9, #\normal
    str x9, [x27, #8]
    mov x9, #\alternate
    str x9, [x27, #40]
    mov x9, #\blocked
    str x9, [x27, #32]
    mov x0, #2
    add x1, x27, #32
    mov x2, xzr
    mov x3, #8
    call 135
    expect 0
    mov x0, x22
    mov x1, #10
    call 130
    expect 0
    ldr x9, [x27]
    cmp x9, #(\number - 1)
    b.ne .Lfailed          // Blocked SIGUSR1 must still be pending.
    add x0, x27, #24
    mov x1, #8
    call 136
    expect 0
    ldr x9, [x27, #24]
    cmp x9, #512
    b.ne .Lfailed
    mov x9, sp
    str x9, [x27, #48]
    mov x26, #0x5a63
    mov x9, #0x7788
    fmov d0, x9
    mov x10, #0x5566
    mov v0.d[1], x10
    mov x9, #512
    str x9, [x27, #32]
    mov x0, #1
    add x1, x27, #32
    mov x2, xzr
    mov x3, #8
    call 135              // Handler runs before returning from this call.
    expect 0
    mov x9, sp
    ldr x10, [x27, #48]
    cmp x9, x10
    b.ne .Lfailed          // Check the exact interrupted SP, not its region.
    ldr x9, [x27]
    cmp x9, #\number
    b.ne .Lfailed
    mov x9, #0x5a63
    cmp x26, x9
    b.ne .Lfailed
    umov x9, v0.d[0]
    mov x10, #0x7788
    cmp x9, x10
    b.ne .Lfailed
    umov x9, v0.d[1]
    mov x10, #0x5566
    cmp x9, x10
    b.ne .Lfailed
    mov x0, xzr
    mov x1, xzr
    add x2, x27, #16
    mov x3, #8
    call 135
    expect 0
    ldr x9, [x27, #16]
    mov x10, #\normal
    cmp x9, x10
    b.ne .Lfailed
    add x0, x27, #24
    mov x1, #8
    call 136
    expect 0
    ldr x9, [x27, #24]
    cbnz x9, .Lfailed
.endm
.text
.p2align 2
.global _start
.type _start, %function
_start:
    ldr x9, [sp]
    cmp x9, #2
    b.eq .Lexeced
    cbnz x9, .Lfailed
    phase 1
    address x20, cells
    mov x0, x20
    mov x1, #0x80000
    call 59
    expect 0
    ldp w9, w10, [x20]
    cbnz w9, .Lfailed
    cmp w10, #1
    b.ne .Lfailed
    phase 2
    mov x0, #1
    mov x1, xzr
    mov x2, #2
    call 25
    expect 2                // Non-CLOEXEC alias of actual write OFD.
    phase 3
    address x9, parent_tls
    msr tpidr_el0, x9
    address x9, canary
    mov x10, #33
    str x10, [x9]
    address x1, thread_stack_top
    add x2, x20, #8
    address x3, child_tls
    add x4, x20, #12
    mov x0, #0x0f00
    movk x0, #0x013d, lsl #16 // Required flags, TLS, TID stores and clear.
    call 220
    cbz x0, .Lthread
    cmp x0, #0
    b.lt .Lfailed
    mov x22, x0
    ldr w9, [x20, #8]
    cmp w9, w22
    b.ne .Lfailed
    phase 4
.Lawait_child:
    ldr w9, [x20, #16]
    cbnz w9, .Lparent_continue
    add x0, x20, #16
    mov x1, #128
    mov x2, xzr
    mov x3, xzr
    call 98                 // Child must move this real waiter, then wake it.
    cbz x0, .Lawait_child
    cmn x0, #11
    b.eq .Lawait_child
    b .Lfailed
.Lparent_continue:
    mov w9, #1
    str w9, [x20, #20]
    add x0, x20, #20
    mov x1, #129
    mov x2, #1
    call 98
    phase 5
.Ljoin:
    ldr w2, [x20, #12]
    cbz w2, .Ljoined
    add x0, x20, #12
    mov x1, #128
    mov x3, xzr
    call 98
    cbz x0, .Ljoin
    cmn x0, #11
    b.eq .Ljoin
    b .Lfailed
.Ljoined:
    address x9, canary
    ldr x9, [x9]
    cmp x9, #44
    b.ne .Lfailed           // Thread writes the same actual mapping.
    phase 6
    address x0, alt
    address x9, thread_stack
    str x9, [x0]
    mov x9, #8192
    str x9, [x0, #16]
    mov x1, xzr
    call 132
    expect 0
    phase 7
    address x0, action
    address x9, handler
    str x9, [x0]
    mov x9, #4
    movk x9, #0x1000, lsl #16 // SA_RESTART | SIGINFO; no application restorer.
    str x9, [x0, #8]
    str xzr, [x0, #16]     // The actual kernel RX vDSO must supply x30.
    mov x9, #2048          // SIGUSR2 is blocked only inside the handler.
    str x9, [x0, #24]
    mov x1, x0
    mov x0, #10
    mov x2, xzr
    mov x3, #8
    call 134
    expect 0
    call 178
    mov x22, x0
    signal_round 8704, 8192, 0, 1
    address x1, action
    mov x9, #4
    movk x9, #0x1800, lsl #16 // SA_RESTART | ONSTACK; still no SA_RESTORER.
    str x9, [x1, #8]
    mov x0, #10
    mov x2, xzr
    mov x3, #8
    call 134
    expect 0
    signal_round 16896, 16384, 1, 2
    str xzr, [x27, #32]
    mov x0, #2
    add x1, x27, #32
    mov x2, xzr
    mov x3, #8
    call 135              // Explicit cleanup; exec preserves signal masks.
    expect 0
    phase 8
    address x0, path
    address x1, argv
    address x9, display_name
    str x9, [x1]           // argv[0] deliberately differs from the exec path.
    address x9, after
    str x9, [x1, #8]
    address x2, environment
    address x9, env_first
    str x9, [x2]
    address x9, env_second
    str x9, [x2, #8]
    address x9, env_empty
    str x9, [x2, #16]
    call 221
    b .Lfailed             // Successful exec never returns here.
.Lexeced:
    phase 9
    // argc=2, argv[2]=NULL, then the exact ordered captured environment.
    ldr x9, [sp, #24]
    cbnz x9, .Lfailed
    check_environment 32, env_first
    check_environment 40, env_second
    check_environment 48, env_empty
    ldr x9, [sp, #56]
    cbnz x9, .Lfailed
    check_environment 8, display_name
    ldr x9, [sp, #112]     // AT_EXECFN after PAGESZ, ENTRY, SYSINFO_EHDR.
    cmp x9, #31
    b.ne .Lfailed
    check_environment 120, path
    ldp x9, x10, [sp, #128]
    orr x9, x9, x10
    cbnz x9, .Lfailed      // AT_NULL terminates the actual auxv.
    mrs x9, tpidr_el0
    cbnz x9, .Lfailed
    address x9, canary
    ldr x9, [x9]
    cbnz x9, .Lfailed       // Reinstalled signed initial data.
    mov x0, xzr
    mov x1, #1
    call 25
    expect -9
    mov x0, #1
    mov x1, #1
    call 25
    expect -9              // Both original CLOEXEC descriptors closed.
    mov x0, #2
    mov x1, #3
    call 25
    expect 1               // Non-CLOEXEC alias keeps write OFD alive.
    phase 10
    mov x0, #2
    address x1, after
    mov x2, #1
    call 64
    expect -32             // Last reader closed; actual pipe reports EPIPE.
    phase 11
    mov x0, #10
    mov x1, xzr
    address x2, action
    mov x3, #8
    call 134
    expect 0
    address x9, action
    ldr x9, [x9]
    cbnz x9, .Lfailed
    mov x0, xzr
    address x1, alt
    call 132
    expect 0
    address x9, alt
    ldr w9, [x9, #8]
    cmp w9, #2
    b.ne .Lfailed           // Exec resets handler and disables altstack.
    phase 12
    address x24, message
    mov x9, #0x5231
    movk x9, #0x574e, lsl #16
    movk x9, #0x584f, lsl #32
    movk x9, #0x4359, lsl #48
    str x9, [x24]
    mov x9, #1
    str x9, [x24, #8]
    str x9, [x24, #16]
    str x9, [x24, #24]
    mov x0, #1023
    mov x1, #0x5943
    movk x1, #0xd000, lsl #16
    mov x2, x24
    call 29
    expect 0
    ldr x9, [x24, #104]
    cbnz x9, .Lfailed
    ldr x9, [x24, #48]
    cmp x9, #3
    b.ne .Lfailed           // New protected runtime session after exec.
    mov x0, xzr
    call 94
    b .Lfailed
.Lthread:
    phase 13
    mrs x9, tpidr_el0
    address x10, child_tls
    cmp x9, x10
    b.ne .Lfailed
    call 178
    mov x22, x0
    call 172
    cmp x0, x22
    b.eq .Lfailed           // TID differs; process identity is shared.
    phase 14
.Lwake_parent:
    add x0, x20, #16
    mov x1, #132            // CMP_REQUEUE | PRIVATE, not a timeout pointer.
    mov x2, xzr
    mov x3, #1
    add x4, x20, #24
    mov x5, #1              // Source remains zero until actual requeue.
    call 98
    cmn x0, #11
    b.ne .Lfailed           // Mismatch must have no wake or queue effect.
    add x0, x20, #16
    mov x5, xzr
    call 98
    cmp x0, #1
    b.eq .Lrequeued_parent
    cbnz x0, .Lfailed
    call 124
    b .Lwake_parent
.Lrequeued_parent:
    mov w9, #1
    str w9, [x20, #16]
    add x0, x20, #16
    mov x1, #129
    mov x2, #1
    call 98
    expect 0               // The source queue no longer owns this waiter.
    add x0, x20, #24
    call 98
    expect 1               // Requeue itself never fabricated a wake reply.
.Lawait_parent:
    ldr w9, [x20, #20]
    cbnz w9, .Lthread_done
    add x0, x20, #20
    mov x1, #128
    mov x2, xzr
    mov x3, xzr
    call 98
    cbz x0, .Lawait_parent
    cmn x0, #11
    b.eq .Lawait_parent
    b .Lfailed
.Lthread_done:
    address x9, canary
    mov x10, #44
    str x10, [x9]
    mov x0, xzr
    call 93
    b .Lfailed
.size _start, .-_start
.type handler, %function
handler:
    expect 10
    address x21, signal_state
    mov x9, sp
    address x10, thread_stack
    cmp x9, x10
    b.lo .Lregular_signal_stack
    address x10, thread_stack_top
    cmp x9, x10
    b.hs .Lregular_signal_stack
    mov x11, #1
    b .Lcheck_signal_stack
.Lregular_signal_stack:
    mov x11, xzr
.Lcheck_signal_stack:
    ldr x10, [x21, #40]
    cmp x11, x10
    b.ne .Lfailed
    mov x0, xzr
    add x1, x21, #64
    call 132
    expect 0
    ldr w9, [x21, #72]
    ldr w10, [x21, #40]
    cmp w9, w10
    b.ne .Lfailed          // Query confirms SS_ONSTACK only for round two.
    ldr x9, [x21, #64]
    address x10, thread_stack
    cmp x9, x10
    b.ne .Lfailed
    ldr x9, [x21, #80]
    cmp x9, #8192
    b.ne .Lfailed
    mov x0, xzr
    mov x1, xzr
    add x2, x21, #16
    mov x3, #8
    call 135
    expect 0
    ldr x9, [x21, #16]
    ldr x10, [x21, #8]
    mov x11, #2560
    orr x10, x10, x11      // Original normal mask + SIGUSR1 + sa_mask.
    cmp x9, x10
    b.ne .Lfailed
    ldr x9, [x21]
    add x9, x9, #1
    str x9, [x21]
    mov x26, #0xdead       // Both must be restored by the real nr139 path.
    movi v0.16b, #0xa5
    ret
.size handler, .-handler
.type restorer, %function
restorer:
    call 139
    b .Lfailed
.size restorer, .-restorer
.type signal_failure, %function
signal_failure:
.Lfailed:
    mov x0, x19
    call 94
    b .Lfailed
.size signal_failure, .-signal_failure
.data
.p2align 12
message: .zero 4096
cells: .zero 32
canary: .quad 0
parent_tls: .quad 0x8765
child_tls: .quad 0x1234
alt: .zero 24
action: .zero 32
signal_state: .zero 96
argv: .zero 24
environment: .zero 32
env_first: .asciz "CYX_F02=one"
env_second: .asciz "CYX_F02=two"
env_empty: .byte 0
path: .asciz "/proc/self/exe"
display_name: .asciz "self-display"
after: .asciz "after"
.p2align 4
thread_stack: .zero 8192
thread_stack_top:
