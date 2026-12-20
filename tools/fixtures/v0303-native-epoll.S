// PUBLIC native epoll + three-process IPC fixture. No Chromium code is executed.
// This is an independent test; v0303-native-ipc.S and its oracle are unchanged.
.macro call nr
    mov x8, #\nr
    svc #0
.endm
.macro phase n
    mov x19, #\n
.endm
.macro expect n
    .if \n == 0
    cbnz x0, .Lfailed
    .elseif \n < 0
    cmn x0, #(-\n)
    b.ne .Lfailed
    .else
    cmp x0, #\n
    b.ne .Lfailed
    .endif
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

// x20 scratch offsets: 0 pipe pair, 8 socket pair, 16 proof byte/status,
// 32 msghdr, 96 iovec, 112 payload, 128 control, 160 pollfd, 176 timeout,
// 208 temporary signal mask, 256/264 original/restored signal masks.
// Phase 10 borrows 32..95 for each independent action/counter/pending/mask/SP,
// and 192 for its blocked mask. Its ppoll chain also borrows the existing
// pollfd/timespec slots. Each chain clears its borrowed bytes before IPC.
.macro message_window fd
    add x1,x20,#32
    add x9,x20,#96
    str x9,[x1,#16]
    mov x10,#1
    str x10,[x1,#24]
    add x11,x20,#112
    stp x11,x10,[x9]
    mov x0,#\fd
    mov x2,xzr
.endm
.macro with_right
    add x9,x20,#128
    str x9,[x1,#32]
    mov x10,#24
    str x10,[x1,#40]
.endm
.macro readable fd
    add x0,x20,#160
    mov w9,#\fd
    str w9,[x0]
    mov w9,#1
    str w9,[x0,#4]
    mov x1,#1
    add x2,x20,#176
    mov x3,xzr
    mov x4,#8
    call 73
    expect 1
    ldrh w9,[x20,#166]
    tbz w9,#0,.Lfailed
.endm
.macro shared_map fd, prot
    mov x0,xzr
    mov x1,#4096
    mov x2,#\prot
    mov x3,#1
    mov x4,#\fd
    mov x5,xzr
    call 222
.endm
.macro shared_unmap
    mov x0,x25
    mov x1,#4096
    call 215
    expect 0
.endm
.macro socket_pair
    mov x0,#1
    mov x1,#0x801
    mov x2,xzr
    add x3,x20,#8
    call 199
.endm

// Native AArch64 epoll_event: u32 events at 0; padding; u64 data at 8.
// x21 holds an epoll FD. Input at 224 and output at 240 never overlap.
.macro ep_ctl op, fd, events, tag
    add x3,x20,#224
    mov w9,#(\events & 0xffff)
    movk w9,#((\events >> 16) & 0xffff),lsl #16
    stp w9,wzr,[x3]
    mov x9,#\tag
    movk x9,#0x1234,lsl #48
    str x9,[x3,#8]
    mov x0,x21
    mov x1,#\op
    mov x2,#\fd
    call 21
    expect 0
.endm
.macro ep_wait timeout
    mov x0,x21
    add x1,x20,#240
    mov x2,#1
    mov x3,#\timeout
    mov x4,xzr
    mov x5,#8
    call 22
.endm
.macro ep_event tag
    expect 1
    ldr w9,[x20,#240]
    tbz w9,#0,.Lfailed
    ldr x9,[x20,#248]
    mov x10,#\tag
    movk x10,#0x1234,lsl #48
    cmp x9,x10
    b.ne .Lfailed
.endm
.macro stream_write fd, byte
    mov w9,#\byte
    strb w9,[x20,#112]
    mov x0,#\fd
    add x1,x20,#112
    mov x2,#1
    call 64
    expect 1
.endm
.macro stream_read fd, byte
    mov x0,#\fd
    add x1,x20,#112
    mov x2,#1
    call 63
    expect 1
    ldrb w9,[x20,#112]
    cmp w9,#\byte
    b.ne .Lfailed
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
    // First write must create a real, charged, canonical shared page.
    phase 3
    shared_map 4,3
    tbnz x0,#63,.Lfailed
    mov x25,x0
    ldr x9,[x25]
    cbnz x9,.Lfailed
    mov x9,#0x731b
    stlr x9,[x25]
    phase 4
    mov x0,x20
    mov x1,xzr
    call 59
    expect 0
    ldp w9,w10,[x20]
    cbnz w9,.Lfailed
    cmp w10,#1
    b.ne .Lfailed
    socket_pair
    expect 0
    ldp w9,w10,[x20,#8]
    cmp w9,#2
    b.ne .Lfailed
    cmp w10,#3
    b.ne .Lfailed
    // All immediate readiness tests run before child creation, so an
    // unrelated peer exit cannot produce a second ET edge between checks.
    phase 5
    mov x0,#0x80000
    call 20
    expect 5
    mov x21,x0
    mov x0,x21
    mov x1,#1
    call 25
    expect 1
    ep_ctl 1,3,1,0x101
    // No process can write yet: this must park and expire, not fake-ready.
    ep_wait 1
    expect 0
    phase 6
    stream_write 2,0x61
    ep_wait 0
    ep_event 0x101
    ep_wait 0
    ep_event 0x101
    phase 7
    ep_ctl 3,3,0x80000001,0x102
    ep_wait 0
    ep_event 0x102
    ep_wait 0
    expect 0
    phase 8
    stream_read 3,0x61
    stream_write 2,0x62
    ep_wait 0
    ep_event 0x102
    ep_wait 0
    expect 0
    phase 9
    ep_ctl 3,3,0x40000001,0x103
    ep_wait 0
    ep_event 0x103
    ep_wait 0
    expect 0
    // MOD rearms the same still-readable OFD and changes its 64-bit data.
    ep_ctl 3,3,0x40000001,0x104
    ep_wait 0
    ep_event 0x104
    ep_wait 0
    expect 0
.type epoll_phase10_prefix,%function
epoll_phase10_prefix:
    phase 10
    mov x0,x21
    call 57
    expect 0
    mov x0,xzr
    call 20
    expect 5
    mov x21,x0
    // Reused integer has a fresh epoll object, with no old watches.
    ep_wait 0
    expect 0
.size epoll_phase10_prefix,.-epoll_phase10_prefix
.type epoll_wait_signal,%function
epoll_wait_signal:
    // One pre-pending signal: no child, additional FD or alternate stack.
    // The normal mask, temporary mask and handler mask are all distinct.
    mov x0,xzr
    mov x1,xzr
    add x2,x20,#256
    mov x3,#8
    call 135
    expect 0
    ldr x9,[x20,#256]
    cbnz x9,.Lfailed
    add x1,x20,#32
    adrp x9,epoll_signal_handler
    add x9,x9,:lo12:epoll_signal_handler
    str x9,[x1]
    mov x9,#4
    movk x9,#0x400,lsl #16 // RESTORER | SIGINFO; no restart or altstack.
    str x9,[x1,#8]
    adrp x9,epoll_signal_restorer
    add x9,x9,:lo12:epoll_signal_restorer
    str x9,[x1,#16]
    mov x9,#2048          // SIGUSR2 joins the mask only inside the handler.
    str x9,[x1,#24]
    mov x0,#10
    mov x2,xzr
    mov x3,#8
    call 134
    expect 0
    mov x9,#8704          // Original mask: SIGUSR1 | SIGALRM.
    str x9,[x20,#192]
    mov x0,#2
    add x1,x20,#192
    mov x2,xzr
    mov x3,#8
    call 135
    expect 0
    call 178
    mov x1,#10
    call 130
    expect 0
    ldr x9,[x20,#64]
    cbnz x9,.Lfailed
    add x0,x20,#72
    mov x1,#8
    call 136
    expect 0
    ldr x9,[x20,#72]
    cmp x9,#512
    b.ne .Lfailed
    mov x9,sp
    str x9,[x20,#88]
    mov x26,#0x5a63
    mov x9,#0x7788
    fmov d0,x9
    mov x10,#0x5566
    mov v0.d[1],x10
    mov x9,#16384         // Temporary mask: SIGTERM; SIGUSR1 becomes ready.
    str x9,[x20,#208]
    mov x0,x21
    add x1,x20,#240
    mov x2,#1
    mov x3,#1             // Finite 1ms: zero would commit a timeout first.
    add x4,x20,#208
    mov x5,#8
    call 22
    expect -4            // Only a real frame return restores this EINTR.
    ldr x9,[x20,#64]
    cmp x9,#1
    b.ne .Lfailed
    mov x9,sp
    ldr x10,[x20,#88]
    cmp x9,x10
    b.ne .Lfailed
    mov x9,#0x5a63
    cmp x26,x9
    b.ne .Lfailed
    umov x9,v0.d[0]
    mov x10,#0x7788
    cmp x9,x10
    b.ne .Lfailed
    umov x9,v0.d[1]
    mov x10,#0x5566
    cmp x9,x10
    b.ne .Lfailed
    mov x0,xzr
    mov x1,xzr
    add x2,x20,#264
    mov x3,#8
    call 135
    expect 0
    ldr x9,[x20,#264]
    mov x10,#8704
    cmp x9,x10
    b.ne .Lfailed
    add x0,x20,#72
    mov x1,#8
    call 136
    expect 0
    ldr x9,[x20,#72]
    cbnz x9,.Lfailed
    ep_wait 0
    expect 0
    ldr x9,[x20,#64]
    cmp x9,#1
    b.ne .Lfailed
    // Restore the ambient mask/disposition before the existing IPC graph.
    stp xzr,xzr,[x20,#32]
    stp xzr,xzr,[x20,#48]
    mov x0,#10
    add x1,x20,#32
    mov x2,xzr
    mov x3,#8
    call 134
    expect 0
    mov x0,#2
    add x1,x20,#256
    mov x2,xzr
    mov x3,#8
    call 135
    expect 0
    stp xzr,xzr,[x20,#64]
    stp xzr,xzr,[x20,#80]
    stp xzr,xzr,[x20,#192]
    str xzr,[x20,#208]
    stp xzr,xzr,[x20,#256]
.size epoll_wait_signal,.-epoll_wait_signal
.type ppoll_wait_signal,%function
ppoll_wait_signal:
    // A distinct SIGUSR2 proves the nr73 path rather than reusing the epoll
    // result. Before child creation, socket 2 has no incoming data. An
    // unconsumed finite ppoll must return one EINTR through its real frame.
    mov x0,xzr
    mov x1,xzr
    add x2,x20,#256
    mov x3,#8
    call 135
    expect 0
    ldr x9,[x20,#256]
    cbnz x9,.Lfailed
    add x1,x20,#32
    adrp x9,ppoll_signal_handler
    add x9,x9,:lo12:ppoll_signal_handler
    str x9,[x1]
    mov x9,#4
    movk x9,#0x400,lsl #16 // RESTORER | SIGINFO; ordinary stack, no restart.
    str x9,[x1,#8]
    adrp x9,ppoll_signal_restorer
    add x9,x9,:lo12:ppoll_signal_restorer
    str x9,[x1,#16]
    mov x9,#512           // SIGUSR1 is masked only inside this handler.
    str x9,[x1,#24]
    mov x0,#12
    mov x2,xzr
    mov x3,#8
    call 134
    expect 0
    mov x9,#10240         // Original: SIGUSR2 | SIGALRM.
    str x9,[x20,#192]
    mov x0,#2
    add x1,x20,#192
    mov x2,xzr
    mov x3,#8
    call 135
    expect 0
    call 178
    mov x1,#12
    call 130
    expect 0
    ldr x9,[x20,#64]
    cbnz x9,.Lfailed
    add x0,x20,#72
    mov x1,#8
    call 136
    expect 0
    ldr x9,[x20,#72]
    cmp x9,#2048
    b.ne .Lfailed
    mov x9,sp
    str x9,[x20,#88]
    mov x26,#0x4b72
    mov x9,#0x8899
    fmov d0,x9
    mov x10,#0x6677
    mov v0.d[1],x10
    mov x9,#4             // Temporary: SIGQUIT; SIGUSR2 becomes ready.
    str x9,[x20,#208]
    add x0,x20,#160
    mov w9,#2
    str w9,[x0]
    mov w9,#1
    str w9,[x0,#4]        // POLLIN; initial revents is zero.
    mov x1,#1
    add x2,x20,#176
    str xzr,[x2]
    mov x9,#1
    lsl x9,x9,#20
    str x9,[x2,#8]        // Finite 1,048,576 ns, same existing ppoll scale.
    add x3,x20,#208
    mov x4,#8
    call 73
    expect -4
    ldr x9,[x20,#64]
    cmp x9,#1
    b.ne .Lfailed
    ldrh w9,[x20,#166]
    cbnz w9,.Lfailed
    mov x9,sp
    ldr x10,[x20,#88]
    cmp x9,x10
    b.ne .Lfailed
    mov x9,#0x4b72
    cmp x26,x9
    b.ne .Lfailed
    umov x9,v0.d[0]
    mov x10,#0x8899
    cmp x9,x10
    b.ne .Lfailed
    umov x9,v0.d[1]
    mov x10,#0x6677
    cmp x9,x10
    b.ne .Lfailed
    mov x0,xzr
    mov x1,xzr
    add x2,x20,#264
    mov x3,#8
    call 135
    expect 0
    ldr x9,[x20,#264]
    mov x10,#10240
    cmp x9,x10
    b.ne .Lfailed
    add x0,x20,#72
    mov x1,#8
    call 136
    expect 0
    ldr x9,[x20,#72]
    cbnz x9,.Lfailed
    ldr x9,[x20,#64]
    cmp x9,#1
    b.ne .Lfailed
    // Existing IPC counters count completed poll outputs, not EINTR. Keep
    // their original four completions and all epoll 24/24/1 assertions.
    stp xzr,xzr,[x20,#32]
    stp xzr,xzr,[x20,#48]
    mov x0,#12
    add x1,x20,#32
    mov x2,xzr
    mov x3,#8
    call 134
    expect 0
    mov x0,#2
    add x1,x20,#256
    mov x2,xzr
    mov x3,#8
    call 135
    expect 0
    stp xzr,xzr,[x20,#64]
    stp xzr,xzr,[x20,#80]
    stp xzr,xzr,[x20,#160]
    stp xzr,xzr,[x20,#176]
    stp xzr,xzr,[x20,#192]
    str xzr,[x20,#208]
    stp xzr,xzr,[x20,#256]
.size ppoll_wait_signal,.-ppoll_wait_signal
.type epoll_immediate_mask,%function
epoll_immediate_mask:
    ep_ctl 1,3,0x40000001,0x105
    mov x0,x21
    add x1,x20,#240
    mov x2,xzr
    mov x3,xzr
    mov x4,xzr
    mov x5,#8
    call 22
    expect -22
    // Compare two independent queries of this context's original mask.
    // No signal-mask change may survive the preceding signal cleanup.
    mov x0,xzr
    mov x1,xzr
    add x2,x20,#256
    mov x3,#8
    call 135
    expect 0
    ldr x9,[x20,#256]
    cbnz x9,.Lfailed
    // SIGUSR1 is a distinct, nonzero temporary mask. Keep it separate from
    // the original ppoll timespec at 176/184, used again in phase 11.
    mov x9,#512
    str x9,[x20,#208]
    mov x0,x21
    add x1,x20,#240
    mov x2,#1
    mov x3,xzr
    add x4,x20,#208
    mov x5,#7
    call 22
    expect -22
    // A valid mask is supported by the protected owner. It must publish
    // this ONESHOT event with its full-width data and then restore the mask.
    mov x0,x21
    add x1,x20,#240
    mov x2,#1
    mov x3,xzr
    add x4,x20,#208
    mov x5,#8
    call 22
    ep_event 0x105
    mov x0,xzr
    mov x1,xzr
    add x2,x20,#264
    mov x3,#8
    call 135
    expect 0
    ldr x9,[x20,#256]
    ldr x10,[x20,#264]
    cmp x9,x10
    b.ne .Lfailed
    ep_wait 0
    expect 0
    // Rearm the same original watch so the bad-copyout obligation below
    // remains independent of the valid masked delivery just consumed.
    ep_ctl 3,3,0x40000001,0x105
    // Bad output cannot consume ONESHOT. The following valid call still
    // returns the original event once, with its full-width caller data.
    mov x0,x21
    mov x1,xzr
    mov x2,#1
    mov x3,xzr
    mov x4,xzr
    mov x5,#8
    call 22
    expect -14
    ep_wait 0
    ep_event 0x105
    ep_wait 0
    expect 0
.size epoll_immediate_mask,.-epoll_immediate_mask
    phase 11
    stream_read 3,0x62
    ep_ctl 3,3,0x80000001,0x106
    ep_wait 0
    expect 0
    mov x0,x21
    mov x1,#2
    mov x2,#3
    mov x3,xzr
    call 21
    expect 0
    ep_wait 0
    expect 0
    ep_ctl 1,2,1,0x107
    // The peer exists but has sent nothing. Wait for an actual deadline
    // before publishing a message, while no other process is runnable.
    add x0,x20,#160
    mov w9,#2
    str w9,[x0]
    mov w9,#1
    str w9,[x0,#4]
    mov x1,#1
    add x2,x20,#176
    mov x9,#1
    lsl x9,x9,#20
    str x9,[x2,#8]
    mov x3,xzr
    mov x4,#8
    call 73
    expect 0
    ldrh w9,[x20,#166]
    cbnz w9,.Lfailed
    str xzr,[x20,#184]
    message_window 2
    with_right
    mov x10,#24
    str x10,[x9]
    mov w10,#1
    stp w10,w10,[x9,#8]
    str w10,[x9,#16]
    mov w10,#4
    str w10,[x9,#20]
    mov w10,#0x42
    strb w10,[x20,#112]
    call 211
    expect 1
    // Close both original descriptions before either child exists.
    mov x0,#4
    call 57
    expect 0
    mov x0,#1
    call 57
    expect 0
    // Only the peer socket, FD 3, is admitted through the child whitelist.
    mov x9,#1
    str x9,[x24,#176]
    str x9,[x24,#184]
    str x9,[x24,#192]
    str xzr,[x24,#200]
    mov x9,#34
    str x9,[x24,#120]
    mov w9,#3
    str w9,[x24,#256]
    str w9,[x24,#260]
    mov w9,#1
    str w9,[x24,#264]
    str w9,[x24,#268]
    mov w9,#90
    strh w9,[x24,#288]
    phase 12
    owner 3
    ldr x22,[x24,#168]
    cbz x22,.Lfailed
    mov x0,#3
    call 57
    expect 0
    phase 13
    // The original Browser owner enrolls on its response socket. The
    // Renderer in another protected address space supplies the real edge.
    ep_wait 30000
    ep_event 0x107
    // Keep the existing ppoll and pipe proof as independent obligations.
    mov x9,#30
    str x9,[x20,#176]
    readable 2
    str xzr,[x20,#176]
    mov x0,xzr
    add x1,x20,#16
    mov x2,#1
    call 63
    expect 1
    ldrb w9,[x20,#16]
    cmp w9,#0x5a
    b.ne .Lfailed
    // Renderer wrote through its mapping after closing its own page FD.
    phase 14
    ldar x9,[x25]
    mov x10,#0x52ab
    cmp x9,x10
    b.ne .Lfailed
    shared_unmap
    readable 2
    message_window 2
    str xzr,[x1,#32]
    str xzr,[x1,#40]
    call 212
    expect 1
    ldrb w9,[x20,#112]
    cmp w9,#0x53
    b.ne .Lfailed
    phase 15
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
    phase 16
    mov x9,#1
    str x9,[x24,#176]
    owner 2
    call 172
    mov x26,x0
    call 173
    cbz x0,.Lfailed
    // A whitelisted socket authorizes forwarding, not page reception.
    phase 17
    shared_map 4,3
    expect -13
    message_window 3
    with_right
    mov x2,#0x40000000
    call 212
    expect -13
    phase 18
    mov x9,#1
    str x9,[x24,#176]
    str x9,[x24,#184]
    str x9,[x24,#200]
    mov x9,#2
    str x9,[x24,#192]
    mov x9,#34
    str x9,[x24,#120]
    mov w9,#3
    str w9,[x24,#256]
    str w9,[x24,#260]
    mov w9,#1
    str w9,[x24,#264]
    str w9,[x24,#268]
    mov w9,#82
    strh w9,[x24,#288]
    owner 3
    ldr x22,[x24,#168]
    cbz x22,.Lrenderer
    phase 19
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
    call 93
    b .Lfailed
.Lrenderer:
    phase 20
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
    // Renderer has no socket creation permission and no inherited pipe FD.
    socket_pair
    expect -38
    // The pre-staged VM Share grants no ambient FD access.
    phase 21
    shared_map 4,3
    expect -9
    phase 22
    readable 3
    // FD 3 is nonblocking. A late copy can leave partial output on EAGAIN
    // without consuming the stream byte or installing the two rights.
    // Make at most three fresh receives after the single POLLIN proof.
    mov w22,#3
.Lrenderer_recv:
    mov x9,#-1
    str x9,[x20,#80]       // poison msg_flags until the header is published
    str xzr,[x20,#112]
    stp xzr,xzr,[x20,#128]
    str x9,[x20,#144]      // neither FD number can survive a failed copy
    message_window 3
    with_right
    mov x2,#0x40000000
    call 212
    cmn x0,#11
    b.ne .Lrenderer_result
    subs w22,w22,#1
    b.ne .Lrenderer_recv
.Lrenderer_result:
    expect 1
    phase 23
    ldrb w9,[x20,#112]
    cmp w9,#0x42
    b.ne .Lfailed
    phase 24
    ldr x9,[x20,#72]
    cmp x9,#24
    b.ne .Lfailed
    phase 25
    ldr w9,[x20,#80]
    cbnz w9,.Lfailed
    phase 26
    ldr x9,[x20,#128]
    cmp x9,#24
    b.ne .Lfailed
    phase 27
    ldp w9,w10,[x20,#136]
    cmp w9,#1
    b.ne .Lfailed
    cmp w10,#1
    b.ne .Lfailed
    phase 28
    ldp w9,w10,[x20,#144]
    cbnz w9,.Lfailed
    cmp w10,#1
    b.ne .Lfailed
    phase 29
    mov x0,xzr
    mov x1,#1
    call 25
    expect 1
    phase 30
    mov x0,#1
    mov x1,#1
    call 25
    expect 1
    shared_map 0,3
    expect -9
    shared_map 1,5
    expect -13
    phase 31
    shared_map 1,3
    tbnz x0,#63,.Lfailed
    mov x25,x0
    ldar x9,[x25]
    mov x10,#0x731b
    cmp x9,x10
    b.ne .Lfailed
    phase 32
    mov x0,#1
    call 57
    expect 0
    shared_map 1,3
    expect -9
    phase 33
    mov x9,#0x52ab
    stlr x9,[x25]
    shared_unmap
    phase 34
    // Reply on the inherited stream, then prove liveness of the received FD.
    message_window 3
    str xzr,[x1,#32]
    str xzr,[x1,#40]
    mov w9,#0x53
    strb w9,[x20,#112]
    call 211
    expect 1
    phase 35
    mov x0,xzr
    adrp x1,byte
    add x1,x1,:lo12:byte
    mov x2,#1
    call 64
    expect 1
    mov x0,xzr
    call 93
    b .Lfailed
.size _start,.-_start
.type epoll_failure,%function
epoll_failure:
.Lfailed:
    // Keep the original failure phase as the exit status. The protected
    // progress sample also retains the low 32 bits of the assertion operand.
    mov x9,x0
    mov x0,x19
    bfi x19,x9,#32,#32
    call 94
    b .Lfailed
.size epoll_failure,.-epoll_failure
.type epoll_signal_handler,%function
epoll_signal_handler:
    expect 10
    adrp x27,storage
    add x27,x27,:lo12:storage
    mov x0,xzr
    mov x1,xzr
    add x2,x27,#80
    mov x3,#8
    call 135
    expect 0
    ldr x9,[x27,#80]
    mov x10,#18944        // Temporary | SIGUSR1 | sa_mask, not original.
    cmp x9,x10
    b.ne .Lfailed
    ldr x9,[x27,#64]
    cbnz x9,.Lfailed
    add x9,x9,#1
    str x9,[x27,#64]
    mov x26,#0xdead
    movi v0.16b,#0xa5
    ret
.size epoll_signal_handler,.-epoll_signal_handler
.type epoll_signal_restorer,%function
epoll_signal_restorer:
    call 139
    b .Lfailed
.size epoll_signal_restorer,.-epoll_signal_restorer
.type ppoll_signal_handler,%function
ppoll_signal_handler:
    expect 12
    adrp x27,storage
    add x27,x27,:lo12:storage
    mov x0,xzr
    mov x1,xzr
    add x2,x27,#80
    mov x3,#8
    call 135
    expect 0
    ldr x9,[x27,#80]
    mov x10,#2564         // SIGQUIT | SIGUSR2 | SIGUSR1, not original.
    cmp x9,x10
    b.ne .Lfailed
    ldr x9,[x27,#64]
    cbnz x9,.Lfailed
    add x9,x9,#1
    str x9,[x27,#64]
    mov x26,#0xbeef
    movi v0.16b,#0x5a
    ret
.size ppoll_signal_handler,.-ppoll_signal_handler
.type ppoll_signal_restorer,%function
ppoll_signal_restorer:
    call 139
    b .Lfailed
.size ppoll_signal_restorer,.-ppoll_signal_restorer
.data
.p2align 12
message:.zero 4096
storage:.zero 272
byte:.byte 0x5a
