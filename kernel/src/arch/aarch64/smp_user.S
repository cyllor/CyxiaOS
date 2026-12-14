// Read-only, page-isolated EL0 test program. It is not an AI model or shell.
// x0: private cookie; x1: data/probe VA; x2: mode
// (zero = timer-only busy worker, four = bounded unified worker, other = probe).
// No calls into the kernel and no shared writable user pages.
.section .rodata.smp_user,"a"
.arch armv8-a+fp+simd
.balign 4096
.global smp_user_start
smp_user_start:
 cbz x2, smp_busy
 cmp x2, #4
 b.eq smp_bounded
 cmp x2, #5
 b.eq smp_registers
 cmp x2, #6
 b.eq smp_v3_probe
.if {d02_enabled}
 cmp x2, #7
 b.eq smp_d02_business
.endif
 b smp_probe
smp_busy:
 ldr x10, [x1]
 cmp x10, x0
 b.ne smp_cookie_bad
 ldr x11, [x1, #8]
 add x11, x11, #1
 str x11, [x1, #8]
 b smp_busy
smp_bounded:
 mov x12, #16
1:
 ldr x10, [x1]
 cmp x10, x0
 b.ne smp_cookie_bad
 ldr x11, [x1, #8]
 add x11, x11, #1
 str x11, [x1, #8]
 subs x12, x12, #1
 b.ne 1b
 // The private timer remains a hard backstop, but translated execution must
 // not depend on an asynchronously delivered PPI to end a prepaid turn.
 // Yield after a fixed instruction batch so one QEMU TB-chain cannot consume
 // more than the complete 10 ms builtin credit before interrupt delivery.
 svc #4
 b smp_bounded
smp_probe:
 cmp x2, #1
 b.eq smp_read
 cmp x2, #2
 b.eq smp_write
 br x1
smp_read:
 ldr x10, [x1]
 svc #1
 b .
smp_write:
 str x0, [x1]
 svc #2
 b .
smp_cookie_bad:
 svc #3
 b .
// Dedicated A06 architectural-boundary profile. Fresh state is checked by EL0
// before this task installs its own distinct patterns. x0 is a run-specific seed.
.macro fresh_gpr r
 cbnz x\r, smp_register_bad
.endm
.macro fresh_q r
 umov x10, v\r\().d[0]
 umov x11, v\r\().d[1]
 orr x10, x10, x11
 cbnz x10, smp_register_bad
.endm
.macro pattern_gpr r
 add x\r, x0, #\r
.endm
.macro pattern_q r
 add x10, x0, #(128+\r)
 fmov d\r, x10
 add x10, x0, #(256+\r)
 ins v\r\().d[1], x10
.endm
smp_registers:
.irp r,19,20,21,22,23,24,25,26,27,28,29
 fresh_gpr \r
.endr
 mrs x10, tpidr_el0
 cbnz x10, smp_register_bad
 mrs x10, fpcr
 cbnz x10, smp_register_bad
 mrs x10, fpsr
 cbnz x10, smp_register_bad
.irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
 fresh_q \r
.endr
 mov x10, #1
 str x10, [x1, #16]
.irp r,19,20,21,22,23,24,25,26,27,28,29
 pattern_gpr \r
.endr
 msr tpidr_el0, x0
.irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
 pattern_q \r
.endr
 and x10, x0, #3
 lsl x10, x10, #22
 msr fpcr, x10
 mov x11, #31
 udiv x10, x0, x11
 msub x10, x10, x11, x0
 add x10, x10, #1
 msr fpsr, x10
 mov x10, #1
 str x10, [x1, #24]
smp_register_loop:
 mov x12, #0x20
 lsl x12, x12, #16
1:
 subs x12, x12, #1
 b.ne 1b
 svc #0x606
 b smp_register_loop
smp_register_bad:
 svc #0x60f
 b .
// Actual AArch64 trap, not a synthetic Rust register tuple. x3 is the
// fixture's case selector; syscall number/arguments are written here in EL0.
smp_v3_probe:
 mov x9, x3
 mov x0, #0
 mov x1, #0
 mov x2, #0
 mov x3, #0
 mov x4, #0
 mov x5, #0
 mov x8, #4
 cmp x9, #1
 b.eq smp_v3_reserved
 cmp x9, #2
 b.eq smp_v3_unknown
 cmp x9, #3
 b.eq smp_v3_old_immediate
 cmp x9, #5
 b.eq smp_v3_overflow
 cmp x9, #6
 b.eq smp_v3_overlap
 cmp x9, #7
 b.hs smp_v3_copy
 b smp_v3_call
smp_v3_reserved:
 mov x5, #1
 b smp_v3_call
smp_v3_unknown:
 mov x8, #0x51
 b smp_v3_call
smp_v3_old_immediate:
 svc #4
 b .
smp_v3_overflow:
 mov x8, #0x50
 mov x0, #3
 mov x1, #-1
 mov x2, #2
 mov x4, #0x2000
 mov x5, #8
 b smp_v3_call
smp_v3_overlap:
 mov x8, #0x50
 mov x0, #3
 mov x1, #0x1000
 mov x2, #256
 mov x4, #0x1000
 mov x5, #8
 b smp_v3_call
// Construct the input in actual EL0 private RW memory. The fixture adapter
// must inspect the saved arguments and the real registered leaf descriptors.
smp_v3_copy:
 mov x10, #0x20000
 mov x11, #0x1234
 str x11, [x10, #64]
 mov x8, #0x50
 mov x0, #3
 add x1, x10, #64
 mov x2, #8
 mov x4, #0x30000
 add x4, x4, #64
 mov x5, #8
 cmp x9, #8
 b.ne 1f
 add x1, x10, #4092
1:
 cmp x9, #9
 b.ne 2f
 mov x4, #0x10000
 add x4, x4, #64
2:
 cmp x9, #10
 b.ne smp_v3_call
 add x4, x10, #4096
smp_v3_call:
 svc #0
 b .
.if {d02_enabled}
// Dedicated D02 business task with fresh private data and stack.
// Exit via ABI3 SVC #0.
smp_d02_business:
 ldr x10, [x1]
 cmp x10, x0
 b.ne smp_cookie_bad
 ldr x11, [x1, #8]
 cbnz x11, smp_cookie_bad
 mov x12, #16
1:
 add x11, x11, #1
 str x11, [x1, #8]
 subs x12, x12, #1
 b.ne 1b
 mov x0, #0
 mov x1, #0
 mov x2, #0
 mov x3, #0
 mov x4, #0
 mov x5, #0
 mov x8, #1
 svc #0
 b .
// D05 diagnostic ABI3 client. A fresh owned address space supplies the
// service arguments. Record what EL0 actually sees after the native copy.
.global smp_d05_ipc
smp_d05_ipc:
 svc #0
 str x0, [x6]
 cmp x8, #0x31
 b.ne 1f
 cmp x0, #48
 b.ne 1f
 ldr x10, [x1, #16]
 ldr x11, [x1, #40]
 stp x10, x11, [x6, #8]
1:
 mov x0, #0
 mov x1, #0
 mov x2, #0
 mov x3, #0
 mov x4, #0
 mov x5, #0
 mov x8, #1
 svc #0
 b .
.endif
.if {d01_enabled}
// Both D01 tasks execute this same bounded body through distinct private
// TTBR0 roots. The EL0 counter advances before each real ABI3 Yield.
.global smp_d01_yield
smp_d01_yield:
 ldr x10, [x20]
 mov x11, #2048
1:
 add x10, x10, #1
 subs x11, x11, #1
 b.ne 1b
 str x10, [x20]
 mov x8, #2
 svc #0
 b smp_d01_yield
.endif
.if {rt_enabled}
// x4 += sum(1..=x3). The serial control repeats the same work with x5.
.global smp_rt_sum
smp_rt_sum:
 add x4, x4, x3
 subs x3, x3, #1
 b.ne smp_rt_sum
 cbz x5, 1f
 mov x3, x5
 mov x5, xzr
 b smp_rt_sum
1:
 svc #4
 b .
.endif
.global smp_user_end
smp_user_end:
.balign 4096
