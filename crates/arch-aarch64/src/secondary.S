// PSCI CPU_ON entry. CPU0 initialized immutable translation tables first.
// x0 is a bounded logical slot, NOT an MPIDR low-byte assumption.
.section .text.boot.secondary,"ax"
.balign 16
.global cyxia_secondary_start
cyxia_secondary_start:
 msr daifset, #15
 msr spsel, #1
 cmp x0, #{max_cpus}
 b.hs secondary_halt
 cbz x0, secondary_halt
 mov x19, x0
 mrs x1, CurrentEL
 cmp x1, #4
 b.ne secondary_halt
 mrs x1, sctlr_el1
 tst x1, #1
 b.ne secondary_halt
.if {el1_kaslr}
 ldr x1, =el1_kaslr_slide
 ldr x20, [x1]
.endif
 msr tpidr_el1, x19
 msr cntp_ctl_el0, xzr
.if {software_pan}
 ldr x0, =0x00000002b5593519
.else
 ldr x0, =0x00000002b5193519
.endif
 msr tcr_el1, x0
 mov x0, #0xff
 msr mair_el1, x0
 ldr x0, =low_l1
 msr ttbr0_el1, x0
.if {software_pan}
 ldr x0, =__copy_secondary_l1
.if {secondary_copy_windows}
 sub x1, x19, #1
 add x0, x0, x1, lsl #12
.endif
.else
 ldr x0, =high_l1
.endif
 msr ttbr1_el1, x0
 dsb sy
 tlbi vmalle1
 dsb sy
 ic iallu
 dsb sy
 isb
 mrs x0, sctlr_el1
 ldr x1, =0x30d8181d
 orr x0, x0, x1
 msr sctlr_el1, x0
 isb
 ldr x0, =secondary_high
.if {el1_kaslr}
 add x0, x0, x20
.endif
 br x0
secondary_halt:
 wfe
 b secondary_halt
.ltorg
.section .text.secondary_high,"ax"
secondary_high:
 ldr x0, =SMP_STACK_TOPS
 ldr x2, [x0, x19, lsl #3]
 cbz x2, secondary_high_halt
 mov sp, x2
 mov x0, x19
 sub x1, x2, #{exec_stack_pages}, lsl #12
 bl exception_register_stack
 ldr x0, =exception_vectors
 msr vbar_el1, x0
 isb
.if {software_pan}
 ldr x0, =empty_l1
 msr ttbr0_el1, x0
.else
 mrs x0, tcr_el1
 orr x0, x0, #0x80
 dsb ishst
 msr tcr_el1, x0
.endif
 isb
 tlbi vmalle1
 dsb ish
 isb
 mov x0, x19
 bl secondary_entry
secondary_high_halt:
 msr daifset, #15
 wfe
 b secondary_high_halt
