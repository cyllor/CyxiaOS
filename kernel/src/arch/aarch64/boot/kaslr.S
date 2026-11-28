// The bootstrap validates all lengths, addresses and relocation records
// before this stackless, IRQ-masked commit. No relocated text executes here.
.section .text.boot,"ax"
.global el1_kaslr_commit
.type el1_kaslr_commit,%function
el1_kaslr_commit:
 ldp x19, x20, [x0]             // linked image start/end
 ldp x21, x22, [x0, #16]        // RELA table (trusted fixed RO alias)
 ldp x23, x24, [x0, #32]        // protected prefix bytes, first relocated L2 entry
 ldp x25, x26, [x0, #48]        // first direct leaf entry, virtual slide
 ldp x27, x28, [x0, #64]        // relocated entry and VBAR
 ldr x29, [x0, #80]             // first relocated L3 table PA
 ldr x12, ={direct_map}
 adr x0, el1_kaslr_fault_vectors
 msr vbar_el1, x0
 isb

.macro direct_prefix kind
 mov x0, x25
 sub x1, x19, x12
 mov x2, x23
 ldr x3, =\kind
1:
.if \kind != 0
 orr x4, x1, x3
 str x4, [x0], #8
.else
 str xzr, [x0], #8
.endif
 add x1, x1, #4096
 subs x2, x2, #4096
 b.ne 1b
.endm
.macro flush_walks
 dsb ishst
 tlbi vmalle1is
 dsb ish
 isb
.endm

 // Tear down the fixed executable/readonly prefix before making it writable.
 direct_prefix 0
 flush_walks
 direct_prefix 0x0060000000000703
 flush_walks
2:
 ldr x0, [x21], #16             // validated r_offset
 ldr x1, [x21], #8              // validated r_addend
 cmp x0, x19                   // physical bootstrap literals stay pinned
 b.lo 3f
 cmp x1, x19
 b.lo 3f
 cmp x1, x20                   // fixed PA or stack address stays pinned
 b.hs 3f
 add x1, x1, x26
 str x1, [x0]
 dc cvau, x0
3:
 cmp x21, x22
 b.lo 2b

 // Retire every writable alias before granting relocated execute access.
 dsb ish
 direct_prefix 0
 flush_walks
 direct_prefix 0x0060000000000783
 sub x0, x20, x19
 sub x0, x0, #1
 lsr x0, x0, #21
 add x0, x0, #1
4:
 orr x1, x29, #3
 str x1, [x24], #8
 add x29, x29, #4096
 subs x0, x0, #1
 b.ne 4b
 ldr x0, =el1_kaslr_slide
 add x0, x0, x12
 str x26, [x0]
 dc cvac, x0
 flush_walks
 ic iallu
 dsb ish
 msr vbar_el1, x28
 isb
 br x27
.size el1_kaslr_commit, .-el1_kaslr_commit
.ltorg

.section .text.boot.fault_vectors,"ax"
.balign 2048
el1_kaslr_fault_vectors:
.rept 16
 b boot_halt
 .balign 128
.endr

.section .text.kaslr_resume,"ax"
.global el1_kaslr_resume
.type el1_kaslr_resume,%function
el1_kaslr_resume:
 ldr x0, =empty_l1
 msr ttbr0_el1, x0
 flush_walks
 ldr x0, =__stack_top
 mov sp, x0
 b boot_relocated
.size el1_kaslr_resume, .-el1_kaslr_resume
.ltorg

.section .boot.bss,"aw",%nobits
.balign 4096
.global el1_kaslr_l2
el1_kaslr_l2: .skip 4096
.global el1_kaslr_l3
el1_kaslr_l3: .skip {kaslr_tables} * 4096
.global el1_kaslr_slide
el1_kaslr_slide: .skip 4096
