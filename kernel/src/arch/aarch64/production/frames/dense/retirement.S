// Diagnostic only: invalidate this exact user ASID, execute the local
// context synchronization, then probe its disconnected root with AT.
// No stack, data access or call occurs while TTBR0/TTBR1 carry probe state.
.section .text.cyxia_asid_retire_probe,"ax"
.balign 16
.global cyxia_asid_retire_probe
.type cyxia_asid_retire_probe,%function
cyxia_asid_retire_probe:
 dsb ishst
 tlbi aside1is, x1
 dsb ish
 isb
 mrs x9, ttbr0_el1
 mrs x10, ttbr1_el1
 mrs x11, tcr_el1
 msr ttbr0_el1, x0
 orr x12, x10, x1
 msr ttbr1_el1, x12
 bic x12, x11, #0x80
 msr tcr_el1, x12
 isb
 at s1e0r, x2
 isb
 mrs x0, par_el1
 msr ttbr0_el1, x9
 msr ttbr1_el1, x10
 msr tcr_el1, x11
 isb
 ret
.size cyxia_asid_retire_probe, .-cyxia_asid_retire_probe
