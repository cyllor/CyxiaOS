// Closed maintenance round trip. Arguments are validated by the Rust owner:
// x0 normal root, x1 bridge root, x2 maintenance root, x3 exact slot VA,
// x4 expected word, x5 replacement word. x0 returns the observed old word.
// Common RAM/device/KASLR links are physically identical in all three roots.
// Both window branches are invalid in the bridge. All TTBR ASID/CnP bits are 0.
// There is no stack access, literal load, external call, or return in B/M.
.section .text.cyxia_window_maintenance_exchange,"ax"
.p2align 2
.global cyxia_window_maintenance_exchange
.hidden cyxia_window_maintenance_exchange
.type cyxia_window_maintenance_exchange, %function
cyxia_window_maintenance_exchange:
 mov x6, x0
 // Finish earlier normal-window accesses before removing their ancestor.
 dsb ish
 msr ttbr1_el1, x1
 isb
 tlbi vmalle1
 dsb nsh
 isb
 msr ttbr1_el1, x2
 isb
 ldr x7, [x3]
 cmp x7, x4
 b.ne .Lwindow_maintenance_restore
 str x5, [x3]
.Lwindow_maintenance_restore:
 // Publish the descriptor before its normal path becomes reachable again.
 dsb ish
 msr ttbr1_el1, x1
 isb
 tlbi vmalle1
 dsb nsh
 isb
 msr ttbr1_el1, x6
 isb
 mov x0, x7
 ret
.size cyxia_window_maintenance_exchange, .-cyxia_window_maintenance_exchange
