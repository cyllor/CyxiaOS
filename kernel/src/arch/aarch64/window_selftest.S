// Opt-in terminal fault sites only. Production exception routing is unchanged.
.section .text.cyxia_window_selftest,"ax"
.p2align 2
.global cyxia_window_test_load
.global cyxia_window_test_load_fault
.type cyxia_window_test_load,%function
cyxia_window_test_load:
cyxia_window_test_load_fault:
 ldr x0, [x0]
 ret
.size cyxia_window_test_load, .-cyxia_window_test_load

.global cyxia_window_test_store
.global cyxia_window_test_store_fault
.type cyxia_window_test_store,%function
cyxia_window_test_store:
cyxia_window_test_store_fault:
 str x1, [x0]
 ret
.size cyxia_window_test_store, .-cyxia_window_test_store

// x0 is an already validated immutable B/M root; x1 is the one fixture
// observation word in common kernel RAM. No stack, return, or callback is
// reachable after the switch. The observation is immediately before BRK.
.global cyxia_window_test_root_fault
.global cyxia_window_test_root_brk
.type cyxia_window_test_root_fault,%function
cyxia_window_test_root_fault:
 dsb ish
 msr ttbr1_el1, x0
 isb
 tlbi vmalle1
 dsb nsh
 isb
 mrs x2, ttbr1_el1
 str x2, [x1]
 dsb ish
cyxia_window_test_root_brk:
 brk #0x733
 b cyxia_window_test_root_brk
.size cyxia_window_test_root_fault, .-cyxia_window_test_root_fault
