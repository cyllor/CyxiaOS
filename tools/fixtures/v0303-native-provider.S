.section .text.start,"ax"
.global _start
.type _start,%function
_start:
    mov x0, sp
    bl cyxia_native_provider_main
    mov x8, #93
    svc #0
    brk #0
.size _start, .-_start

.global cyxia_provider_clone
.type cyxia_provider_clone,%function
cyxia_provider_clone:
    mov x4, x3
    mov x3, x1
    mov x1, x0
    mov x0, #0x0f00
    movk x0, #0x139, lsl #16
    mov x8, #220
    svc #0
    cbz x0, 1f
    ret
1:
    bl cyxia_provider_child
    mov x8, #93
    svc #0
    brk #0
.size cyxia_provider_clone, .-cyxia_provider_clone
