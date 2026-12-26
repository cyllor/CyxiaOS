ENTRY(_start)
SECTIONS {
 . = 0x10000;
 .text : { KEEP(*(.text.start)) *(.text .text.*) }
 ASSERT(_start == 0x10000 && SIZEOF(.text) <= 65536, "session text")
 . = 0x20000;
 .rodata : { *(.rodata .rodata.*) }
 .data : { *(.data .data.* .bss .bss.*) *(COMMON) }
 ASSERT(SIZEOF(.data) == 0 && . <= 0x30000, "session has no writable globals")
 /DISCARD/ : { *(.comment*) *(.eh_frame*) }
}
