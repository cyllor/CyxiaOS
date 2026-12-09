ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); ro PT_LOAD FLAGS(4); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x01000000;
 .text : { KEEP(*(.text.entry)) *(.text .text.*) } :text
 . = ALIGN(4096);
 .rodata : { *(.rodata .rodata.*) } :ro
 . = ALIGN(4096);
 .data : { *(.data .data.*) *(.got .got.*) } :data
 . = ALIGN(4096);
 .bss (NOLOAD) : { *(.bss .bss.*) *(COMMON) } :data
 . = ALIGN(4096);
 ASSERT(. < 0x01fc0000, "app-net guest image overlaps guarded stack")
 /DISCARD/ : { *(.eh_frame*) *(.comment*) }
}
