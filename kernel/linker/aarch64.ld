ENTRY(_start)
HIGH = 0xffffffc000000000;
PHDRS { boot PT_LOAD FLAGS(5); tables PT_LOAD FLAGS(6); text PT_LOAD FLAGS(5); ro PT_LOAD FLAGS(4); data PT_LOAD FLAGS(6); }
SECTIONS {
 RAM_ORIGIN = DEFINED(__fusion_cosmic) ? 0x180000000 : DEFINED(__fusion) ? 0x90000000 : 0x40000000;
 . = RAM_ORIGIN + 0x200000;
 .boot : {
   KEEP(*(.text.boot.primary)) KEEP(*(.text.boot)) KEEP(*(.text.boot.secondary))
   KEEP(*(.text.boot.fault_vectors))
   __boot_phys_file_end = .;
 } :boot
 ASSERT(SIZEOF(.boot) <= 4096, "all physical bootstrap entries must fit the executable boot page")
 . = ALIGN(4096);
 .boot_tables (NOLOAD) : { __boot_bss_start = .; *(.boot.bss) __boot_bss_end = .; } :tables
 . = HIGH + ALIGN(.,4096);
 __text_start = .;
 .text : AT(ADDR(.text)-HIGH) {
   /* Keep both hot validation loops inside one translation page even
      when optional instrumentation or package selection shifts code. */
   *(.text.window_scan)
   __window_scan_end = .;
   *(.text .text.*)
 } :text
 ASSERT(__window_scan_end - __text_start <= 4096, "window scan exceeds a text page")
 __el1_text_file_end = .;
 . = ALIGN(4096); __text_end = .;
 __ro_start = .;
 .rodata : AT(ADDR(.rodata)-HIGH) { KEEP(*(.cyxia.boot)) *(.rodata .rodata.*) } :ro
 __el1_ro_file_end = .;
 .dynsym : AT(ADDR(.dynsym)-HIGH) { *(.dynsym) } :ro
 .gnu.hash : AT(ADDR(.gnu.hash)-HIGH) { *(.gnu.hash) } :ro
 .hash : AT(ADDR(.hash)-HIGH) { *(.hash) } :ro
 .dynstr : AT(ADDR(.dynstr)-HIGH) { *(.dynstr) } :ro
 .rela.dyn : AT(ADDR(.rela.dyn)-HIGH) {
   __el1_rela_start = .; *(.rela.dyn) __el1_rela_end = .;
 } :ro
 . = ALIGN(4096); __ro_end = .;
 __el1_data_start = .;
 .data : AT(ADDR(.data)-HIGH) { *(.data .data.*) *(.got .got.*) } :data
 __el1_data_file_end = .;
 .dynamic : AT(ADDR(.dynamic)-HIGH) { *(.dynamic) } :data
 .bss (NOLOAD) : AT(ADDR(.bss)-HIGH) {
  . = ALIGN(16); __bss_start = .;
  /* The pinned network/staging arena must not share a page with other statics. */
  __sec_n_start = .;
  __sec_n_dma_start = .;
  *(.bss.sec_n.dma)
  __sec_n_dma_end = .;
  *(.bss.sec_n .bss.sec_n.*)
  . = (. == __sec_n_start) ? . : ALIGN(4096);
  __sec_n_end = .;
  *(.bss .bss.*) *(COMMON)
  . = ALIGN(4096);
  __exception_scratch = .;
  . += 4 * 4096;
  __exception_scratch_end = .;
  . = ALIGN(16); __bss_end = .;
 }
 ASSERT(__sec_n_start == __sec_n_end || (__sec_n_start % 4096) == 0,
        "SEC-N arena must start on a page boundary")
 ASSERT(__sec_n_dma_start == __sec_n_dma_end || (__sec_n_dma_end % 4096) == 0,
        "DMA arena must end on a page boundary")
 . = ALIGN(4096);
 .stack (NOLOAD) : AT(ADDR(.stack)-HIGH) {
  __stack_guard = .;
  . += 4096;
  __stack_base = .;
  KEEP(*(.stack.primary))
  __stack_top = .;
  /* Four 32 KiB banks: guard, 16 KiB IRQ, guard, 8 KiB emergency. */
  __exception_stacks = .;
  . += 4 * 32768;
  __exception_stacks_end = .;
  __secondary_stacks_start = .;
  KEEP(*(.stack.secondary))
 } :data
 ASSERT(__stack_top - __stack_base == 16384 || __stack_top - __stack_base == 262144 ||
        __stack_top - __stack_base == 524288,
        "unexpected primary EL1 execution stack size")
 . = ALIGN(4096);
 .test_progress (NOLOAD) : AT(ADDR(.test_progress)-HIGH) { KEEP(*(.test_progress)) . = ALIGN(4096); } :data
 __kernel_end = .;
 ASSERT(__kernel_end - HIGH <= (DEFINED(__desktop_trial) ? RAM_ORIGIN + 0x14000000 : RAM_ORIGIN + 0x4000000), "kernel exceeds boot/DMA arena")
 __bss_phys_start = __bss_start-HIGH;
 __bss_phys_end = __bss_end-HIGH;
 __text_phys_start = __text_start-HIGH;
 __text_phys_end = __text_end-HIGH;
 __ro_phys_start = __ro_start-HIGH;
 __ro_phys_end = __ro_end-HIGH;
 __guard_phys = __stack_guard-HIGH;
 __exception_stacks_phys = __exception_stacks-HIGH;
 __exception_stacks_end_phys = __exception_stacks_end-HIGH;
 __secondary_stacks_phys = __secondary_stacks_start-HIGH;
 /DISCARD/ : { *(.eh_frame*) *(.comment*) }
}
