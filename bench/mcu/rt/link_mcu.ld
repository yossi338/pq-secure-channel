/* Memory map for the emulated targets (Cortex-M4 and RV32IMC use the same map).
 * FLASH 1 MiB at 0x08000000 (STM32-like), RAM 512 KiB at 0x20000000. The emulator loads the
 * ELF directly (no startup code, no vector table): .data is placed at its RAM address, .bss is
 * zeroed, the stack is the RAM above .bss (see bench/mcu/harness.py). */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 1024K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 512K
}
SECTIONS
{
  .text   : { *(.text .text.*) } > FLASH
  .rodata : { *(.rodata .rodata.* .srodata .srodata.*) } > FLASH
  .data   : { *(.data .data.* .sdata .sdata.*) } > RAM AT > FLASH
  .bss (NOLOAD) : { *(.bss .bss.* .sbss .sbss.* COMMON) } > RAM
  __bench_ram_end_of_static = .;
  /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) *(.comment) }
}
