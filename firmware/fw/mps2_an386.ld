/* QEMU mps2-an386 (Cortex-M4): ZBT SSRAM1 at 0x0 used as "flash", SSRAM2/3 at 0x20000000 as RAM.
 * RAM is limited to 256 KB here on purpose, to stay honest about a mid-range MCU budget. */
MEMORY {
  FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 4M
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 256K
}
ENTRY(Reset_Handler)
_estack = ORIGIN(RAM) + LENGTH(RAM);
_stack_size = 64K;
SECTIONS {
  .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
  .text : { *(.text*) *(.rodata*) KEEP(*(.init)) KEEP(*(.fini)) . = ALIGN(4); } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  .init_array : { __init_array_start = .; KEEP(*(.init_array*)) __init_array_end = .; } > FLASH
  .fini_array : { KEEP(*(.fini_array*)) } > FLASH
  _sidata = LOADADDR(.data);
  .data : { _sdata = .; *(.data*) . = ALIGN(4); _edata = .; } > RAM AT > FLASH
  .bss (NOLOAD) : { _sbss = .; __bss_start__ = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; __bss_end__ = .; } > RAM
  . = ALIGN(8);
  end = .; _end = .;            /* heap starts here (newlib _sbrk) */
  _stack_limit = _estack - _stack_size;
  ASSERT(_end <= _stack_limit, "RAM overflow: .data + .bss + heap reserve collide with the stack")
}
