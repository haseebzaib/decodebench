MEMORY
{
  FLASH (rx) : ORIGIN = FLASHO, LENGTH = 256K
  RAM (rwx)  : ORIGIN = RAMO, LENGTH = 64K
}
SECTIONS
{
  .text : { KEEP(*(.vec)) *(.text*) *(.rodata*) } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  .bss : { *(.data*) *(.bss*) *(COMMON) } > RAM
  _estack = RAMO + 0x8000;
}
