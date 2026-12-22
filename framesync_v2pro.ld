/* Linker script for Viper V2 Pro (00A6/00A5, v2.01.01_r1) Full Frame Sync + 0B:86 + Lossless Table Exec.
 * Flash XIP image total length 85,980 B (0x00026000..0x0003AFDC) unchanged.
 *   SLOT_MAIN : 0x0002D730..0x0002E230 (2,816 B) — M0..M3 + unused common tail lossless compressed cave
 *   SLOT_INIT : 0x0002CB8C..0x0002CE4C (  704 B) — Init table lossless compressed cave (12B stub + 808B blob @ 0x2C858..0x2CB8C)
 *   SLOT_VEC  : 0x00026100..0x00026200 (  256 B) — Post-vector-table zero gap (after IRQ47 SPIM3)
 *   SLOT_D1   : 0x00037508..0x000375AA (  162 B) — 0x374E6..0x375AA duplicate 11-write SPI block cave
 *   SLOT_D2   : 0x00034228..0x000342C4 (  156 B) — 0x341DE..0x342C4 17-pin GPIO init loop cave
 *   SLOT_D3   : 0x00039768..0x000397A0 (   56 B) — 0x39740..0x397A0 8-IRQ disable+clear loop cave
 *   SLOT_D4   : 0x00039878..0x000398A6 (   46 B) — 0x39852..0x398A6 7-IRQ enable loop cave
 *   SLOT_D5   : 0x000396C4..0x000396DC (   24 B) — 0x3969E..0x396DA 6-pin sleep sense loop cave
 *   SLOT_D6   : 0x0003419C..0x000341B4 (   24 B) — 0x34178..0x341B4 6-pin boot sense loop cave
 *   SLOT_D7   : 0x00039800..0x0003983A (   58 B) — 0x397D4..0x3983A 9-pin sleep wake poll loop cave
 */
MEMORY
{
    SLOT_MAIN (rx) : ORIGIN = 0x0002D730, LENGTH = 2816
    SLOT_INIT (rx) : ORIGIN = 0x0002CB8C, LENGTH = 704
    SLOT_VEC  (rx) : ORIGIN = 0x00026100, LENGTH = 256
    SLOT_D1   (rx) : ORIGIN = 0x00037508, LENGTH = 162
    SLOT_D2   (rx) : ORIGIN = 0x00034228, LENGTH = 156
    SLOT_D3   (rx) : ORIGIN = 0x00039768, LENGTH = 56
    SLOT_D4   (rx) : ORIGIN = 0x00039878, LENGTH = 46
    SLOT_D5   (rx) : ORIGIN = 0x000396C4, LENGTH = 24
    SLOT_D6   (rx) : ORIGIN = 0x0003419C, LENGTH = 24
    SLOT_D7   (rx) : ORIGIN = 0x00039800, LENGTH = 58
}

SECTIONS
{
    .text.main : ALIGN(4)
    {
        KEEP(*(.text.hot.entry))
        KEEP(*(.text.cmd.entry))
        KEEP(*(.text.hot))
        KEEP(*(.text.cmd))
        KEEP(*(.text.spi))
        KEEP(*(.text.pll))
    } > SLOT_MAIN

    .text.init : ALIGN(4)
    {
        KEEP(*(.text.aux.entry))
        KEEP(*(.text.aux))
        *(.rodata*)
    } > SLOT_INIT

    .text.vec : ALIGN(4)
    {
        KEEP(*(.text.vec))
    } > SLOT_VEC

    .text.d1 : ALIGN(4)
    {
        KEEP(*(.text.d1))
    } > SLOT_D1

    .text.d2 : ALIGN(4)
    {
        KEEP(*(.text.d2))
    } > SLOT_D2

    .text.d3 : ALIGN(4)
    {
        KEEP(*(.text.d3))
    } > SLOT_D3

    .text.d4 : ALIGN(4)
    {
        KEEP(*(.text.d4))
    } > SLOT_D4

    .text.d5 : ALIGN(4)
    {
        KEEP(*(.text.d5))
    } > SLOT_D5

    .text.d6 : ALIGN(4)
    {
        KEEP(*(.text.d6))
    } > SLOT_D6

    .text.d7 : ALIGN(4)
    {
        KEEP(*(.text.d7))
    } > SLOT_D7

    /DISCARD/ :
    {
        *(.ARM.exidx*)
        *(.ARM.attributes*)
        *(.comment*)
    }
}
