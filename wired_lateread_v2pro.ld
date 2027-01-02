/* Tail-Flash XIP linker script for Viper V2 Pro (00A6/00A5, v2.01.01_r1)
 * Wired USB 1 kHz SOF Adaptive Late-Read Engine.
 *
 * Verified Flash Map (nRF52840):
 *   0x00026000..0x0003AFDC (85,980 B) : Stock + FrameSync Dev2 XIP image (untouched)
 *   0x0003B000..0x0007EFFF (272 KB)   : Verified blank Flash safe zone (68 x 4 KB pages)
 *   0x0007F000..0x0007FFFF            : Razer NVM / settings (FORBIDDEN)
 *   0x000FF000..0x000FFFFF            : Bootloader settings (FORBIDDEN)
 */
MEMORY
{
    TAIL_FLASH (rx) : ORIGIN = 0x0003B000, LENGTH = 8192
}

SECTIONS
{
    .text.wl_tail : ALIGN(4)
    {
        KEEP(*(.text.wl.entry))
        KEEP(*(.text.wlcmd.entry))
        KEEP(*(.text.wl))
        KEEP(*(.text.wlcmd))
        *(.text*)
        *(.rodata*)
    } > TAIL_FLASH

    /DISCARD/ :
    {
        *(.ARM.exidx*)
        *(.ARM.attributes*)
        *(.comment*)
    }
}
