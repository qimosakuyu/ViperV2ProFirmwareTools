/* Viper V2 Pro (v2.01.01_r1 Dev2) 0B:86 dispatcher shim for 0x26100..0x261FF (256 B cave).
 * Stock buffer layout at PKT_BUF (0x20003594):
 *   [0]=status, [1]=txid, [2..87]=payload (len at [5], cls at [6], cmd at [7], args at [8..]), [88]=xor(2..87).
 * Offline Unicorn simulation only. No hardware/flashing claims.
 */
#include <stdint.h>

#define PKT_BUF       ((volatile uint8_t *)0x20003594u)
#define SPI_BUSY      (*(volatile uint8_t *)0x20003316u)
#define SAFE_RAM_BASE ((volatile uint32_t *)0x2001F000u)
#define SAFE_MAGIC    0x56323836u /* "V286" */

typedef uint32_t (*spi_read_fn)(uint32_t reg);
typedef void (*spi_write_fn)(uint32_t reg, uint32_t val);
typedef void (*stock_0b_fn)(void);

#define STOCK_0B_HANDLER ((stock_0b_fn)0x00037059u)
#define STOCK_SPI_READ   ((spi_read_fn)0x0003935Du)
#define STOCK_SPI_WRITE  ((spi_write_fn)0x000393C5u)

void overlay(void) {
    volatile uint8_t *p = PKT_BUF;
    if (p[6] != 0x0Bu || p[7] != 0x86u) {
        STOCK_0B_HANDLER();
        return;
    }

    uint8_t len  = p[5];
    uint8_t op   = p[8];
    uint8_t bank = p[9];
    uint8_t reg  = p[10];
    uint8_t val  = p[11];

    if (len != 4u || bank > 0x18u || reg >= 0x7Fu) {
        p[0] = 5u;
        return;
    }
    if (op == 2u && val != 0u) {
        p[0] = 5u;
        return;
    }
    if (op != 1u && op != 2u) {
        p[0] = 5u;
        return;
    }

    if (SPI_BUSY != 0u) {
        p[0] = 3u;
        p[8] = 0xBBu;
        return;
    }

    if (bank != 0u) {
        STOCK_SPI_WRITE(0x7Fu, bank);
    }

    uint8_t rb;
    if (op == 1u) {
        STOCK_SPI_WRITE(reg, val);
        rb = (uint8_t)STOCK_SPI_READ(reg);
        volatile uint32_t *slot = SAFE_RAM_BASE;
        if (slot[0] != SAFE_MAGIC) {
            slot[0] = SAFE_MAGIC;
            slot[1] = 0u;
        }
        slot[1] += 1u;
        slot[2] = ((uint32_t)bank << 16) | ((uint32_t)reg << 8) | (uint32_t)rb;
    } else {
        rb = (uint8_t)STOCK_SPI_READ(reg);
    }

    if (bank != 0u) {
        STOCK_SPI_WRITE(0x7Fu, 0u);
    }

    p[8]  = 0xAAu;
    p[9]  = bank;
    p[10] = reg;
    p[11] = rb;
}
