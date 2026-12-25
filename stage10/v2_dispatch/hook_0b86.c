/* Viper V2 Pro (v2.01.01_r1 Dev2) 0B:86 persistent dispatcher for compacted M0 cave 0x2D7D8 (490 B).
 * Mirrors Viper V3 Pro v1.16.00 r4 protocol:
 *   op=1 WRITE: SPI write + readback + auto-upsert into 16-slot double-magic RAM table (0xEE if full, 0xDD if rb!=val)
 *   op=2 READ:  SPI read (never persisted)
 *   op=3 CLEAR: clear persistent RAM override table
 *   op=4 QUERY: return persistent override count in p[11]
 *   op=0x1F:    auth fingerprint (p[5] >= 17)
 *   SPI_BUSY != 0 -> status=3, p[8]=0xBB (0 SPI transfers)
 * Offline Unicorn simulation only. No hardware/flashing claims.
 */
#include <stdint.h>

#define PKT_BUF          ((volatile uint8_t *)0x20003594u)
#define SPI_BUSY         (*(volatile uint8_t *)0x20003316u)
#define PERSIST_RAM_BASE ((volatile uint32_t *)0x2001F000u)
#define PERSIST_MAGIC1   0x56323136u /* "V216" */
#define PERSIST_MAX      16u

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

    uint8_t op = p[8];
    if (op == 0x1Fu && p[5] >= 17u) {
        const uint8_t *t;
        __asm__ volatile(".align 2\n\tmov %0, pc\n\t.short 0xE007\n\t.byte 0x09,0x03,0x5B,0x68,0x2B,0x33,0x37,0x35,0x29,0x3B,0x31,0x2F,0x23,0x2F,0xDC,0x6D" : "=l"(t));
        p[8] = 0xAAu;
        for (uint32_t i = 0u; i < 16u; ++i) p[9u + i] = (uint8_t)(t[i] ^ 0x5Au);
        return;
    }

    uint8_t bank = p[9], reg = p[10], val = p[11], err = 0xBBu;
    if (p[5] != 4u || (uint8_t)(op - 1u) > 3u) goto bad;

    volatile uint32_t *ram = PERSIST_RAM_BASE;
    uint32_t m1 = PERSIST_MAGIC1;
    uint32_t cnt = (ram[0] == m1 && ram[1] == ~m1 && ram[2] <= PERSIST_MAX) ? ram[2] : 0u;

    if (op >= 3u) {
        if (op == 3u) {
            ram[2] = 0u;
            __asm__ volatile("" ::: "memory");
            ram[0] = m1;
            ram[1] = ~m1;
            cnt = 0u;
        }
        bank = 0u; reg = 0u; val = (uint8_t)cnt;
        goto ok;
    }

    if (bank > 0x18u || reg >= 0x7Fu || (op == 2u && val != 0u)) goto bad;
    if (SPI_BUSY) goto fail3;

    uint32_t slot = cnt;
    uint32_t key = ((uint32_t)bank << 16) | ((uint32_t)reg << 8);
    if (op == 1u) {
        for (uint32_t i = 0u; i < cnt; i++) {
            if ((ram[3u + i] & 0xFFFF00u) == key) { slot = i; break; }
        }
        if (slot >= PERSIST_MAX) { err = 0xEEu; goto fail3; }
    }

    if (bank) STOCK_SPI_WRITE(0x7Fu, bank);
    if (op == 1u) STOCK_SPI_WRITE(reg, val);
    uint8_t rb = (uint8_t)STOCK_SPI_READ(reg);
    if (bank) STOCK_SPI_WRITE(0x7Fu, 0u);

    if (op == 1u) {
        if (rb != val) { err = 0xDDu; goto fail3; }
        ram[3u + slot] = key | (uint32_t)val;
        if (slot == cnt) ram[2] = cnt + 1u;
        __asm__ volatile("" ::: "memory");
        ram[0] = m1;
        ram[1] = ~m1;
    }
    val = rb;
ok:
    p[8] = 0xAAu; p[9] = bank; p[10] = reg; p[11] = val;
    return;
fail3:
    p[0] = 3u; p[8] = err;
    return;
bad:
    p[0] = 5u;
}
