/* Freestanding Thumb, offline ABI only. No packet parser, fixed SRAM, or device I/O.
 * A serialized caller owns the context, exclusion and bus adapter. The adapter
 * selects the page, restores page 0 and returns a confirmed readback or <0.
 * Context is zeroed on cold start. This does not imply retention across sleep.
 */
#ifndef FIELDS
#error Select the image-specific field count
#endif
typedef unsigned char u8;
typedef struct { unsigned active; u8 value[FIELDS]; } State;
typedef int (*Bus)(unsigned field, int value); /* -1: read */

__attribute__((used,noinline))
int overlay(State *s, Bus bus, unsigned op, unsigned request) {
    unsigned key = request >> 8, val = request & 255;
    unsigned valid = (1u << FIELDS) - 1;
    if (op == 3) {
        s->active = 0;                 /* forget only; not a hardware restore */
        return 0;
    }
    if (s->active & ~valid) return -4;  /* reject unknown bits */
    if (op == 4) return (int)s->active;
    if (op == 5) {
        for (unsigned i=0; i<FIELDS; i++)
            if ((s->active >> i) & 1)
                if (bus(i,s->value[i]) != s->value[i])
                    return -16-(int)i; /* first failed field; prior writes may stand */
        return 0;
    }
    if (key >= FIELDS) return -1;
    if (op == 2) return bus(key,-1);
    if (op != 1) return -1;
    int actual = bus(key,(int)val);
    if (actual < 0) return -2;
    if ((unsigned)actual != val) return -3;
    s->value[key] = (u8)val;
    s->active |= 1u << key;
    return 0;
}
