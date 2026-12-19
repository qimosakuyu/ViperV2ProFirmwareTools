/* Simulator-only, serialized caller ABI. No device address or packet parser.
 * All keys and function pointers come from the trusted test fixture, NOT requests.
 * proof() is an independent test instrument, not an assumption about hardware.
 */
typedef unsigned char byte;
typedef unsigned U;
typedef struct { U active; byte value[FIELDS]; U crc; U pending; } State;
typedef struct Port {
    void (*route)(U,U);
    void (*write)(U,U);
    U (*read)(U);
    int (*proof)(U page, U reg, U value);
    const byte *keys;
    int (*transfer)(struct Port *, U, U);
} Port;
enum { MODE, SET, GET, CLEAR, QUERY, REPLAY, WAKE };
enum { BAD=-1, INVALID=-2, BUSY=-3, PAGE=-4, WRITE=-5, READ=-6, RESTORE=-7, MISMATCH=-8, BLOCKED=-9 };
/* Each valid status word repeats its byte so a single-bit upset cannot
 * convert a pending or unknown state to a verified state. */
enum { SYNC=0, RETRY=0x01010101, UNKNOWN=0x02020202, FORGOTTEN=0x03030303 };
#ifdef BUS_PART
__attribute__((used,noinline)) int overlay(Port *io, U i, U target) {
    if(i>=FIELDS || target>256) return BAD;
    U page=io->keys[2*i], reg=io->keys[2*i+1];
    int rc=0;
    U seen=0;
    io->write(127,page);
    if(!io->proof(page,127,page)) rc=PAGE;
    if(!rc && target!=256){
        io->write(reg,target);
        if(!io->proof(page,reg,target)) rc=WRITE;
    }
    if(!rc){
        seen=io->read(reg);
        if(seen>255 || !io->proof(page,reg,256+seen)) rc=READ;
        else if(target!=256 && seen!=target) rc=MISMATCH;
    }
    io->write(127,0);
    if(!io->proof(0,127,0)) return RESTORE;
    return rc ? rc : (int)seen;
}
#else
static __attribute__((noinline)) U stamp(State *s) {
    U h=0x53543200u+FIELDS;
    const byte *p=(const byte *)s;
    for(U i=0;i<4+FIELDS;i++){
        h^=p[i];
        for(U j=0;j<8;j++) h=(h>>1)^((0u-(h&1u))&0xedb88320u);
    }
    return h;
}
__attribute__((used,noinline)) int overlay(State *s, Port *io, U op, U arg) {
    U k=arg>>8, val=arg&255;
    if(op>WAKE) return BAD;
    if((op==SET || op==GET) && k>=FIELDS) return BAD;
    if(op==CLEAR){
        if(s->pending==UNKNOWN) return BLOCKED;
        s->active=0;
        for(U i=0;i<FIELDS;i++) s->value[i]=0;
        s->pending=FORGOTTEN;
    }else{
        if(s->active>>FIELDS || s->crc!=stamp(s) || s->pending>FORGOTTEN ||
           s->pending!=(s->pending&3)*RETRY) return INVALID;
        if(op==QUERY) return (int)(s->active | ((s->pending&3)<<16));
        if(s->pending==UNKNOWN) return BLOCKED;
        if((op==MODE || op==WAKE || op==REPLAY) && s->active) s->pending=RETRY;
        if(!io->proof(0,256,0)) return BUSY;
        if(op==MODE){
            io->route(arg>>16,arg&65535);
            if(!io->proof(0,257,0)){s->pending=UNKNOWN;return BLOCKED;}
        }
        U single=op==GET || op==SET;
        U todo=single?(1u<<k):s->active;
        for(U i=0;todo;i++,todo>>=1){
            if(!(todo&1)) continue;
            U target=single?val:s->value[i];
            int rc=io->transfer(io,i,op==GET?256:target);
            if(rc<0){
                if(rc==RESTORE || (op==SET && !(s->active&(1u<<k)))) s->pending=UNKNOWN;
                else if(op!=GET) s->pending=RETRY;
                return rc;
            }
            if(op==GET) return rc;
        }
        if(!single){if(s->active) s->pending=SYNC;return 0;}
        if(!s->active) s->pending=SYNC;
        s->active|=1u<<k;
        s->value[k]=(byte)val;
    }
    s->crc=stamp(s);
    return 0;
}
#endif
