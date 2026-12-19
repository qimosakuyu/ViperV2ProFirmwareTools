/* Only loaded into a simulator-only executable page. No firmware patch or HID.
 * observe() checks the number of fresh controller completions, not sensor truth.
 * A missing completion forbids any subsequent transfer, even a page restore.
 */
typedef unsigned U;
typedef unsigned char B;
typedef struct {
    void (*route)(U,U);
    void (*wr)(U,U);
    U (*rd)(U);
    int (*observe)(U,U,U);
    const B *keys;
    void *transfer;
    const B *rows;
    U count;
} Port;
enum { UNKNOWN=-10, DEFAULT=-11, WRONG_PAGE=-12, BAD_READ=-13, INCOMPLETE=-14 };
static int match(Port *,const B *,U);
static int write_ok(Port *,U,U);
__attribute__((used,noinline))
int overlay(Port *p,U i,U target) {
    if(i>=p->count || target>256) return UNKNOWN;
    const B *row=p->rows+i*16;
    U page=p->keys[2*i],reg=p->keys[2*i+1];
    if(!row[0] || row[0]>4 || row[1]!=page || row[2]!=reg) return UNKNOWN;
    int rc=match(p,row,0);
    if(rc<0) return rc;
    if(!write_ok(p,127,page)) return INCOMPLETE;
    rc=match(p,row,1);
    if(rc==INCOMPLETE) return rc;
    if(rc==0){
        U actual=p->rd(reg);
        if(!p->observe(0,258,1)) return INCOMPLETE;
        rc=match(p,row,1);
        if(rc==INCOMPLETE) return rc;
        /* Matching state needs an active overlay, not another write. */
        if(!rc && target<256 && actual!=target){
            if(!write_ok(p,reg,target)) return INCOMPLETE;
            actual=p->rd(reg);
            if(!p->observe(0,258,1)) return INCOMPLETE;
            rc=match(p,row,1);
            if(rc==INCOMPLETE) return rc;
        }
        if(!rc) rc=(actual>255 || (target<256 && actual!=target)) ? BAD_READ : (int)actual;
    }
    if(!write_ok(p,127,0)) return INCOMPLETE;
    int end=match(p,row,0);
    return end<0 ? end : rc;
}
static __attribute__((noinline)) int match(Port *p,const B *row,U on) {
    U n=row[0];
    for(U j=0;j<n;j++){
        const B *q=row+4+j*3;
        if(q[0]>=127 || q[0]==row[2] || q[1]==q[2]) return UNKNOWN;
        U v=p->rd(q[0]);
        if(!p->observe(0,258,1)) return INCOMPLETE;
        if(v!=q[1+on]) return on ? WRONG_PAGE : DEFAULT;
    }
    return 0;
}
static __attribute__((noinline)) int write_ok(Port *p,U r,U v){
    p->wr(r,v);
    return p->observe(0,258,0);
}
