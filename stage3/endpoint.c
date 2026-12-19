/* In-memory simulator endpoint. A trusted, serialized test fixture owns ctx and
 * the 91-byte buffer; transaction identity is NOT part of the legacy report. */
typedef unsigned U;
typedef unsigned char B;
typedef int (*Core)(void *,void *,U,U);
typedef struct {
    void *state,*port;
    Core core;
    const B *fields;
    U epoch,last,request;
    int result;
} Context;

__attribute__((used,noinline))
int overlay(Context *c, B *frame) {
    B *p=frame+12;
    U epoch=((U*)frame)[0], seq=((U*)frame)[1], pid=((U*)frame)[2];
    if(!epoch || epoch!=c->epoch || !seq || pid!=MODEL) return -20;
    if(p[0]|p[1]|p[3]|p[4]|p[5]|p[90]) return -21;
    if(p[2]!=31 || p[6]!=4 || p[7]!=11 || p[8]!=134) return -21;
    B x=0;
    for(U j=6;j<=12;j++) x^=p[j];
    if(x!=p[89]) return -21;
    for(U j=13;j<=88;j++) if(p[j]) return -21;
    U op=p[9], value=p[12], key=0;
    if(!op || op>5 || (op!=1 && value)) return -22;
    if(op<=2){
        for(;key<FIELDS;key++)
            if(c->fields[key*2]==p[10] && c->fields[key*2+1]==p[11]) break;
        if(key==FIELDS) return -22;
    }else if(p[10]|p[11]) return -22;
    U request=op<<16 | key<<8 | value;
    int rc;
    if(seq==c->last){
        if(c->request!=request) return -23;
        rc=c->result;
    }else{
        if(seq!=c->last+1) return -23;
        /* Cold init is fixture-only. Runtime CLEAR cannot erase a damaged state. */
        rc=op==3 ? c->core(c->state,c->port,4,0) : 0;
        if(rc>=0) rc=c->core(c->state,c->port,op,key<<8|value);
        c->result=rc;
        c->request=request;
        c->last=seq;
    }
    p[1]=rc<0?3:2;
    p[9]=rc<0?(rc==-3?0xbb:0xbd):0xaa;
    if(op==4 && rc>=0){
        p[10]=(B)(rc>>16); p[11]=(B)(rc>>8);
    }
    if(op!=1 || rc<0) p[12]=rc<0?(B)-rc:(B)rc;
    x=0;
    for(U j=6;j<=12;j++) x^=p[j];
    p[89]=x;
    return 0;
}
