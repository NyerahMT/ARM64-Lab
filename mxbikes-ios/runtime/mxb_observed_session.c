#include "mxb_observed_session.h"

int mxb_observed_session_init(mxb_observed_session *s,mxb_observed_memory *mem,
    mxb_startup_imports *startup,const mxb_observed_import_site *sites,size_t count,
    mxb_observed_step step,uint64_t entry,uint64_t stack,uint64_t stop){
    if(!s||s->initialized||!mem||!startup||!step||!entry||!stack||
       (count&&!sites)||count>65536u||(stack&15u)||stack<40||
       !mxb_observed_permitted(mem,entry,1,MXB_MEM_X)||
       !mxb_observed_permitted(mem,stack-40,40,MXB_MEM_R|MXB_MEM_W))
        return 0;
    mxb_observed_session ready={0};
    ready.cpu.ctx=mem;ready.cpu.read=mxb_observed_read;
    ready.cpu.write=mxb_observed_write;ready.cpu.write128=mxb_observed_write128;
    ready.cpu.rip=entry;ready.cpu.r[4]=stack;
    ready.cpu.flags=2;ready.cpu.mxcsr=0x1f80;
    ready.imports=(mxb_observed_imports){mem,startup,sites,count,0,0};
    ready.step=step;ready.stop=stop;ready.initialized=1;ready.status=MXB_RUN_BUDGET;
    *s=ready;return 1;
}
int mxb_observed_session_attach_platform(mxb_observed_session *s,mxb_observed_platform_service service,void *ctx){
    if(!s||!s->initialized||s->terminal||s->instructions||s->services||!service||!ctx||s->imports.platform_service)return 0;
    s->imports.platform_service=service;s->imports.platform_context=ctx;return 1;
}
mxb_observed_result mxb_observed_session_tick(mxb_observed_session *s,uint64_t budget){
    mxb_observed_result result={0,0,s?s->cpu.rip:0,MXB_RUN_INVALID};
    if(!s||!s->initialized||!budget||budget>MXB_SESSION_SLICE_MAX)return result;
    if(s->terminal){result.status=s->status;return result;}
    if(s->instructions>UINT64_MAX-budget||s->services>UINT64_MAX-budget){
        s->terminal=1;s->status=MXB_RUN_INVALID;return result;
    }
    result=mxb_observed_run(&s->cpu,s->step,mxb_observed_import_dispatch,
                            &s->imports,s->stop,budget);
    s->instructions+=result.instructions;s->services+=result.imports;
    s->status=result.status;
    if(result.status!=MXB_RUN_BUDGET)s->terminal=1;
    return result;
}

int mxb_observed_cpu_restore(mxb_observed_cpu *cpu,const mxb_observed_registers *r,
    mxb_observed_memory *mem){
    if(!cpu||!r||!mem||!r->rip||mem->count>MXB_OBSERVED_REGION_CAP||
       (r->known&~UINT64_C(0x8d5))||r->exclusive_guest>1||
       (r->mxcsr&~UINT32_C(0xffff)))return 0;
    mxb_observed_cpu ready={0};
    for(unsigned i=0;i<16;i++){ready.r[i]=r->r[i];ready.xmm[i]=r->xmm[i];}
    ready.rip=r->rip;ready.flags=r->flags;ready.known=r->known;
    ready.gs_base=r->gs_base;ready.mxcsr=r->mxcsr;
    ready.exclusive_guest=r->exclusive_guest;
    ready.ctx=mem;ready.read=mxb_observed_read;ready.write=mxb_observed_write;
    ready.write128=mxb_observed_write128;
    *cpu=ready;return 1;
}
int mxb_observed_session_restore(mxb_observed_session *s,mxb_observed_memory *mem,
    mxb_startup_imports *startup,const mxb_observed_import_site *sites,size_t count,
    mxb_observed_step step,const mxb_observed_registers *regs,uint64_t stop){
    if(!s||s->initialized||!mem||!startup||!step||!regs||
       (count&&!sites)||count>65536u||
       !mxb_observed_permitted(mem,regs->rip,1,MXB_MEM_X)||
       !mxb_observed_permitted(mem,regs->r[4],8,MXB_MEM_R|MXB_MEM_W))return 0;
    mxb_observed_session ready={0};
    if(!mxb_observed_cpu_restore(&ready.cpu,regs,mem))return 0;
    ready.imports=(mxb_observed_imports){mem,startup,sites,count,0,0};
    ready.step=step;ready.stop=stop;ready.initialized=1;
    ready.status=MXB_RUN_BUDGET;*s=ready;return 1;
}
