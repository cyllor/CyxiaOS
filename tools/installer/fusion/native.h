// Fixed one-vCPU Fusion 13 board profile. Validate firmware-owned ACPI
// tables and the linear BGRX framebuffer while boot services are available.
#pragma once
#include "../efi.h"
typedef struct { Guid id; const uint8_t *address; } Configuration;
typedef struct { System table; size_t count; const Configuration *tables; } Extended;
static uint32_t u32(const uint8_t *p) {
    return p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}
static uint64_t u64(const uint8_t *p) { return u32(p) | (uint64_t)u32(p+4)<<32; }
static bool checksum(const uint8_t *p, size_t n) {
    uint8_t sum=0;
    while(n--) sum+=*p++;
    return sum==0;
}
static bool madt(const uint8_t *a, size_t n) {
    unsigned cpus=0, dist=0, redist=0;
    for(size_t i=44;i<n;) {
        if(n-i<2 || a[i+1]<2 || a[i+1]>n-i) return false;
        const uint8_t *p=a+i;
        switch(*p) {
        case 11:
            if(p[1]<76 || !(u32(p+12)&1) || u64(p+68)!=0) return false;
            cpus++;
            break;
        case 12:
            if(p[1]<24 || u64(p+8)!=0x2c010000 || p[20]!=3) return false;
            dist++;
            break;
        case 14:
            if(p[1]<16 || u64(p+4)!=0x2c100000 || u32(p+12)!=0x20000) return false;
            redist++;
            break;
        }
        i+=p[1];
    }
    return cpus==1 && dist==1 && redist==1;
}
static bool acpi(const Extended *s) {
    const Guid id={0x8868e871,0xe4f1,0x11d3,{0xbc,0x22,0,0x80,0xc7,0x3c,0x88,0x81}};
    if(s->count>4096 || !s->tables) return false;
    for(size_t i=0;i<s->count;i++){
        const Configuration *c=s->tables+i;
        size_t j=0;
        while(j<16 && ((const uint8_t*)&id)[j]==((const uint8_t*)&c->id)[j]) j++;
        if(j!=16) continue;
        const uint8_t *r=c->address;
        if(!r || u64(r)!=0x2052545020445352ULL || r[15]<2 || u32(r+20)!=36 ||
           !checksum(r,20) || !checksum(r,36)) return false;
        const uint8_t *x=(void*)u64(r+24);
        if(!x || u32(x)!=0x54445358) return false;
        size_t n=u32(x+4);
        if(n<36 || n>4096 || (n-36)%8 || !checksum(x,n)) return false;
        unsigned gic=0,timer=0;
#ifdef FUSION_SESSION
        unsigned ecam=0;
#ifdef FUSION_E1000E
        const unsigned last_bus=4;
#else
        const unsigned last_bus=3;
#endif
#endif
        for(j=36;j<n;j+=8){
            const uint8_t *a=(void*)u64(x+j);
            if(!a) return false;
            uint32_t tag=u32(a), len=u32(a+4);
#ifdef FUSION_SESSION
            if(tag==0x4746434d) {
                if(len!=60 || !checksum(a,len) || u64(a+44)!=0x40000000 ||
                   (u32(a+52)&0xffffff)!=0 || a[55]<last_bus) return false;
                ecam++;
            }
#endif
            if(tag!=0x43495041 && tag!=0x54445447) continue;
            if(len<36 || len>65536 || !checksum(a,len)) return false;
            if(tag==0x43495041) {
                if(!madt(a,len)) return false;
                gic++;
            } else {
                if(len<72 || u32(a+64)!=27) return false;
                timer++;
            }
        }
#ifdef FUSION_SESSION
        if(ecam!=1) return false;
#endif
        return gic==1 && timer==1;
    }
    return false;
}
static bool display_ok(Services *boot) {
    typedef struct { uint32_t version,w,h,format,mask[4],stride; } Info;
    typedef struct { uint32_t count,current; Info *info; size_t bytes; uint64_t fb,size; } Mode;
    typedef struct { void *query,*set,*blt; Mode *mode; } Graphics;
    const Guid id={0x9042a9de,0x23dc,0x4a38,{0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a}};
    Status (*locate)(const Guid*,void*,Graphics**)=boot->protocols[5];
    Graphics *g;
    if(locate(&id,0,&g) || !g || !g->mode) return false;
    Info *i=g->mode->info;
    return i && g->mode->bytes>=sizeof *i && i->w==1024 && i->h==768 && i->stride==1024 &&
           i->format==1 && g->mode->fb==0x70000000 && g->mode->size>=1024*768*4;
}
