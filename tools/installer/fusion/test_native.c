// Exercise the fixed board manifest with synthetic firmware tables.
#include <assert.h>
#include <string.h>
#include "native.h"

static void set32(uint8_t *p, uint32_t n) { memcpy(p,&n,4); }
static void set64(uint8_t *p, uint64_t n) { memcpy(p,&n,8); }
static void seal(uint8_t *p, size_t n, size_t pos) {
    p[pos]=0;
    uint8_t sum=0;
    for(size_t i=0;i<n;i++) sum+=p[i];
    p[pos]=(uint8_t)-sum;
}
int main(void) {
    uint8_t r[36]={0}, x[60]={0}, m[60]={0}, t[72]={0}, a[44+80+24+16]={0};
    Configuration c={{0x8868e871,0xe4f1,0x11d3,{0xbc,0x22,0,0x80,0xc7,0x3c,0x88,0x81}},r};
    Extended sys={.count=1, .tables=&c};
    memcpy(r,"RSD PTR ",8); r[15]=2; set32(r+20,sizeof r); set64(r+24,(uintptr_t)x);
    seal(r,20,8); seal(r,sizeof r,32);
    memcpy(x,"XSDT",4); set32(x+4,sizeof x);
    set64(x+36,(uintptr_t)t); set64(x+44,(uintptr_t)a);
    memcpy(m,"MCFG",4); set32(m+4,sizeof m); set64(m+44,0x40000000);
    m[55]=255; seal(m,sizeof m,9); set64(x+52,(uintptr_t)m);
    seal(x,sizeof x,9);
    memcpy(t,"GTDT",4); set32(t+4,sizeof t); set32(t+64,27); seal(t,sizeof t,9);
    memcpy(a,"APIC",4); set32(a+4,sizeof a);
    uint8_t *cpu=a+44, *d=cpu+80, *redis=d+24;
    cpu[0]=11; cpu[1]=80; cpu[12]=1;
    d[0]=12; d[1]=24; set64(d+8,0x2c010000); d[20]=3;
    redis[0]=14; redis[1]=16; set64(redis+4,0x2c100000); set32(redis+12,0x20000);
    seal(a,sizeof a,9);
    assert(acpi(&sys));
#ifdef FUSION_SESSION
    m[55]=2; seal(m,sizeof m,9); assert(!acpi(&sys));
#ifdef FUSION_E1000E
    m[55]=3; seal(m,sizeof m,9); assert(!acpi(&sys));
    m[55]=4; seal(m,sizeof m,9); assert(acpi(&sys));
#endif
    m[55]=255; set64(m+44,0x80000000); seal(m,sizeof m,9); assert(!acpi(&sys));
    set64(m+44,0x40000000); seal(m,sizeof m,9);
#endif
    for(size_t i=0;i<sizeof a;i++) assert(!madt(a,i));
    cpu[1]=0; assert(!madt(a,sizeof a)); cpu[1]=80;
    cpu[12]=0; assert(!madt(a,sizeof a)); cpu[12]=1;
    d[20]=2; assert(!madt(a,sizeof a)); d[20]=3;
    set64(redis+4,0x2c080000); assert(!madt(a,sizeof a)); set64(redis+4,0x2c100000);
    assert(acpi(&sys));
    a[9]^=1; assert(!acpi(&sys)); a[9]^=1;
    set32(t+64,30); seal(t,sizeof t,9); assert(!acpi(&sys));
    (void)display_ok;
}
