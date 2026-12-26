// Offline developer desktop. Read only from the EFI system partition that
// supplied this loader. Provision a distinct host-generated record per boot.
#pragma once
#include "file.h"
typedef struct {
    uint16_t year;
    uint8_t month, day, hour, minute, second, pad;
    uint32_t ns;
    int16_t zone;
    uint8_t daylight, reserved;
} BootTime;
typedef struct {uint64_t header[3]; Status (*time)(BootTime *,void *);} BootRuntime;
static bool clock_header(System *sys,uint64_t base) {
    BootTime t;
    if (((BootRuntime *)sys->runtime)->time(&t,NULL) || t.year<1970 || t.year>9999 ||
        t.month<1 || t.month>12 || t.day<1 || t.day>31 || t.hour>23 ||
        t.minute>59 || t.second>59) return false;
    uint64_t *header=(void*)(base+0xe000);
    int y=t.year-(t.month<=2), m=t.month+(t.month>2?-3:9);
    int days=365*y+y/4-y/100+y/400+(153*m+2)/5+t.day-719469;
    header[0]=(uint64_t)days*86400+t.hour*3600+t.minute*60+t.second;
    if (t.zone>=-1440 && t.zone<=1440) header[0]+=t.zone*60;
    __asm__ volatile("mrs %0,cntvct_el0":"=r"(header[1]));
    return true;
}
static bool read_bytes(File *file,void *dst,size_t len) {
    while(len) {
        size_t n=len>1048576?1048576:len,actual=n;
        if(file->read(file,&actual,dst)||actual!=n)return false;
        dst=(uint8_t*)dst+n;
        len-=n;
    }
    return true;
}
static bool load_file(File *root,const Char *name,uint64_t dest,size_t len) {
    File *file;
    if(root->open(root,&file,name,1,0))return false;
    uint8_t extra;
    size_t n=1;
    bool ok=read_bytes(file,(void*)dest,len)&&!file->read(file,&n,&extra)&&!n;
    return !file->close(file)&&ok;
}
static bool provision(File *root,uint64_t base) {
    File *file;
    if(root->open(root,&file,L"BOOTRNG.BIN",3,0))return false;
    uint64_t pos;
    size_t n=sizeof pos;
    bool ok=read_bytes(file,&pos,n)&&pos<RNG_BOOTS;
    if(ok) {
        uint64_t where=4096+(pos++<<21);
        ok=!file->seek(file,0)&&!file->write(file,&n,&pos)&&n==sizeof pos&&
            !file->flush(file)&&!file->seek(file,where)&&
            read_bytes(file,(void*)(base+65536),0x1f0000)&&
            read_bytes(file,(void*)(base+0x41ff0000),65536);
    }
    return !file->close(file)&&ok;
}
static bool cosmic_load(void *image,System *sys,uint64_t base) {
    void *loaded,*vol;
    File *root;
    if(sys->boot->protocol(image,&loaded_guid,&loaded)||
       sys->boot->protocol(((Loaded*)loaded)->device,&fs_guid,&vol)||
       ((Volume*)vol)->open(vol,&root))return false;
    SAY("CyxiaOS: loading ARM64 kernel and COSMIC...\r\n");
    uint32_t crc;
    if(!load_file(root,L"KERNEL.BIN",base+0x200000,KERNEL_BYTES)||
       sys->boot->crc32((void*)(base+0x200000),KERNEL_BYTES,&crc)||crc!=KERNEL_CRC)
        return false;
    _Static_assert(BROWSER_BYTES <= 0x3e000000, "browser exceeds guest memory");
#ifdef FUSION_CHROMIUM_INTERNET
    SAY("CyxiaOS: Chromium 158 Internet trial - no browser sandbox. Do not sign in.\r\n");
#else
    SAY("CyxiaOS: loading full offline Chromium 158...\r\n");
#endif
    if(!load_file(root,L"BROWSER.V5",base+0x42000000,BROWSER_BYTES))return false;
    SAY("CyxiaOS: preparing COSMIC session...\r\n");
    if(!provision(root,base)||root->close(root)||!clock_header(sys,base))return false;
    return true;
}
