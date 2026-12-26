// In-memory I/O tests for the optional V5 partition. No device is opened.
#include <assert.h>
#include <string.h>
#include "../efi.h"
enum { SECTOR=512, BROWSER_BYTES=1048576+2048, DISK_SECTORS=2097152 };
typedef struct {
    unsigned id, block_size, align;
    bool present, readonly, partition;
    uint64_t last;
} Media;
typedef struct Block {
    Media *media;
    Status (*read)(struct Block *, uint32_t, uint64_t, size_t, void *);
    Status (*write)(struct Block *, uint32_t, uint64_t, size_t, const void *);
    Status (*flush)(struct Block *);
} Block;
static uint8_t buffer[65536];
static const Guid block_guid={0};
enum { COPY_BROWSER, VERIFY_BROWSER, CHECK_BROWSER };
static unsigned writes, flushes, verified;
static bool corrupt_read, fail_flush, corrupt_source;
static void setup_progress(unsigned phase,unsigned percent) {
    if (phase==VERIFY_BROWSER) verified=percent;
}
static bool eligible(Block *disk, uint32_t id) { return disk->media->id==id; }
#include "browser_volume.h"

const uint32_t browser_crc[]={1,2};
static Status checksum(const void *data, size_t size, uint32_t *sum) {
    *sum=((const uint8_t *)data)[size-1];
    return 0;
}
static Status read_block(Block *b, uint32_t id, uint64_t lba, size_t n, void *data) {
    assert(id==b->media->id);
    bool optical=b->media->readonly;
    uint64_t pos=optical?(lba-32)*2048:(lba-APP_LBA)*512;
    if (!optical) assert(flushes && writes==2);
    assert(pos==0 || pos==BATCH);
    assert(n==(pos?2048:BATCH));
    memset(data,(optical?corrupt_source:corrupt_read)?0:(pos?2:1),n);
    return 0;
}
static Status write_block(Block *b,uint32_t id,uint64_t lba,size_t n,const void *data) {
    assert(b->media->id==id && !b->media->readonly);
    assert(lba==APP_LBA+writes*2048 && n==(writes?2048:BATCH));
    assert(*(const uint8_t *)data==writes+1);
    writes++;
    return 0;
}
static Status flush(Block *b) {
    assert(!b->media->readonly);
    flushes++;
    return fail_flush;
}
static Status no_devices(uint32_t mode,const Guid *guid,void *unused,size_t *len,void **handles) {
    (void)unused;(void)len;(void)handles;
    assert(mode==2 && guid==&block_guid);
    return EFI_ERROR(1);
}
int main(void) {
    Services boot={.crc32=checksum,.locate=no_devices};
    Media cd={.id=2,.block_size=2048,.present=true,.readonly=true,.last=1023};
    Media nvme={.id=5,.block_size=512,.present=true,.last=DISK_SECTORS-1};
    Block src={.media=&cd,.read=read_block};
    Block dest={&nvme,read_block,write_block,flush};
    BrowserSource s={.cd=&src,.id=2,.start=32};
    assert(!browser_source(&boot,&s));
    assert(!browser_copy(&boot,s,&dest,1,17) && !writes);
    assert(browser_check(&boot,s) && !writes);
    corrupt_source=true;
    assert(!browser_check(&boot,s) && !writes);
    assert(!browser_copy(&boot,s,&dest,5,17) && !writes);
    corrupt_source=false;
    fail_flush=true;
    assert(!browser_copy(&boot,s,&dest,5,17) && writes==2 && !verified);
    writes=flushes=0;
    fail_flush=false;
    corrupt_read=true;
    assert(!browser_copy(&boot,s,&dest,5,17) && writes==2 && !verified);
    writes=flushes=0;
    corrupt_read=false;
    assert(browser_copy(&boot,s,&dest,5,17) && verified==97 && writes==2);
}
