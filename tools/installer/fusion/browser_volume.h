// Included only in the opt-in 1 GiB Fusion installer. Read BROWSER.V5;1
// from the ISO9660 root, never from a user filesystem or a network device.
#pragma once
#include "install_script.h"
enum { CD_SECTOR=2048, BATCH=1024*1024, APP_LBA=65536 };
_Static_assert(BROWSER_BYTES % CD_SECTOR == 0 &&
               APP_LBA + BROWSER_BYTES/SECTOR <= DISK_SECTORS, "browser partition");
extern const uint32_t browser_crc[(BROWSER_BYTES+BATCH-1)/BATCH];
static _Alignas(4096) uint8_t batch[BATCH];

typedef struct {
    Block *cd;
    uint32_t id, start;
    Script plan;
} BrowserSource;

static uint32_t little32(const uint8_t *p) {
    return p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}

static bool cd_read(BrowserSource src, uint64_t sector, size_t n, void *out) {
    Media *m = src.cd->media;
    return m && m->id == src.id && m->present && m->block_size == CD_SECTOR &&
           sector <= m->last && n/CD_SECTOR-1 <= m->last-sector &&
           !src.cd->read(src.cd, src.id, sector, n, out);
}

static bool browser_source(Services *boot, BrowserSource *src) {
    void *handles[32], *p;
    size_t bytes = sizeof(handles);
    if (boot->locate(2, &block_guid, NULL, &bytes, handles)) return false;
    src->cd = NULL;
    for (unsigned i=0; i<bytes/sizeof(void *); i++) {
        if (boot->protocol(handles[i], &block_guid, &p)) continue;
        Block *dev = p;
        Media *m = dev->media;
        if (!m || m->partition || !m->present || !m->readonly ||
            m->block_size!=CD_SECTOR || m->align>4096 || (m->align & (m->align-1))) continue;
        if (src->cd) return false;
        src->cd = dev;
        src->id = m->id;
    }
    if (!src->cd || !cd_read(*src, 16, CD_SECTOR, buffer)) return false;
    static const char pvd[] = "\1CD001\1";
    for (size_t i=0; i<sizeof(pvd)-1; i++) if (buffer[i]!=pvd[i]) return false;
    uint32_t root = little32(buffer+158);
    if (little32(buffer+166)!=CD_SECTOR || !cd_read(*src,root,CD_SECTOR,buffer))
        return false;
    uint32_t script=0, length=0;
    src->start=0;
    for (size_t i=0; i<CD_SECTOR && buffer[i]; i+=buffer[i]) {
        const uint8_t *r = buffer+i;
        if (r[0]<34 || r[0]>CD_SECTOR-i || r[32]>r[0]-33) return false;
        if (r[25] || r[1] || r[26] || r[27]) continue;
        uint32_t lba=little32(r+2), bytes=little32(r+10);
        if (command_is(r+33,r[32],"BROWSER.V5;1")) {
            if (src->start || bytes!=BROWSER_BYTES || lba<=root ||
                (uint64_t)lba+BROWSER_BYTES/CD_SECTOR-1>src->cd->media->last) return false;
            src->start=lba;
        } else if (command_is(r+33,r[32],"INSTALL.CYX;1")) {
            if (script || lba<=root || !bytes || bytes>CD_SECTOR) return false;
            script=lba;
            length=bytes;
        }
    }
    return src->start && script &&
           (script<src->start || script-src->start>=BROWSER_BYTES/CD_SECTOR) &&
           cd_read(*src,script,CD_SECTOR,buffer) && parse_script(buffer,length,&src->plan);
}

static bool checked_chunk(Services *boot, BrowserSource src, size_t pos, size_t n) {
    uint32_t sum;
    return cd_read(src,src.start+pos/CD_SECTOR,n,batch) &&
           !boot->crc32(batch,n,&sum) && sum==browser_crc[pos/BATCH];
}

// The script's check step must finish before any target write, including
// the EFI files. The copy step checks the source again in case media changed.
static bool browser_check(Services *boot, BrowserSource src) {
    for (size_t pos=0; pos<BROWSER_BYTES; pos+=BATCH) {
        size_t n=BROWSER_BYTES-pos<BATCH ? BROWSER_BYTES-pos : BATCH;
        if (!checked_chunk(boot,src,pos,n)) return false;
        setup_progress(CHECK_BROWSER,(pos+n)*15/BROWSER_BYTES);
    }
    return true;
}

// The build checks the pinned V5 root, file digests and every page. The
// checksums below detect transfer errors. Publish the MBR only after readback.
static bool browser_copy(Services *boot, BrowserSource src, Block *disk, uint32_t id, unsigned base) {
    for (unsigned pass=0; pass<2; pass++) {
        for (size_t pos=0; pos<BROWSER_BYTES; pos+=BATCH) {
            size_t n = BROWSER_BYTES-pos < BATCH ? BROWSER_BYTES-pos : BATCH;
            uint32_t sum;
            if (!eligible(disk,id)) return false;
            size_t lba = APP_LBA+pos/SECTOR;
            if (!pass) {
                if (!checked_chunk(boot,src,pos,n)) return false;
            } else if (disk->read(disk,id,lba,n,batch) || boot->crc32(batch,n,&sum) ||
                       sum!=browser_crc[pos/BATCH]) return false;
            if (!pass && disk->write(disk,id,lba,n,batch)) return false;
            setup_progress(pass?VERIFY_BROWSER:COPY_BROWSER,
                           base+40*pass+(pos+n)*40/BROWSER_BYTES);
        }
        if (!pass && disk->flush(disk)) return false;
    }
    return true;
}
