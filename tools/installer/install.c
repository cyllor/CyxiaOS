// Boot services only. Target selection is specific to each virtual board.
// No shell command, OS driver or host-side copier has a raw install capability.
#include "efi.h"

typedef struct {
    uint32_t id;
    uint8_t removable, present, partition, readonly, caching;
    uint32_t block_size, align;
    uint64_t last;
} Media;
typedef struct Block {
    uint64_t revision;
    Media *media;
    void *reset;
    Status (*read)(struct Block *, uint32_t, uint64_t, size_t, void *);
    Status (*write)(struct Block *, uint32_t, uint64_t, size_t, const void *);
    Status (*flush)(struct Block *);
} Block;
typedef struct {
    uint32_t revision;
    void *parent, *system, *device;
} LoadedImage;
typedef struct Pci {
    void *poll[2], *mem[2], *io[2];
    Status (*config_read)(struct Pci *, uint32_t, uint32_t, size_t, void *);
} Pci;

static const Guid block_guid = {0x964e5b21,0x6459,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static const Guid path_guid = {0x09576e91,0x6d3f,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static const Guid image_guid = {0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
#ifndef FUSION
static const Guid pci_guid = {0x4cf5b200,0x68b8,0x4ca5,{0x9e,0xec,0xb2,0x3e,0x3f,0x50,0x02,0x9a}};

#endif

enum { SECTOR = 512, CHUNK = 128 };
_Static_assert(sizeof(payload) % SECTOR == 0 && sizeof(payload) <= DISK_SECTORS * SECTOR,
               "invalid system image");
static _Alignas(4096) uint8_t buffer[CHUNK * SECTOR];

#ifdef FUSION
#include "fusion/setup.h"
// Only an optical boot on a VM with one dedicated NVMe namespace of the exact build size.
// Firmware owns these protocol paths. Bound traversal and reject multi-instance paths.
static bool has_node(Services *boot, void *handle, uint8_t type, uint8_t subtype) {
    void *path;
    if (boot->protocol(handle, &path_guid, &path)) return false;
    const uint8_t *p = path;
    bool seen = false;
    for (size_t n = 0; n < 32; ++n) {
        unsigned len = p[2] | ((unsigned)p[3] << 8);
        if (len < 4 || len > 1024) return false;
        if (p[0] == 127) return seen && p[1] == 255;
        if (p[0] == type && p[1] == subtype) seen = true;
        p += len;
    }
    return false;
}

static Block *target(Services *boot, void *image) {
    void *handles[32], *interface;
    size_t bytes = sizeof(handles);
    if (boot->protocol(image, &image_guid, &interface)) return NULL;
    void *source = ((LoadedImage *)interface)->device;
    if (!has_node(boot, source, 4, 2) ||
        boot->locate(2, &block_guid, NULL, &bytes, handles)) return NULL;
    Block *found = NULL;
    for (size_t i = 0; i < bytes / sizeof(void *); ++i) {
        if (handles[i] == source || !has_node(boot, handles[i], 3, 23)) continue;
        if (boot->protocol(handles[i], &block_guid, &interface)) return NULL;
        Block *disk = interface;
        if (!disk->media || disk->media->partition) continue;
        if (found || disk->media->last != DISK_SECTORS - 1) return NULL;
        found = disk;
    }
    return found;
}
#else
static bool at_slot(Services *boot, void *handle, uint8_t slot) {
    // ACPI root (12), PCI function 0 (6), then HD for source or end for target.
    void *path;
    if (boot->protocol(handle, &path_guid, &path)) return false;
    const uint8_t *p = path;
    return p[0] == 2 && p[1] == 1 && p[2] == 12 && !p[3] &&
           p[12] == 1 && p[13] == 1 && p[14] == 6 && !p[15] &&
           !p[16] && p[17] == slot &&
           (slot == 1 ? p[18] == 4 && p[19] == 1 : p[18] == 127 && p[19] == 255);
}

static Block *target(Services *boot, void *image) {
    void *handles[32], *interface;
    size_t bytes = sizeof(handles);
    if (boot->protocol(image, &image_guid, &interface) ||
        !at_slot(boot, ((LoadedImage *)interface)->device, 1) ||
        boot->locate(2, &block_guid, NULL, &bytes, handles)) return NULL;
    Block *found = NULL;
    for (size_t i = 0; i < bytes / sizeof(void *); ++i) {
        if (!at_slot(boot, handles[i], 2)) continue;
        if (found || boot->protocol(handles[i], &pci_guid, &interface)) return NULL;
        Pci *pci = interface;
        uint32_t device;
        if (pci->config_read(pci, 2, 0, 1, &device) ||
            (device != 0x10011af4 && device != 0x10421af4) ||
            boot->protocol(handles[i], &block_guid, &interface)) return NULL;
        found = interface;
    }
    return found;
}

#endif

static bool eligible(Block *disk, uint32_t id) {
    const Media *m = disk->media;
    return m && m->id == id && m->present && !m->partition && !m->readonly &&
           !m->removable && m->block_size == SECTOR && m->last >= DISK_SECTORS - 1 &&
           m->last < 2097152 && m->align <= 4096 && !(m->align & (m->align - 1));
}

static bool blank(Block *disk, uint32_t id, uint64_t blocks) {
    for (uint64_t lba = 0; lba < blocks; lba += CHUNK) {
        size_t size = (blocks - lba < CHUNK ? blocks - lba : CHUNK) * SECTOR;
        if (disk->read(disk, id, lba, size, buffer)) return false;
        for (size_t i = 0; i < size; ++i)
            if (buffer[i]) return false;
    }
    return true;
}

#ifndef FUSION
static bool confirm(System *sys) {
    static const Char expected[] = L"INSTALL 2";
    size_t used = 0, index;
    for (;;) {
        Key key;
        if (sys->boot->wait(1, &sys->in->event, &index) ||
            sys->in->read(sys->in, &key) || key.scan) return false;
        if (key.ch == '\r' || key.ch == '\n') return !expected[used];
        if (!key.ch || key.ch != expected[used]) return false;
        Char echo[] = {key.ch, 0};
        if (sys->out->print(sys->out, echo)) return false;
        ++used;
    }
}

#endif

// Flush and compare each phase before making the next one visible. On error
// the outcome is unknown; never retry a write or declare a rollback.
static bool write_verify(Services *boot, Block *disk, uint32_t id, size_t first, size_t end,
                         unsigned base) {
#ifndef FUSION
    (void)base;
#endif
    for (unsigned pass = 0; pass < 2; ++pass) {
        for (size_t lba = first; lba < end; lba += CHUNK) {
            size_t size = (end - lba < CHUNK ? end - lba : CHUNK) * SECTOR;
#ifdef FUSION
            if (first) {
#ifdef BROWSER_BYTES
                const unsigned span = 1;
#else
                const unsigned span = 41;
#endif
                unsigned progress = (unsigned)((lba-first)*span/(end-first));
                setup_progress(pass ? VERIFY_FILES : COPY_FILES, base + span*pass + progress);
            }
#endif
            const uint8_t *src = payload + lba * SECTOR;
            if (!eligible(disk, id)) return false;
            if (!pass) {
                boot->copy(buffer, src, size);
                if (disk->write(disk, id, lba, size, buffer)) return false;
            } else {
                if (disk->read(disk, id, lba, size, buffer)) return false;
                for (size_t i = 0; i < size; ++i)
                    if (buffer[i] != src[i]) return false;
            }
        }
        if (!pass && disk->flush(disk)) return false;
    }
    return true;
}

#ifdef FUSION
#ifdef BROWSER_BYTES
#include "fusion/browser_volume.h"
#endif
// Run only after the graphical review page has returned an explicit INSTALL.
// Re-enumerate the namespace and repeat the full blank check immediately
// before the first write. No other page has a write path.
static Page deploy(Services *boot, void *image, Block *disk, uint32_t id) {
#ifdef BROWSER_BYTES
    BrowserSource src = {0};
    if (!browser_source(boot, &src) || !browser_check(boot, src)) return BAD_IMAGE;
    setup_progress(RECHECK, 15);
#else
    setup_progress(RECHECK, 0);
#endif
    if (target(boot, image) != disk || !eligible(disk, id) ||
        !blank(disk, id, DISK_SECTORS) || !eligible(disk, id))
        return CHANGED_DISK;
#ifdef BROWSER_BYTES
    unsigned base = 15;
    for (unsigned i=0; i<2; i++) {
        switch (src.plan.steps[i]) {
        case INSTALL_OS:
            if (!write_verify(boot, disk, id, 1, sizeof(payload)/SECTOR, base)) return WRITE_ERROR;
            base += 2;
            break;
        case INSTALL_CHROMIUM:
            if (!browser_copy(boot, src, disk, id, base)) return WRITE_ERROR;
            base += 80;
            break;
        default:
            return WRITE_ERROR;
        }
    }
#else
    if (!write_verify(boot, disk, id, 1, sizeof(payload)/SECTOR, 15)) return WRITE_ERROR;
#endif
    setup_progress(BOOT_RECORD, 98);
    if (!write_verify(boot, disk, id, 0, 1, 0)) return WRITE_ERROR;
    return DONE;
}

static void wizard(void *image, System *sys) {
    Services *boot = sys->boot;
    if (!setup_init(sys)) return;
    Page page = WELCOME;
    Block *disk = NULL;
    uint32_t id = 0;
    for (;;) {
        Action action = setup_page(page);
        if (action == STOP) return;
        if (action == SHUTDOWN || (action == RESTART && page == DONE)) {
            reset_vm(action == SHUTDOWN);
            return;
        }
        if (action == BACK && page == DESTINATION) {
            page = WELCOME;
        } else if (action == NEXT && page == DESTINATION) {
            page = REVIEW;
        } else if (action == INSTALL && page == REVIEW && disk) {
            page = deploy(boot, image, disk, id);
        } else if ((action == NEXT && page == WELCOME) ||
                   (action == BACK && page == REVIEW) || action == RETRY) {
            setup_progress(SCAN, 0);
            if (!valid_payload(boot)) {
                page = BAD_IMAGE;
                continue;
            }
#ifdef BROWSER_BYTES
            BrowserSource probe = {0};
            if (!browser_source(boot, &probe)) {
                page = BAD_IMAGE;
                continue;
            }
#endif
            disk = target(boot, image);
            if (!disk || !disk->media || !eligible(disk, disk->media->id)) {
                page = NO_DISK;
                continue;
            }
            id = disk->media->id;
            page = blank(disk, id, DISK_SECTORS) ? DESTINATION : UNSAFE_DISK;
        } else return;
    }
}
#else
static Status install(void *image, System *sys) {
    Services *boot = sys->boot;
    SAY("\r\nCyxiaOS Installer  |  AArch64 virt\r\n");
#if SHELL_PROFILE
    SAY("System: interactive reference shell\r\n");
#else
    SAY("System: resident kernel (read-only diagnostics without startup authority)\r\n");
#endif
    Block *disk = target(boot, image);
    if (!disk || !disk->media || !eligible(disk, disk->media->id)) {
        SAY("REFUSED: need a writable VirtIO disk at PCI 00:02.0 (32-1024 MiB).\r\n");
        return EFI_ERROR(3);
    }
    uint32_t id = disk->media->id;
    uint64_t blocks = disk->media->last + 1;
    if (!valid_payload(boot)) {
        SAY("REFUSED: corrupt system image.\r\n");
        return EFI_ERROR(27);
    }
    SAY("Checking the entire target for existing data...\r\n");
    if (!blank(disk, id, blocks)) {
        SAY("REFUSED: disk contains data or could not be read.\r\n");
        return EFI_ERROR(15);
    }
    Status prompt = SAY("Target 2: PCI 00:02.0, empty. Write a 32 MiB CyxiaOS boot volume.\r\n"
            "Type INSTALL 2 and press Enter, or press Enter alone to cancel: ");
    if (prompt || !confirm(sys)) {
        SAY("\r\nCANCELLED: no writes.\r\n");
        return EFI_ERROR(21);
    }
    SAY("\r\nRechecking target...\r\n");
    if (target(boot, image) != disk || !eligible(disk, id) ||
        disk->media->last != blocks - 1 || !blank(disk, id, blocks)) {
        SAY("REFUSED: target changed or read failed.\r\n");
        return EFI_ERROR(13);
    }
    SAY("Writing and verifying system files, then partition table...\r\n");
    if (!write_verify(boot, disk, id, 1, sizeof(payload) / SECTOR, 0) ||
        !write_verify(boot, disk, id, 0, 1, 0)) {
        SAY("FAILED: disk state unknown. Keep it offline and inspect before reuse.\r\n");
        return EFI_ERROR(7);
    }
    SAY("INSTALLED: verified. Remove installation media and boot disk 2.\r\n");
    return 0;
}

#endif

Status efi_main(void *image, System *sys) {
    // Do not let firmware fall through to a rejected or partially written disk.
    if (sys->boot->watchdog(0, 0, 0, NULL)) {
        SAY("REFUSED: firmware watchdog unavailable.\r\n");
        return EFI_ERROR(3);
    }
#ifdef FUSION
    wizard(image, sys);
    sys->out->clear(sys->out);
    SAY("Setup stopped. Check the display and input devices, then power off.\r\n");
#else
    Status result = install(image, sys);
    if (!result) {
        SAY("INSTALL_OK\r\n");
    } else {
        SAY("INSTALL_STOPPED\r\n");
    }
#endif
    for (;;) __asm__ volatile("wfe");
}
