#pragma once
#include "../efi.h"
typedef struct {
    uint32_t revision;
    void *parent, *system, *device;
} Loaded;
typedef struct File {
    uint64_t version;
    Status (*open)(struct File *, struct File **, const Char *, uint64_t, uint64_t);
    Status (*close)(struct File *);
    void *remove;
    Status (*read)(struct File *, size_t *, void *);
    Status (*write)(struct File *, size_t *, const void *);
    void *get_pos;
    Status (*seek)(struct File *, uint64_t);
    void *get_info, *set_info;
    Status (*flush)(struct File *);
} File;
typedef struct Volume {
    uint64_t version;
    Status (*open)(struct Volume *, File **);
} Volume;
static const Guid loaded_guid = {0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static const Guid fs_guid = {0x964e5b22,0x6459,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
