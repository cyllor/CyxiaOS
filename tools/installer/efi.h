// Minimal AArch64 UEFI ABI. Unused service slots preserve the firmware table layout.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef uint64_t Status;
typedef uint16_t Char;
typedef struct { uint32_t a; uint16_t b, c; uint8_t d[8]; } Guid;
typedef struct { Char scan, ch; } Key;
typedef struct Input {
    void *reset;
    Status (*read)(struct Input *, Key *);
    void *event;
} Input;
typedef struct Output {
    void *reset;
    Status (*print)(struct Output *, const Char *);
    void *test, *query, *mode;
    Status (*color)(struct Output *, size_t);
    Status (*clear)(struct Output *);
} Output;

typedef struct {
    uint64_t header[3];
    void *tpl[2];
    Status (*allocate_pages)(uint32_t, uint32_t, size_t, uint64_t *);
    Status (*free_pages)(uint64_t, size_t);
    Status (*memory_map)(size_t *, void *, size_t *, size_t *, uint32_t *);
    void *pool[2], *events[2];
    Status (*wait)(size_t, void **, size_t *);
    void *event_ops[3], *protocol_ops[3];
    Status (*protocol)(void *, const Guid *, void **);
    void *reserved, *notify;
    Status (*locate)(uint32_t, const Guid *, void *, size_t *, void **);
    void *device_path, *config, *images[4];
    Status (*exit_boot)(void *, size_t);
    void *monotonic, *stall;
    Status (*watchdog)(size_t, uint64_t, size_t, Char *);
    void *controllers[2], *protocols[8];
    Status (*crc32)(const void *, size_t, uint32_t *);
    void (*copy)(void *, const void *, size_t);
    void (*set)(void *, size_t, uint8_t);
} Services;
typedef struct {
    uint64_t header[3];
    Char *vendor;
    uint32_t revision;
    void *stdin_handle;
    Input *in;
    void *stdout_handle;
    Output *out;
    void *stderr_handle, *err, *runtime;
    Services *boot;
} System;
_Static_assert(offsetof(System, boot) == 96, "EFI system table");
_Static_assert(offsetof(Services, exit_boot) == 232, "ExitBootServices");
_Static_assert(offsetof(Services, crc32) == 344, "CalculateCrc32");

#define EFI_ERROR(code) ((1ULL << 63) | (code))
#define SAY(msg) sys->out->print(sys->out, L##msg)
#ifdef PAYLOAD_SIZE
extern const uint8_t payload[PAYLOAD_SIZE];

static bool valid_payload(Services *boot) {
    uint32_t crc;
    return !boot->crc32(payload, sizeof(payload), &crc) && crc == PAYLOAD_CRC;
}
#endif
