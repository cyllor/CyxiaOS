// VMware Virtual USB Mouse (0e0f:0003), Fusion 13 ARM64.
// The console splitter can publish SimplePointer even with no mouse driver.
// Both HID interfaces have an 8-byte report with no report ID. Interface 0
// has absolute 15-bit coordinates, interface 1 has signed relative deltas.
#pragma once
#include "../efi.h"

typedef Status (*UsbCallback)(void *, size_t, void *, uint32_t);
typedef struct UsbIo {
    void *control, *bulk;
    Status (*interrupt)(struct UsbIo *, uint8_t, bool, size_t, size_t,
                        UsbCallback, void *);
    void *sync, *iso, *async_iso;
    Status (*device)(struct UsbIo *, uint8_t *);
    void *config;
    Status (*interface)(struct UsbIo *, uint8_t *);
    Status (*endpoint)(struct UsbIo *, uint8_t, uint8_t *);
} UsbIo;

typedef struct { int32_t x, y; } Position;
typedef struct {
    Position pos, clicks[16];
    unsigned head, count;
    bool down, moved;
} MouseState;

static inline uint16_t le16(const uint8_t *p) {
    return p[0] | (uint16_t)p[1] << 8;
}

static int32_t axis(int32_t old, uint16_t value, bool relative,
                    uint32_t display, uint32_t canvas) {
    int64_t v = relative ? old + (int16_t)value :
        (int64_t)value * display / 32768 - (display - canvas) / 2;
    return v < 0 ? 0 : v >= canvas ? (int32_t)canvas - 1 : (int32_t)v;
}

// Coalesce motion during redraws, but retain each press at its own position.
static bool mouse_report(MouseState *s, const uint8_t *r, size_t size,
                         bool relative, uint32_t width, uint32_t height) {
    if (!r || size != 8 || width < WIDTH || height < HEIGHT) return false;
    uint16_t x = le16(r + 2), y = le16(r + 4);
    if (!relative && (x > 32767 || y > 32767)) return false;
    Position next = {axis(s->pos.x, x, relative, width, WIDTH),
                     axis(s->pos.y, y, relative, height, HEIGHT)};
    bool moved = next.x != s->pos.x || next.y != s->pos.y;
    bool press = (r[0] & 1) && !s->down;
    s->pos = next;
    s->down = r[0] & 1;
    if (press && s->count < 16) {
        s->clicks[(s->head + s->count++) % 16] = next;
        s->moved = false;
    } else if (moved) {
        s->moved = true;
    }
    return moved || press;
}

static uint32_t mouse_next(MouseState *s, int32_t *x, int32_t *y) {
    Position p;
    uint32_t code;
    if (s->count) {
        p = s->clicks[s->head];
        s->head = (s->head + 1) % 16;
        s->count--;
        code = 0x20001;
    } else if (s->moved) {
        p = s->pos;
        s->moved = false;
        code = 0x20000;
    } else return 0;
    *x = p.x;
    *y = p.y;
    return code;
}
