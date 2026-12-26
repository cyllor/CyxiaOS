#pragma once
#include <stdint.h>

enum { OUTSIDE = -2, CLOSE_PANEL = -1 };
typedef struct {
    int x, y, down, hover;
    unsigned clicks;
} Pointer;

static inline int hit_test(int x, int y) {
    if (x >= 784 && x < 824 && y >= 171 && y < 211) return CLOSE_PANEL;
    if (y >= 642 && y < 750 && x >= 347 && x < 677) return (x - 347) / 110;
    return OUTSIDE;
}

// The kernel returns one mouse completion at a time. Select the target at
// the press coordinates. Repeating a held report must never toggle it twice.
static inline int update_pointer(Pointer *p, uint64_t input, int *app) {
    p->x = (input >> 16) & 1023;
    p->y = (input >> 32) & 1023;
    int down = (input >> 48) & 1;
    int hit = hit_test(p->x, p->y);
    int redraw = hit != p->hover || down != p->down;
    if (down && !p->down) {
        p->clicks++;
        if (hit != OUTSIDE) *app = *app == hit ? CLOSE_PANEL : hit;
    }
    p->down = down;
    p->hover = hit;
    return redraw;
}
