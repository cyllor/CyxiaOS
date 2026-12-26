// Pure input policy, shared by the firmware UI and host-side tests.
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef enum {
    WELCOME, DESTINATION, REVIEW, WORKING, DONE,
    NO_DISK, UNSAFE_DISK, BAD_IMAGE, CHANGED_DISK, WRITE_ERROR
} Page;
typedef enum { STAY, NEXT, BACK, RETRY, INSTALL, RESTART, SHUTDOWN, STOP } Action;
enum { ESC=0x10017, MOVE=0x20000, CLICK=0x20001 };
enum { NONE, SECONDARY, CHECKBOX, PRIMARY };
typedef struct {
    Page page;
    int focus;
    bool checked;
} Controls;

static inline bool retryable(Page p) {
    return p == NO_DISK || p == UNSAFE_DISK || p == CHANGED_DISK;
}

static inline bool secondary(Page p) {
    return p != BAD_IMAGE && p != WRITE_ERROR && p != WORKING;
}

static inline Controls controls(Page page) {
    return (Controls){page, page == REVIEW ? CHECKBOX : PRIMARY, false};
}

static inline int hit(Page page, int x, int y) {
    if (page == WORKING) return NONE;
    if (page == REVIEW && x >= 412 && x < 968 && y >= 461 && y < 515)
        return CHECKBOX;
    if (y >= 644 && y < 696) {
        if (secondary(page) && x >= 412 && x < 552) return SECONDARY;
        if (x >= 788 && x < 968) return PRIMARY;
    }
    return NONE;
}

static inline Action input(Controls *c, uint32_t key, int x, int y) {
    Page p = c->page;
    if (key == UINT32_MAX) return STOP;
    if (p == WORKING) return STAY;
    if (key == ESC || key == 27 || key == 8)
        return p == REVIEW || p == DESTINATION ? BACK : STAY;
    if (key == 9 || (key >= 0x10001 && key <= 0x10004)) {
        int direction = key == 0x10001 || key == 0x10004 ? -1 : 1;
        do {
            c->focus = 1 + (c->focus + direction + 2) % 3;
        } while ((c->focus == CHECKBOX && p != REVIEW) ||
                 (c->focus == SECONDARY && !secondary(p)));
        return STAY;
    }
    int button = c->focus;
    if (key == CLICK) {
        button = hit(p, x, y);
        if (!button || (button == PRIMARY && p == REVIEW && !c->checked)) return STAY;
        c->focus = button;
    } else if (key != ' ' && key != 13) return STAY;
    if (button == CHECKBOX) {
        if (key != 13) c->checked = !c->checked;
        return STAY;
    }
    if (button == SECONDARY)
        return p == REVIEW || p == DESTINATION ? BACK : SHUTDOWN;
    if (p == REVIEW) return c->checked ? INSTALL : STAY;
    if (p == WELCOME || p == DESTINATION) return NEXT;
    if (p == DONE) return RESTART;
    return retryable(p) ? RETRY : SHUTDOWN;
}
