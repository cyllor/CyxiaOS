// Host-side replay of Fusion's two VMware 0e0f:0003 report formats.
#include <assert.h>
enum { WIDTH = 1024, HEIGHT = 768 };
#include "mouse.h"

int main(void) {
    MouseState s = {0};
    int32_t x, y;
    uint8_t center[8] = {0,0,0,64,0,64,0,0};
    uint8_t press[8] = {1,0,0,64,0,64,0,0};
    uint8_t edge[8] = {1,0,255,127,255,127,0,0};
    uint8_t release[8] = {0,0,255,127,255,127,0,0};
    uint8_t delta[8] = {0,0,253,255,8,0,0,0};
    assert(!mouse_report(&s, press, 7, false, WIDTH, HEIGHT));
    assert(!mouse_report(&s, delta, 8, false, WIDTH, HEIGHT));
    assert(!mouse_report(&s, NULL, 8, true, WIDTH, HEIGHT));
    assert(!mouse_next(&s, &x, &y));

    assert(mouse_report(&s, center, 8, false, 1920, 1080));
    assert(mouse_next(&s, &x, &y) == 0x20000 && x == 512 && y == 384);
    assert(mouse_report(&s, press, 8, false, WIDTH, HEIGHT));
    assert(mouse_report(&s, edge, 8, false, WIDTH, HEIGHT));
    assert(!mouse_report(&s, release, 8, false, WIDTH, HEIGHT));
    assert(mouse_next(&s, &x, &y) == 0x20001 && x == 512 && y == 384);
    assert(mouse_next(&s, &x, &y) == 0x20000 && x == 1023 && y == 767);
    assert(!mouse_next(&s, &x, &y));

    assert(mouse_report(&s, delta, 8, true, WIDTH, HEIGHT));
    assert(mouse_next(&s, &x, &y) == 0x20000 && x == 1020 && y == 767);
    for (unsigned i = 0; i < 40; i++) {
        mouse_report(&s, press, 8, false, WIDTH, HEIGHT);
        mouse_report(&s, release, 8, false, WIDTH, HEIGHT);
    }
    for (unsigned i = 0; i < 16; i++)
        assert(mouse_next(&s, &x, &y) == 0x20001 && x == 512 && y == 384);
    assert(mouse_next(&s, &x, &y) == 0x20000 && x == 1023 && y == 767);
    assert(!mouse_next(&s, &x, &y));
}
