// Replay the input word returned by the Fusion desktop SVC.
#include <assert.h>
#include "../../../user/fusion/pointer.h"

static uint64_t input(uint64_t x, uint64_t y, uint64_t down) {
    return (7ULL << 49) | (down << 48) | (y << 32) | (x << 16);
}

int main(void) {
    Pointer p = {.hover = OUTSIDE};
    int app = 0;
    assert(update_pointer(&p, input(512, 684, 0), &app));
    assert(app == 0 && p.hover == 1);
    assert(update_pointer(&p, input(512, 684, 1), &app));
    assert(app == 1 && p.clicks == 1);
    assert(!update_pointer(&p, input(512, 684, 1), &app));
    update_pointer(&p, input(622, 684, 1), &app);
    update_pointer(&p, input(622, 684, 0), &app);
    assert(app == 1 && p.clicks == 1);
    update_pointer(&p, input(622, 728, 1), &app);
    assert(app == 2 && p.clicks == 2);
    update_pointer(&p, input(622, 728, 0), &app);
    update_pointer(&p, input(804, 191, 1), &app);
    assert(app == CLOSE_PANEL && p.clicks == 3);
    update_pointer(&p, input(804, 191, 0), &app);
    update_pointer(&p, input(402, 684, 1), &app);
    assert(app == 0 && p.clicks == 4);
    update_pointer(&p, input(402, 684, 0), &app);
    update_pointer(&p, input(402, 684, 1), &app);
    assert(app == CLOSE_PANEL && p.clicks == 5);
    assert(hit_test(676, 749) == 2);
    assert(hit_test(677, 749) == OUTSIDE);
    assert(hit_test(512, 750) == OUTSIDE);
}
