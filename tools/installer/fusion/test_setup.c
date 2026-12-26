#include <assert.h>
#include "setup_flow.h"

int main(void) {
    Controls c = controls(WELCOME);
    assert(input(&c, 13, 0, 0) == NEXT);
    c = controls(DESTINATION);
    assert(input(&c, ESC, 0, 0) == BACK);
    assert(input(&c, CLICK, 880, 669) == NEXT);
    c = controls(REVIEW);
    assert(input(&c, CLICK, 880, 669) == STAY);
    assert(input(&c, 13, 0, 0) == STAY);
    assert(!c.checked);
    assert(input(&c, ' ', 0, 0) == STAY && c.checked);
    assert(input(&c, 13, 0, 0) == STAY);
    assert(input(&c, 9, 0, 0) == STAY);
    assert(input(&c, 13, 0, 0) == INSTALL);
    assert(input(&c, ESC, 0, 0) == BACK);
    c = controls(REVIEW);
    assert(input(&c, CLICK, 450, 487) == STAY && c.checked);
    assert(input(&c, CLICK, 880, 669) == INSTALL);
    assert(input(&c, CLICK, 450, 487) == STAY && !c.checked);
    assert(input(&c, CLICK, 880, 669) == STAY);
    c = controls(DONE);
    assert(input(&c, 13, 0, 0) == RESTART);
    c = controls(UNSAFE_DISK);
    assert(input(&c, 13, 0, 0) == RETRY);
    assert(input(&c, CLICK, 430, 665) == SHUTDOWN);
    c = controls(WRITE_ERROR);
    assert(input(&c, 13, 0, 0) != RETRY);
    assert(input(&c, CLICK, 880, 669) == SHUTDOWN);
}
