#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* Each stage has a new, non-controlling PTY. A slave-written trailer orders
 * the complete input echo before an explicit output barrier. No quiet-time
 * interval is used to infer successful lack of output. */
enum { WAIT_MS = 5000, FRAME_BYTES = 256 };
static const unsigned char trailer[] = "\036TERMIOS_EDIT_END\037";

struct edit_case {
    const char *name;
    tcflag_t local;
    const char *input;
    size_t input_len;
    const char *received;
    size_t received_len;
    const char *echo;
    size_t echo_len;
};

static int64_t now_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int ready(int fd, short events, int64_t deadline) {
    for (;;) {
        int64_t now = now_ms();
        if (now < 0) return -1;
        int64_t remaining = deadline - now;
        if (remaining <= 0) { errno = ETIMEDOUT; return -1; }
        struct pollfd p = {fd, events, 0};
        int result = poll(&p, 1, (int)remaining);
        if (result < 0 && errno == EINTR) continue;
        if (result < 0) return -1;
        if (!result) { errno = ETIMEDOUT; return -1; }
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            errno = EIO; return -1;
        }
        if (p.revents & events) return 0;
    }
}

static int send_all(int fd, const void *data, size_t length) {
    const unsigned char *bytes = data;
    int64_t start = now_ms();
    if (start < 0) return -1;
    size_t sent = 0;
    while (sent < length) {
        ssize_t count = write(fd, bytes + sent, length - sent);
        if (count > 0) { sent += (size_t)count; continue; }
        if (count < 0 && errno == EINTR) continue;
        if (count < 0 && errno == EAGAIN) {
            if (ready(fd, POLLOUT, start + WAIT_MS)) return -1;
            continue;
        }
        if (!count) errno = EIO;
        return -1;
    }
    return 0;
}

static int read_record(int fd, const char *expected, size_t length) {
    unsigned char bytes[FRAME_BYTES];
    int64_t start = now_ms();
    if (start < 0) return -1;
    for (;;) {
        if (ready(fd, POLLIN, start + WAIT_MS)) return -1;
        ssize_t count = read(fd, bytes, sizeof bytes);
        if (count < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (count < 0) return -1;
        /* One canonical record is required. In particular, a quoted NL must
         * not complete an earlier short record that a loop would concatenate. */
        if ((size_t)count != length || memcmp(bytes, expected, length)) {
            errno = 0; return -1;
        }
        return 0;
    }
}

static int read_echo(int master, const char *expected, size_t length) {
    unsigned char bytes[FRAME_BYTES];
    const size_t end_len = sizeof trailer - 1;
    size_t received = 0;
    int64_t start = now_ms();
    if (start < 0) return -1;
    for (;;) {
        if (received == sizeof bytes) { errno = EOVERFLOW; return -1; }
        if (ready(master, POLLIN, start + WAIT_MS)) return -1;
        ssize_t count = read(master, bytes + received, sizeof bytes - received);
        if (count < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (count < 0) return -1;
        if (!count) { errno = EIO; return -1; }
        received += (size_t)count;
        for (size_t at = 0; at + end_len <= received; ++at) {
            if (memcmp(bytes + at, trailer, end_len)) continue;
            if (at != length || received != at + end_len || memcmp(bytes, expected, length)) {
                errno = 0; return -1;
            }
            return 0;
        }
    }
}

static int run_case(const struct edit_case *test) {
    int master = -1, slave = -1, result = 1;
    const char *step = "open";
    master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (master < 0 || grantpt(master) || unlockpt(master)) goto done;
    char *path = ptsname(master);
    if (!path || (slave = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK)) < 0) goto done;
    step = "attributes";
    struct termios attrs;
    if (tcgetattr(slave, &attrs)) goto done;
    attrs.c_iflag = 0;
    attrs.c_oflag = 0;
    attrs.c_lflag = ICANON | IEXTEN | test->local;
    memset(attrs.c_cc, 0, sizeof attrs.c_cc);
    attrs.c_cc[VEOF] = 4;
    attrs.c_cc[VERASE] = 127;
    attrs.c_cc[VKILL] = 21;
    attrs.c_cc[VMIN] = 1;
    attrs.c_cc[VLNEXT] = 22;
    attrs.c_cc[VWERASE] = 23;
    attrs.c_cc[VREPRINT] = 18;
    if (tcsetattr(slave, TCSANOW, &attrs)) goto done;
    step = "input";
    if (send_all(master, test->input, test->input_len)) goto done;
    step = "canonical record";
    if (read_record(slave, test->received, test->received_len)) goto done;
    step = "echo barrier";
    if (send_all(slave, trailer, sizeof trailer - 1)) goto done;
    step = "echo bytes";
    if (read_echo(master, test->echo, test->echo_len)) goto done;
    result = 0;
done:;
    int error = errno;
    if (slave >= 0) close(slave);
    if (master >= 0) close(master);
    if (result) printf("TERMIOS_EDIT_PROBE FAIL %s %s errno=%d\n", test->name, step, error);
    else printf("TERMIOS_EDIT_PROBE %s PASS\n", test->name);
    return result;
}

#define CASE(name, flags, input, received, echo) \
    {name, flags, input, sizeof(input) - 1, received, sizeof(received) - 1, echo, sizeof(echo) - 1}

int main(void) {
    static const struct edit_case cases[] = {
        CASE("REPRINT_ECHO_OFF", 0, "a\022b\n", "a\022b\n", ""),
        CASE("LNEXT_ECHOCTL_OFF", ECHO, "a\026\004b\n", "a\004b\n", "a\004b\n"),
        CASE("QUOTED_NEWLINE", ECHO | ECHOCTL, "a\026\nb\n", "a\nb\n", "a^\b^Jb\n"),
        CASE("WORD_BOUNDARY", 0, "left/right_12...  \027\n", "left/\n", ""),
        CASE("KILL_ECHOK_OFF", ECHO | ECHOCTL | ECHOE | ECHOKE, "ab\025\n", "\n", "ab^U\n"),
    };
    setvbuf(stdout, NULL, _IONBF, 0);
    for (size_t i = 0; i != sizeof cases / sizeof cases[0]; ++i) {
        if (run_case(&cases[i])) return 1;
    }
    puts("TERMIOS_EDIT_PROBE PASS");
    return 0;
}
