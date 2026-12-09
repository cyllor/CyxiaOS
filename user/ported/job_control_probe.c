/* Real syscall regression for POSIX job control and the PTY line discipline.
 * No Cyxia-specific spawn API: the same source runs as a Linux host oracle.
 * Every coordination wait is bounded. The outer process stays in a different
 * session and reaps orphan descendants on Linux when subreapers are available.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define WAIT_MS 5000
#define MAX_CHILDREN 64

static int registry = -1, master = -1, slave = -1;
static volatile sig_atomic_t hup_seen, cont_seen;
struct channel { int command[2], report[2]; pid_t pid; };
struct outcome { int error; int64_t count, elapsed; char bytes[32]; };

static int fail(const char *where) {
    printf("JOB_CONTROL_PROBE FAIL %s errno=%d\n", where, errno);
    return 1;
}
static void passed(const char *name) { printf("JOB_CONTROL_PROBE %s PASS\n", name); }
static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void pause_ms(int milliseconds) {
    struct timespec t = {milliseconds / 1000, milliseconds % 1000 * 1000000L};
    while (nanosleep(&t, &t) && errno == EINTR) {}
}
static int full_write(int fd, const void *data, size_t size) {
    const char *p = data;
    while (size) {
        ssize_t n = write(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n; size -= (size_t)n;
    }
    return 0;
}
static int receive(int fd, void *data, size_t size) {
    char *p = data;
    int64_t end = now_ms() + WAIT_MS;
    while (size) {
        int64_t left = end - now_ms();
        if (left <= 0) { errno = ETIMEDOUT; return -1; }
        struct pollfd f = {fd, POLLIN, 0};
        int r = poll(&f, 1, (int)left);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { errno = ETIMEDOUT; return -1; }
        ssize_t n = read(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n; size -= (size_t)n;
    }
    return 0;
}
static int quiet(int fd, int milliseconds) {
    int64_t end = now_ms() + milliseconds;
    for (;;) {
        int64_t left = end - now_ms();
        if (left <= 0) break;
        struct pollfd f = {fd, POLLIN, 0};
        int r = poll(&f, 1, (int)left);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return -1;
        if (r > 0) { errno = EPROTO; return -1; }
    }
    return 0;
}
static int waited(pid_t child, int *status, int options) {
    int64_t end = now_ms() + WAIT_MS;
    do {
        pid_t r = waitpid(child, status, options | WNOHANG);
        if (r == child) return 0;
        if (r < 0 && errno != EINTR) return -1;
        pause_ms(2);
    } while (now_ms() < end);
    errno = ETIMEDOUT; return -1;
}
static int stopped(pid_t child, int signal) {
    int status;
    if (waited(child, &status, WUNTRACED) || !WIFSTOPPED(status) ||
        WSTOPSIG(status) != signal) return -1;
    return 0;
}
static int exited(pid_t child) {
    int status;
    if (waited(child, &status, 0)) return -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status)) {
        fprintf(stderr, "JOB_CONTROL_PROBE child=%d status=%#x\n", child, status);
        errno = ECHILD; return -1;
    }
    return 0;
}
static void remember(pid_t child) {
    if (registry >= 0 && full_write(registry, &child, sizeof child)) _exit(90);
}
static int action(int signal, void (*handler)(int)) {
    struct sigaction a = {0};
    a.sa_handler = handler; sigemptyset(&a.sa_mask);
    return sigaction(signal, &a, NULL);
}
static void signal_seen(int signal) {
    if (signal == SIGHUP) ++hup_seen;
    if (signal == SIGCONT) ++cont_seen;
}
static int mask_signal(int signal, int how) {
    sigset_t set; sigemptyset(&set); sigaddset(&set, signal);
    return sigprocmask(how, &set, NULL);
}
static void child_defaults(void) {
    sigset_t empty; sigemptyset(&empty);
    if (sigprocmask(SIG_SETMASK, &empty, NULL) || action(SIGTTIN, SIG_DFL) ||
        action(SIGTTOU, SIG_DFL) || action(SIGTSTP, SIG_DFL) ||
        action(SIGCONT, SIG_DFL) || action(SIGHUP, SIG_DFL)) _exit(91);
}
static pid_t begin(struct channel *c, int new_session) {
    if (pipe(c->command) || pipe(c->report)) return -1;
    c->pid = fork();
    if (c->pid < 0) return -1;
    if (!c->pid) {
        close(c->command[1]); close(c->report[0]);
        child_defaults();
        if ((new_session ? setsid() : setpgid(0, 0)) < 0) _exit(92);
    } else {
        remember(c->pid);
        close(c->command[0]); close(c->report[1]);
    }
    return c->pid;
}
static void channel_close(struct channel *c) {
    close(c->command[1]); close(c->report[0]);
}
static void ready(struct channel *c) {
    if (full_write(c->report[1], "R", 1)) _exit(93);
}
static int expect_ready(struct channel *c) {
    char b = 0;
    return receive(c->report[0], &b, 1) || b != 'R' ? -1 : 0;
}
static void await_go(struct channel *c) {
    char b = 0;
    if (receive(c->command[0], &b, 1) || b != 'G') _exit(94);
}
static int raw_attributes(int minimum, int time) {
    struct termios t;
    if (tcgetattr(slave, &t)) return -1;
    cfmakeraw(&t);
    t.c_cc[VMIN] = (cc_t)minimum; t.c_cc[VTIME] = (cc_t)time;
    return tcsetattr(slave, TCSANOW, &t) || tcflush(slave, TCIOFLUSH) ? -1 : 0;
}
static int foreground(pid_t group) { return tcsetpgrp(slave, group); }
static int outcome_ok(struct channel *c, struct outcome *r) {
    if (receive(c->report[0], r, sizeof *r) || exited(c->pid)) return -1;
    channel_close(c);
    return foreground(getpgrp());
}

static int background_read(void) {
    struct channel c;
    struct termios t;
    if (tcgetattr(slave, &t)) return fail("read attrs");
    t.c_lflag |= ICANON; t.c_lflag &= ~(ECHO | ECHONL | TOSTOP);
    if (tcsetattr(slave, TCSANOW, &t) || begin(&c, 0) < 0) return fail("read setup");
    if (!c.pid) {
        struct outcome r = {0}; ready(&c);
        errno = 0; r.count = read(slave, r.bytes, sizeof r.bytes); r.error = errno;
        if (full_write(c.report[1], &r, sizeof r)) _exit(95);
        _exit(0);
    }
    if (expect_ready(&c) || stopped(c.pid, SIGTTIN)) return fail("background read SIGTTIN");
    if (foreground(c.pid) || kill(c.pid, SIGCONT)) return fail("read foreground resume");
    int status;
    if (waited(c.pid, &status, WCONTINUED) || !WIFCONTINUED(status))
        return fail("read wait continued");
    if (full_write(master, "read\n", 5)) return fail("read feed");
    struct outcome r;
    if (outcome_ok(&c, &r) || r.count != 5 || memcmp(r.bytes, "read\n", 5))
        return fail("read original syscall restart");
    passed("BACKGROUND_READ"); return 0;
}

static int background_write(void) {
    struct termios t;
    if (raw_attributes(1, 0) || tcgetattr(slave, &t)) return fail("write attrs");
    t.c_lflag |= TOSTOP;
    if (tcsetattr(slave, TCSANOW, &t)) return fail("set TOSTOP");
    struct channel c;
    if (begin(&c, 0) < 0) return fail("write fork");
    if (!c.pid) {
        struct outcome r = {0}; ready(&c);
        errno = 0; r.count = write(slave, "W", 1); r.error = errno;
        if (full_write(c.report[1], &r, sizeof r)) _exit(95);
        _exit(0);
    }
    if (expect_ready(&c) || stopped(c.pid, SIGTTOU)) return fail("background write SIGTTOU");
    char byte; errno = 0;
    if (read(master, &byte, 1) != -1 || errno != EAGAIN) return fail("stopped write no side effect");
    if (foreground(c.pid) || kill(c.pid, SIGCONT)) return fail("write foreground resume");
    struct outcome r;
    if (outcome_ok(&c, &r) || r.count != 1 || receive(master, &byte, 1) || byte != 'W')
        return fail("write original syscall restart");
    passed("BACKGROUND_WRITE"); return 0;
}

static int background_exceptions(void) {
    struct channel c;
    if (begin(&c, 0) < 0) return fail("exceptions fork");
    if (!c.pid) {
        char byte; struct termios t;
        if (action(SIGTTOU, SIG_IGN) || write(slave, "I", 1) != 1 ||
            action(SIGTTOU, SIG_DFL) || mask_signal(SIGTTOU, SIG_BLOCK) ||
            write(slave, "B", 1) != 1 || tcgetattr(slave, &t)) _exit(31);
        t.c_lflag &= ~TOSTOP;
        if (tcsetattr(slave, TCSANOW, &t) || mask_signal(SIGTTOU, SIG_UNBLOCK) ||
            write(slave, "N", 1) != 1) _exit(32);
        if (action(SIGTTIN, SIG_IGN)) _exit(33);
        errno = 0;
        if (read(slave, &byte, 1) != -1 || errno != EIO) _exit(34);
        if (action(SIGTTIN, SIG_DFL) || mask_signal(SIGTTIN, SIG_BLOCK)) _exit(35);
        errno = 0;
        if (read(slave, &byte, 1) != -1 || errno != EIO) _exit(36);
        _exit(0);
    }
    if (exited(c.pid)) return fail("ignore/block access exceptions");
    channel_close(&c);
    char bytes[3];
    if (receive(master, bytes, sizeof bytes) || memcmp(bytes, "IBN", sizeof bytes))
        return fail("exception writes");
    passed("BACKGROUND_EXCEPTIONS"); return 0;
}

static int background_attributes(void) {
    struct termios original, changed;
    if (raw_attributes(1, 0) || tcgetattr(slave, &original)) return fail("control attrs");
    struct channel c;
    if (begin(&c, 0) < 0) return fail("control fork");
    if (!c.pid) {
        struct outcome r = {0}; struct termios t = original;
        t.c_lflag |= ECHO; ready(&c);
        errno = 0; r.count = tcsetattr(slave, TCSANOW, &t); r.error = errno;
        if (full_write(c.report[1], &r, sizeof r)) _exit(95);
        _exit(0);
    }
    if (expect_ready(&c) || stopped(c.pid, SIGTTOU) || tcgetattr(slave, &changed) ||
        (changed.c_lflag & ECHO)) return fail("control SIGTTOU without TOSTOP");
    if (foreground(c.pid) || kill(c.pid, SIGCONT)) return fail("control resume");
    struct outcome r;
    if (outcome_ok(&c, &r) || r.count || tcgetattr(slave, &changed) ||
        !(changed.c_lflag & ECHO) || tcsetattr(slave, TCSANOW, &original))
        return fail("control original syscall restart");
    passed("BACKGROUND_TCSETATTR"); return 0;
}

static int zero_vector_io(void) {
    struct termios t;
    if (tcgetattr(slave, &t)) return fail("zero vector attrs");
    t.c_lflag |= TOSTOP;
    if (tcsetattr(slave, TCSANOW, &t)) return fail("zero vector TOSTOP");
    struct channel c;
    if (begin(&c, 0) < 0) return fail("zero vector fork");
    if (!c.pid) {
        struct iovec vector = {NULL, 0};
        /* Positive iovcnt is not a positive byte count. This child has the
         * default, unblocked terminal-stop dispositions and is background. */
        if (readv(slave, &vector, 1) != 0 || writev(slave, &vector, 1) != 0) _exit(38);
        _exit(0);
    }
    if (exited(c.pid)) return fail("zero vectors must not stop");
    channel_close(&c);
    t.c_lflag &= ~TOSTOP;
    if (tcsetattr(slave, TCSANOW, &t)) return fail("zero vector restore");
    passed("ZERO_VECTOR_IO"); return 0;
}

static int drain_nonblock(void) {
    if (raw_attributes(1, 0) || fcntl(slave, F_SETFL, O_NONBLOCK)) return fail("drain nonblock setup");
    for (int mode = 0; mode != 3; ++mode) {
        if (full_write(slave, "drain", 5) || (mode && full_write(master, "K", 1)))
            return fail("drain queued data");
        if (mode) {
            struct pollfd input = {slave, POLLIN, 0};
            if (poll(&input, 1, WAIT_MS) != 1) return fail("drain input queued");
        }
        struct channel c;
        if (begin(&c, 0) < 0) return fail("drain fork");
        if (!c.pid) {
            struct termios t;
            if (mask_signal(SIGTTOU, SIG_BLOCK) || tcgetattr(slave, &t)) _exit(43);
            struct outcome r = {0}; ready(&c); errno = 0;
            r.count = !mode ? tcdrain(slave) : tcsetattr(slave, mode == 1 ? TCSADRAIN : TCSAFLUSH, &t);
            r.error = errno;
            if (full_write(c.report[1], &r, sizeof r)) _exit(95);
            _exit(0);
        }
        if (expect_ready(&c)) return fail("drain ready");
        /* Linux PTYs may already consider master-queued bytes transmitted.
         * Cyxia's bounded queue completes the drain when the master consumes
         * them. Either completion boundary is accepted; EAGAIN is not. */
        struct pollfd report = {c.report[0], POLLIN, 0};
        int polled;
        do polled = poll(&report, 1, 100); while (polled < 0 && errno == EINTR);
        if (polled < 0) return fail("drain observation");
        char bytes[5]; struct outcome r;
        if (receive(master, bytes, sizeof bytes) || memcmp(bytes, "drain", sizeof bytes) ||
            outcome_ok(&c, &r) || r.count != 0) return fail("drain nonblock completion");
        if (mode == 1 && (read(slave, bytes, 1) != 1 || bytes[0] != 'K'))
            return fail("TCSADRAIN retains input");
        if (mode == 2) {
            errno = 0;
            if (read(slave, bytes, 1) != -1 || errno != EAGAIN) return fail("TCSAFLUSH discards input");
        }
    }
    if (fcntl(slave, F_SETFL, 0)) return fail("drain flags restore");
    passed("DRAIN_NONBLOCK"); return 0;
}

static int detach_nonleader(void) {
    struct channel c; sig_atomic_t before = hup_seen;
    if (begin(&c, 0) < 0) return fail("detach fork");
    if (!c.pid) {
        if (ioctl(slave, TIOCNOTTY, 0)) _exit(41);
        errno = 0;
        if (tcgetpgrp(slave) != -1 || errno != ENOTTY) _exit(42);
        _exit(0);
    }
    if (exited(c.pid)) return fail("nonleader detach");
    channel_close(&c);
    if (hup_seen != before || tcgetpgrp(slave) != getpgrp()) return fail("detach retains session tty");
    passed("NONLEADER_DETACH"); return 0;
}

static int orphan_exit(void) {
    struct termios t;
    if (tcgetattr(slave, &t)) return fail("orphan attrs");
    t.c_lflag |= TOSTOP;
    if (tcsetattr(slave, TCSANOW, &t)) return fail("orphan TOSTOP");
    struct channel c;
    if (begin(&c, 0) < 0) return fail("orphan supervisor fork");
    if (!c.pid) {
        pid_t victim = fork();
        if (victim < 0) _exit(51);
        if (!victim) {
            child_defaults();
            if (setpgid(0, 0) || action(SIGHUP, signal_seen) ||
                action(SIGCONT, signal_seen) || mask_signal(SIGCONT, SIG_BLOCK)) _exit(52);
            hup_seen = cont_seen = 0;
            if (kill(getpid(), SIGSTOP)) _exit(53);
            int result = 0; sigset_t pending; char byte;
            /* CONT must resume a stopped process while still blocked. The
             * handlers' delivery order is not a signal-generation-order oracle. */
            if (hup_seen != 1 || sigpending(&pending) || !sigismember(&pending, SIGCONT) ||
                mask_signal(SIGCONT, SIG_UNBLOCK) || cont_seen != 1) result = 54;
            errno = 0;
            if (read(slave, &byte, 1) != -1 || errno != EIO) result = 55;
            errno = 0;
            if (write(slave, "X", 1) != -1 || errno != EIO) result = 56;
            errno = 0;
            if (tcsetattr(slave, TCSANOW, &t) != -1 || errno != EIO) result = 57;
            if (full_write(c.report[1], &result, sizeof result)) _exit(58);
            _exit(result);
        }
        remember(victim);
        if (stopped(victim, SIGSTOP) || full_write(c.report[1], &victim, sizeof victim)) _exit(59);
        await_go(&c);
        _exit(0); /* This exit removes the group's final in-session parent. */
    }
    pid_t victim;
    if (receive(c.report[0], &victim, sizeof victim) || victim <= 0 ||
        full_write(c.command[1], "G", 1)) return fail("orphan stopped handshake");
    int result = -1;
    if (receive(c.report[0], &result, sizeof result) || result || exited(c.pid)) {
        fprintf(stderr, "JOB_CONTROL_PROBE orphan result=%d\n", result);
        return fail("orphan HUP CONT EIO");
    }
    channel_close(&c);
    t.c_lflag &= ~TOSTOP;
    if (tcsetattr(slave, TCSANOW, &t)) return fail("orphan attrs restore");
    passed("ORPHAN_EXIT_HUP_CONT_EIO"); return 0;
}

static int orphan_stop_signals(void) {
    struct channel c;
    if (begin(&c, 1) < 0) return fail("orphan stop fork");
    if (!c.pid) {
        /* Parent is outside this new session, so this group is orphaned while
         * the parent can still observe this direct child's SIGSTOP status. */
        if (kill(getpid(), SIGTSTP) || kill(getpid(), SIGTTIN) || kill(getpid(), SIGTTOU)) _exit(61);
        ready(&c); await_go(&c);
        if (kill(getpid(), SIGSTOP)) _exit(62);
        _exit(0);
    }
    if (expect_ready(&c) || full_write(c.command[1], "G", 1) || stopped(c.pid, SIGSTOP) ||
        kill(c.pid, SIGCONT) || exited(c.pid)) return fail("orphan default stop rules");
    channel_close(&c); passed("ORPHAN_STOP_SIGNALS"); return 0;
}

static int timed_reader(struct channel *c, int count) {
    if (begin(c, 0) < 0) return -1;
    if (!c->pid) {
        struct outcome r = {0}; ready(c); await_go(c);
        int64_t start = now_ms();
        errno = 0; r.count = read(slave, r.bytes, (size_t)count); r.error = errno;
        r.elapsed = now_ms() - start;
        if (full_write(c->report[1], &r, sizeof r)) _exit(95);
        _exit(0);
    }
    if (expect_ready(c) || foreground(c->pid) || full_write(c->command[1], "G", 1)) return -1;
    return 0;
}

static int minimum_time(void) {
    char bytes[8]; int64_t start; ssize_t n;
    if (raw_attributes(0, 0)) return fail("MIN0 TIME0 setup");
    start = now_ms(); n = read(slave, bytes, sizeof bytes);
    if (n != 0 || now_ms() - start > 1000) return fail("MIN0 TIME0 empty");
    struct pollfd input = {slave, POLLIN, 0};
    if (full_write(master, "xy", 2) || poll(&input, 1, WAIT_MS) != 1 ||
        read(slave, bytes, sizeof bytes) != 2 ||
        memcmp(bytes, "xy", 2)) return fail("MIN0 TIME0 bytes");
    if (raw_attributes(0, 1)) return fail("MIN0 TIME1 setup");
    start = now_ms(); n = read(slave, bytes, sizeof bytes);
    int64_t elapsed = now_ms() - start;
    if (n || elapsed < 70 || elapsed > 3000) return fail("MIN0 TIME1 empty timeout");
    struct channel c; struct outcome r;
    if (raw_attributes(2, 0) || timed_reader(&c, 8) || full_write(master, "a", 1) ||
        quiet(c.report[0], 100) || full_write(master, "b", 1) || outcome_ok(&c, &r) ||
        r.count != 2 || memcmp(r.bytes, "ab", 2)) return fail("MIN2 TIME0 threshold");
    if (raw_attributes(3, 2) || timed_reader(&c, 8) || quiet(c.report[0], 250) ||
        full_write(master, "a", 1) || quiet(c.report[0], 100) || full_write(master, "b", 1))
        return fail("MIN3 TIME2 first byte and reset");
    start = now_ms();
    if (outcome_ok(&c, &r) || r.count != 2 || memcmp(r.bytes, "ab", 2) ||
        now_ms() - start < 150 || r.elapsed < 450 || r.elapsed > 4000)
        return fail("MIN3 TIME2 interbyte expiry");
    if (raw_attributes(5, 0) || timed_reader(&c, 2) || full_write(master, "cd", 2) ||
        outcome_ok(&c, &r) || r.count != 2 || memcmp(r.bytes, "cd", 2))
        return fail("MIN clipped to requested count");
    if (raw_attributes(3, 0) || begin(&c, 0) < 0) return fail("readv minimum setup");
    if (!c.pid) {
        struct outcome v = {0};
        struct iovec vectors[] = {{v.bytes, 1}, {v.bytes + 1, 3}};
        ready(&c); await_go(&c); errno = 0;
        v.count = readv(slave, vectors, 2); v.error = errno;
        if (full_write(c.report[1], &v, sizeof v)) _exit(95);
        _exit(0);
    }
    if (expect_ready(&c) || foreground(c.pid) || full_write(c.command[1], "G", 1) ||
        full_write(master, "ab", 2) || quiet(c.report[0], 100) || full_write(master, "c", 1) ||
        outcome_ok(&c, &r) || r.count != 3 || memcmp(r.bytes, "abc", 3))
        return fail("readv applies MIN to whole vector");
    passed("VMIN_VTIME"); return 0;
}

static int stop_restart_timer(void) {
    struct channel c; struct outcome r;
    if (raw_attributes(0, 5) || timed_reader(&c, 8) || quiet(c.report[0], 150) ||
        kill(c.pid, SIGSTOP) || stopped(c.pid, SIGSTOP) || quiet(c.report[0], 700))
        return fail("stop timer handshake");
    int64_t resumed = now_ms();
    if (kill(c.pid, SIGCONT) || outcome_ok(&c, &r) || r.count != 0 ||
        now_ms() - resumed < 350) return fail("stop restarts VTIME");
    /* The stopped interval exceeds VTIME. Linux restarts this original read
     * after CONT, with a fresh timer; keeping the old deadline returns at once.
     * Only a generous lower bound is checked, not a fixed dispatch latency. */
    passed("STOP_RESTART_TIMER"); return 0;
}

static int canonical_and_flow(void) {
    struct termios t;
    if (raw_attributes(1, 0) || tcgetattr(slave, &t)) return fail("line attrs");
    t.c_lflag |= ICANON | IEXTEN;
    t.c_cc[VEOL] = ';'; t.c_cc[VEOF] = 4;
    if (tcsetattr(slave, TCSANOW, &t) || full_write(master, "ab;cd\n", 6)) return fail("VEOL feed");
    char bytes[16];
    if (read(slave, bytes, sizeof bytes) != 3 || memcmp(bytes, "ab;", 3) ||
        read(slave, bytes, sizeof bytes) != 3 || memcmp(bytes, "cd\n", 3)) return fail("VEOL line boundaries");
    if (full_write(master, "\004next\n", 6) || read(slave, bytes, sizeof bytes) != 0 ||
        read(slave, bytes, sizeof bytes) != 5 || memcmp(bytes, "next\n", 5))
        return fail("EOF is one record");
    t.c_cc[VLNEXT] = 22;
    if (tcsetattr(slave, TCSANOW, &t) || full_write(master, "a\026\004b\n", 5) ||
        read(slave, bytes, sizeof bytes) != 4 || memcmp(bytes, "a\004b\n", 4))
        return fail("IEXTEN literal next");
    if (raw_attributes(1, 0) || tcgetattr(slave, &t)) return fail("flow attrs");
    t.c_iflag |= IXON; t.c_cc[VSTOP] = 19; t.c_cc[VSTART] = 17;
    if (tcsetattr(slave, TCSANOW, &t) || full_write(master, "\023z", 2) ||
        read(slave, bytes, 1) != 1 || bytes[0] != 'z') return fail("IXON STOP processed");
    struct channel c;
    if (begin(&c, 0) < 0) return fail("flow writer fork");
    if (!c.pid) { ready(&c); if (write(slave, "F", 1) != 1) _exit(71); _exit(0); }
    if (expect_ready(&c) || quiet(master, 100) || full_write(master, "\021q", 2) ||
        read(slave, bytes, 1) != 1 || bytes[0] != 'q' ||
        receive(master, bytes, 1) || bytes[0] != 'F' || exited(c.pid)) return fail("IXON START delivery");
    channel_close(&c);
    passed("CANONICAL_FLOW"); return 0;
}

static int run(void) {
    if (setsid() < 0 || action(SIGHUP, signal_seen) || mask_signal(SIGTTOU, SIG_BLOCK))
        return fail("session setup");
    master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (master < 0 || grantpt(master) || unlockpt(master)) return fail("PTY master");
    char *path = ptsname(master);
    if (!path || (slave = open(path, O_RDWR | O_NOCTTY)) < 0 || ioctl(slave, TIOCSCTTY, 0) ||
        foreground(getpgrp()) || raw_attributes(1, 0)) return fail("controlling PTY");
    if (background_read() || background_write() || background_exceptions() ||
        background_attributes() || zero_vector_io() || drain_nonblock() ||
        detach_nonleader() || orphan_exit() ||
        orphan_stop_signals() || minimum_time() || stop_restart_timer() ||
        canonical_and_flow()) return 1;
    close(slave); close(master);
    puts("JOB_CONTROL_PROBE PASS"); return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (action(SIGCHLD, SIG_DFL) || action(SIGPIPE, SIG_IGN)) return fail("outer signals");
    /* Best-effort host cleanup only; unsupported prctl is not a guest failure.
     * This outer process stays outside the test session, preserving orphanage. */
    (void)prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    int registrations[2];
    if (pipe(registrations)) return fail("outer pipe");
    pid_t worker = fork();
    if (worker < 0) return fail("outer fork");
    if (!worker) {
        close(registrations[0]); registry = registrations[1];
        _exit(run());
    }
    close(registrations[1]);
    if (fcntl(registrations[0], F_SETFL, O_NONBLOCK)) { kill(worker, SIGKILL); return fail("registry flags"); }
    pid_t children[MAX_CHILDREN] = {worker}; size_t count = 1;
    int result = 1, finished = 0;
    int64_t end = now_ms() + 60000;
    while (!finished && now_ms() < end) {
        pid_t child;
        while (read(registrations[0], &child, sizeof child) == sizeof child) {
            if (count < MAX_CHILDREN) children[count++] = child;
        }
        int status;
        while ((child = waitpid(-1, &status, WNOHANG)) > 0) {
            for (size_t i = 0; i < count; ++i) if (children[i] == child) children[i] = 0;
            if (child == worker) {
                result = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
                finished = 1;
            }
        }
        if (!finished) pause_ms(5);
    }
    /* Reap/terminate only PIDs created by this invocation, including a child
     * stopped by a missing job-control rule during a failing regression run. */
    pid_t child;
    while (read(registrations[0], &child, sizeof child) == sizeof child)
        if (count < MAX_CHILDREN) children[count++] = child;
    close(registrations[0]);
    for (size_t i = 0; i < count; ++i) if (children[i] > 0) kill(children[i], SIGKILL);
    int64_t cleanup = now_ms() + 1000;
    do {
        int status; pid_t r = waitpid(-1, &status, WNOHANG);
        if (r < 0 && errno == ECHILD) break;
        if (!r) pause_ms(2);
    } while (now_ms() < cleanup);
    if (!finished) return fail("outer bounded timeout");
    return result;
}
