/* OpenSSH prerequisite behavior probe. A host run is HOST_REFERENCE only.
 *
 * Every case executes in a child. Only the supervising parent prints the
 * machine-readable result, after collecting that child's real exit status.
 * The program creates files only in its own temporary directory, listens only
 * on 127.0.0.1 with an ephemeral port, and never changes the caller's identity,
 * root directory or limits. PASS covers this finite experiment, not sshd,
 * cryptographic entropy quality, production isolation, or architecture gates.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <termios.h>
#include <ucontext.h>
#include <unistd.h>
#if defined(__linux__)
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#endif

enum { PASS = 0, FAIL = 1, BLOCKED = 77 };
struct result { int status; int error; char stage[64]; };

static struct result outcome(int status, int error, const char *stage)
{
    struct result r;
    memset(&r, 0, sizeof(r));
    r.status = status;
    r.error = error;
    if (stage != NULL) snprintf(r.stage, sizeof(r.stage), "%s", stage);
    return r;
}
#define BAD(stage) outcome(FAIL, errno ? errno : EIO, stage)
#define CHECK(test, stage) do { if (!(test)) return BAD(stage); } while (0)
#define EXPECT(test, stage) do { if (!(test)) return outcome(FAIL, EPROTO, stage); } while (0)

static int write_all(int fd, const void *data, size_t size)
{
    const unsigned char *p = data;
    while (size != 0) {
        ssize_t n = write(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (n == 0) errno = EIO; return -1; }
        p += n;
        size -= (size_t)n;
    }
    return 0;
}

static int read_all(int fd, void *data, size_t size)
{
    unsigned char *p = data;
    while (size != 0) {
        ssize_t n = read(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (n == 0) errno = EPIPE; return -1; }
        p += n;
        size -= (size_t)n;
    }
    return 0;
}

static int wait_exact(pid_t child, int expected)
{
    int status;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    if (waited != child) return -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != expected) {
        errno = ECHILD;
        return -1;
    }
    return 0;
}

static int wait_bounded(pid_t child, int *status)
{
    unsigned ticks;
    struct timespec pause = { 0, 10000000 };
    for (ticks = 0; ticks < 200; ticks++) {
        pid_t waited = waitpid(child, status, WNOHANG);
        if (waited == child) return 0;
        if (waited < 0 && errno != EINTR) return -1;
        (void)nanosleep(&pause, NULL);
    }
    errno = ETIMEDOUT;
    return -1;
}

static struct result child_failure(pid_t child, const char *stage)
{
    int error = errno ? errno : EIO, status;
    (void)kill(child, SIGKILL);
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    return outcome(FAIL, error, stage);
}

static int decimal_fd(const char *text)
{
    char *end;
    long value;
    errno = 0;
    value = strtol(text, &end, 10);
    if (errno || !*text || *end || value < 0 || value > INT_MAX) return -1;
    return (int)value;
}

static int exec_child(int argc, char **argv)
{
    int data, closed;
    struct { pid_t pid; pid_t parent; uint32_t marker; } receipt;
    if (argc != 5 || strcmp(argv[4], "argument with spaces") ||
        getenv("CYXIA_OPENSSH_EXEC") == NULL ||
        strcmp(getenv("CYXIA_OPENSSH_EXEC"), "exact-environment")) return 90;
    data = decimal_fd(argv[2]);
    closed = decimal_fd(argv[3]);
    if (data < 0 || closed < 0) return 91;
    errno = 0;
    if (fcntl(closed, F_GETFD) != -1 || errno != EBADF) return 92;
    memset(&receipt, 0, sizeof(receipt));
    receipt.pid = getpid();
    receipt.parent = getppid();
    receipt.marker = 0x53534831u;
    if (write_all(data, &receipt, sizeof(receipt)) < 0) return 93;
    close(data);
    return 37;
}

static volatile sig_atomic_t wait_usr1, wait_alarm, wait_handler_mask_bad;
static void on_wait_signal(int signal_number)
{
    sigset_t current;
    if (signal_number == SIGUSR1) wait_usr1++;
    else if (signal_number == SIGALRM) wait_alarm++;
    if (sigprocmask(SIG_SETMASK, NULL, &current) != 0 ||
        sigismember(&current, SIGUSR2) != 1 || sigismember(&current, SIGWINCH) != 0)
        wait_handler_mask_bad = 1;
}

static int wait_mask_matches(const sigset_t *expected)
{
    sigset_t current;
    memset(&current, 0, sizeof(current));
    if (sigprocmask(SIG_SETMASK, NULL, &current) != 0) return -1;
    /* Both supported Linux ISAs have a 64-signal, eight-byte kernel mask.
     * libc may reserve a larger sigset_t; its padding is not kernel state.
     */
    return memcmp(&current, expected, sizeof(uint64_t)) == 0;
}

static struct result ppoll_timer_case(void)
{
#if defined(__linux__) && defined(SYS_ppoll)
    sigset_t original, blocked, temporary;
    struct sigaction action, previous_usr1, previous_alarm;
    struct timespec zero = { 0, 0 }, brief = { 0, 20000000 }, deadline = { 1, 0 };
    struct itimerval aliased, actual, invalid, disarmed;
    struct pollfd ready_fd;
    int channel[2];
    char marker;
    wait_usr1 = wait_alarm = wait_handler_mask_bad = 0;
    memset(&original, 0, sizeof(original));
    CHECK(sigprocmask(SIG_SETMASK, NULL, &original) == 0, "ppoll-original-mask");
    blocked = original;
    CHECK(sigaddset(&blocked, SIGUSR1) == 0 && sigaddset(&blocked, SIGALRM) == 0 &&
          sigaddset(&blocked, SIGWINCH) == 0 && sigdelset(&blocked, SIGUSR2) == 0,
          "ppoll-blocked-mask-build");
    temporary = blocked;
    CHECK(sigdelset(&temporary, SIGUSR1) == 0 && sigdelset(&temporary, SIGALRM) == 0 &&
          sigdelset(&temporary, SIGWINCH) == 0 && sigaddset(&temporary, SIGUSR2) == 0,
          "ppoll-temporary-mask-build");
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_wait_signal; action.sa_flags = SA_RESTART;
    CHECK(sigemptyset(&action.sa_mask) == 0 &&
          sigaction(SIGUSR1, &action, &previous_usr1) == 0 &&
          sigaction(SIGALRM, &action, &previous_alarm) == 0, "ppoll-signal-handlers");
    CHECK(sigprocmask(SIG_SETMASK, &blocked, NULL) == 0, "ppoll-install-original-mask");
    errno = 0;
    EXPECT(syscall(SYS_ppoll, NULL, 0L, &zero, &temporary, 4L) == -1 && errno == EINVAL,
           "ppoll-reject-wrong-kernel-mask-size");
    EXPECT(wait_mask_matches(&blocked) == 1, "ppoll-mask-after-size-error");
    errno = 0;
    EXPECT(syscall(SYS_ppoll, NULL, 0L, &zero, (void *)(uintptr_t)1, 8L) == -1 && errno == EFAULT,
           "ppoll-reject-mask-user-pointer");
    EXPECT(wait_mask_matches(&blocked) == 1, "ppoll-mask-after-pointer-error");
    errno = 0;
    EXPECT(syscall(SYS_ppoll, (void *)(uintptr_t)1, 1L, &zero, &temporary, 8L) == -1 && errno == EFAULT,
           "ppoll-reject-poll-user-pointer");
    EXPECT(wait_mask_matches(&blocked) == 1, "ppoll-mask-after-poll-error");
    CHECK(ppoll(NULL, 0, &zero, &temporary) == 0, "ppoll-zero-timeout");
    EXPECT(wait_mask_matches(&blocked) == 1, "ppoll-mask-after-timeout");
    CHECK(ppoll(NULL, 0, &brief, &temporary) == 0, "ppoll-blocked-timeout");
    EXPECT(wait_mask_matches(&blocked) == 1, "ppoll-mask-after-blocked-timeout");
    CHECK(pipe2(channel, O_CLOEXEC) == 0, "ppoll-ready-pipe");
    CHECK(write_all(channel[1], "P", 1) == 0, "ppoll-ready-byte");
    ready_fd = (struct pollfd){ channel[0], POLLIN, 0 };
    CHECK(ppoll(&ready_fd, 1, &deadline, &temporary) == 1, "ppoll-immediate-readiness");
    EXPECT((ready_fd.revents & POLLIN) && wait_mask_matches(&blocked) == 1,
           "ppoll-mask-after-readiness");
    CHECK(read_all(channel[0], &marker, 1) == 0 && marker == 'P' &&
          close(channel[0]) == 0 && close(channel[1]) == 0, "ppoll-ready-pipe-close");
    /* Queue before entering ppoll while blocked. Atomic temporary unblocking
     * must deliver it without sleeping until timeout, despite SA_RESTART.
     */
    CHECK(kill(getpid(), SIGUSR1) == 0, "ppoll-queue-blocked-signal");
    EXPECT(wait_usr1 == 0, "ppoll-blocked-signal-not-delivered-early");
    errno = 0;
    EXPECT(ppoll(NULL, 0, &deadline, &temporary) == -1 && errno == EINTR && wait_usr1 == 1,
           "ppoll-pending-signal-no-lost-wakeup");
    EXPECT(wait_handler_mask_bad == 0 && wait_mask_matches(&blocked) == 1,
           "ppoll-handler-mask-and-sigreturn-restore");
    memset(&actual, 0, sizeof(actual));
    CHECK(getitimer(ITIMER_REAL, &actual) == 0, "itimer-initial-read");
    EXPECT(actual.it_value.tv_sec == 0 && actual.it_value.tv_usec == 0 &&
           actual.it_interval.tv_sec == 0 && actual.it_interval.tv_usec == 0,
           "itimer-fork-starts-disarmed");
    memset(&aliased, 0, sizeof(aliased)); aliased.it_value.tv_sec = 1;
    // Test the kernel wire contract directly; libc declares restrict pointers.
    CHECK(syscall(SYS_setitimer, ITIMER_REAL, &aliased, &aliased) == 0,
          "itimer-overlapping-new-old");
    EXPECT(aliased.it_value.tv_sec == 0 && aliased.it_value.tv_usec == 0,
           "itimer-overlap-reports-old-state");
    CHECK(getitimer(ITIMER_REAL, &actual) == 0, "itimer-armed-readback");
    EXPECT(actual.it_value.tv_sec > 0 || actual.it_value.tv_usec > 0,
           "itimer-overlap-keeps-new-state");
    memset(&invalid, 0, sizeof(invalid)); invalid.it_value.tv_usec = 1000000;
    errno = 0;
    EXPECT(setitimer(ITIMER_REAL, &invalid, NULL) == -1 && errno == EINVAL,
           "itimer-reject-invalid-microseconds");
    CHECK(getitimer(ITIMER_REAL, &actual) == 0, "itimer-after-invalid-readback");
    EXPECT(actual.it_value.tv_sec > 0 || actual.it_value.tv_usec > 0,
           "itimer-invalid-update-preserves-timer");
    memset(&aliased, 0, sizeof(aliased)); aliased.it_value.tv_usec = 50000;
    CHECK(setitimer(ITIMER_REAL, &aliased, NULL) == 0, "itimer-arm-signal-wait");
    errno = 0;
    EXPECT(ppoll(NULL, 0, &deadline, &temporary) == -1 && errno == EINTR && wait_alarm == 1,
           "itimer-real-ppoll-signal-interruption");
    EXPECT(wait_handler_mask_bad == 0 && wait_mask_matches(&blocked) == 1,
           "itimer-ppoll-restores-original-mask");
    CHECK(getitimer(ITIMER_REAL, &actual) == 0, "itimer-expired-readback");
    EXPECT(actual.it_value.tv_sec == 0 && actual.it_value.tv_usec == 0,
           "itimer-oneshot-is-disarmed");
    memset(&disarmed, 0, sizeof(disarmed));
    CHECK(setitimer(ITIMER_REAL, &disarmed, NULL) == 0, "itimer-clear");
    CHECK(sigprocmask(SIG_SETMASK, &original, NULL) == 0 &&
          sigaction(SIGUSR1, &previous_usr1, NULL) == 0 &&
          sigaction(SIGALRM, &previous_alarm, NULL) == 0, "ppoll-restore-worker-signal-state");
    return outcome(PASS, 0, NULL);
#else
    return outcome(BLOCKED, ENOSYS, "ppoll-kernel-uapi-unavailable");
#endif
}

#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
/* Named instruction boundaries let the handler inspect the real saved PC.
 * Calling libc read() here would hide an unwanted user-space EINTR retry.
 * The producer compiles this same leaf for each target, using its own UAPI.
 */
#define PROBE_STRING_INNER(value) #value
#define PROBE_STRING(value) PROBE_STRING_INNER(value)
extern long openssh_probe_raw_read(int, void *, size_t);
extern const unsigned char openssh_probe_read_enter[], openssh_probe_read_return[];
#if defined(__x86_64__)
__asm__(".pushsection .text\n"
        ".globl openssh_probe_raw_read\n"
        ".type openssh_probe_raw_read,@function\n"
        "openssh_probe_raw_read:\n"
        "mov $" PROBE_STRING(SYS_read) ", %eax\n"
        ".globl openssh_probe_read_enter\n"
        "openssh_probe_read_enter:\n"
        "syscall\n"
        ".globl openssh_probe_read_return\n"
        "openssh_probe_read_return:\n"
        "ret\n"
        ".size openssh_probe_raw_read, .-openssh_probe_raw_read\n"
        ".popsection\n");
#else
__asm__(".pushsection .text\n"
        ".balign 4\n"
        ".globl openssh_probe_raw_read\n"
        ".type openssh_probe_raw_read,%function\n"
        "openssh_probe_raw_read:\n"
        "mov x8, #" PROBE_STRING(SYS_read) "\n"
        ".globl openssh_probe_read_enter\n"
        "openssh_probe_read_enter:\n"
        "svc #0\n"
        ".globl openssh_probe_read_return\n"
        "openssh_probe_read_return:\n"
        "ret\n"
        ".size openssh_probe_raw_read, .-openssh_probe_raw_read\n"
        ".popsection\n");
#endif

static volatile sig_atomic_t read_signal_count, read_context_bad, read_ack_fd;
static volatile sig_atomic_t read_expected_restart, read_expected_fd;
static unsigned char read_result_byte;

static void on_read_signal(int signal_number, siginfo_t *info, void *context)
{
    const ucontext_t *saved = context;
    uintptr_t expected_pc = (uintptr_t)(read_expected_restart ?
        openssh_probe_read_enter : openssh_probe_read_return);
    int saved_errno = errno;
    (void)info;
    read_signal_count++;
    if (signal_number != SIGUSR1 || saved == NULL) {
        read_context_bad = 1;
    } else {
#if defined(__x86_64__)
        if ((uintptr_t)saved->uc_mcontext.gregs[REG_RIP] != expected_pc ||
            saved->uc_mcontext.gregs[REG_RDI] != read_expected_fd ||
            (uintptr_t)saved->uc_mcontext.gregs[REG_RSI] != (uintptr_t)&read_result_byte ||
            saved->uc_mcontext.gregs[REG_RDX] != 1 ||
            saved->uc_mcontext.gregs[REG_RAX] != (read_expected_restart ? SYS_read : -EINTR))
            read_context_bad = 1;
#else
        if (saved->uc_mcontext.pc != expected_pc ||
            saved->uc_mcontext.regs[0] != (read_expected_restart ?
                (uint64_t)read_expected_fd : (uint64_t)(int64_t)-EINTR) ||
            saved->uc_mcontext.regs[1] != (uintptr_t)&read_result_byte ||
            saved->uc_mcontext.regs[2] != 1 || saved->uc_mcontext.regs[8] != SYS_read)
            read_context_bad = 1;
#endif
    }
    /* The child may provide the read byte only after this caught handler.
     * write is async-signal-safe and this empty pipe has space for one byte.
     */
    if (write(read_ack_fd, "A", 1) != 1) read_context_bad = 1;
    errno = saved_errno;
}

static struct result read_restart_once(int restart)
{
    int data[2], start[2], ack[2], status, waited = 0;
    pid_t child, parent = getpid();
    long amount;
    char marker;
    sigset_t original, unblocked;
    struct sigaction action, previous;
    struct result result = outcome(PASS, 0, NULL);
    CHECK(sigprocmask(SIG_SETMASK, NULL, &original) == 0, "read-restart-original-mask");
    unblocked = original;
    CHECK(sigdelset(&unblocked, SIGUSR1) == 0, "read-restart-unblock-mask");
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = on_read_signal;
    action.sa_flags = SA_SIGINFO | (restart ? SA_RESTART : 0);
    CHECK(sigemptyset(&action.sa_mask) == 0 && sigaction(SIGUSR1, &action, &previous) == 0 &&
          sigprocmask(SIG_SETMASK, &unblocked, NULL) == 0, "read-restart-handler");
    CHECK(pipe2(data, O_CLOEXEC) == 0 && pipe2(start, O_CLOEXEC) == 0 &&
          pipe2(ack, O_CLOEXEC) == 0, "read-restart-pipes");
    read_signal_count = read_context_bad = 0;
    read_ack_fd = ack[1]; read_expected_fd = data[0]; read_expected_restart = restart;
    read_result_byte = 0;
    child = fork();
    CHECK(child >= 0, "read-restart-child");
    if (child == 0) {
        struct timespec delay = { 0, 50000000 }, remaining;
        struct pollfd acknowledgement = { ack[0], POLLIN, 0 };
        close(data[0]); close(start[1]); close(ack[1]);
        if (read_all(start[0], &marker, 1) != 0 || marker != 'S') _exit(81);
        while (nanosleep(&delay, &remaining) != 0) {
            if (errno != EINTR) _exit(82);
            delay = remaining;
        }
        if (kill(parent, SIGUSR1) != 0) _exit(83);
        if (poll(&acknowledgement, 1, 2000) != 1 ||
            !(acknowledgement.revents & POLLIN) ||
            read_all(ack[0], &marker, 1) != 0 || marker != 'A') _exit(84);
        if (write_all(data[1], "R", 1) != 0) _exit(85);
        close(data[1]); close(start[0]); close(ack[0]);
        _exit(0);
    }
    close(data[1]); close(start[0]); close(ack[0]);
    if (write_all(start[1], "S", 1) != 0) {
        result = BAD("read-restart-child-start");
        goto done;
    }
    amount = openssh_probe_raw_read(data[0], &read_result_byte, 1);
    if (read_signal_count != 1 || read_context_bad) {
        result = outcome(FAIL, EPROTO, restart ? "read-restart-saved-svc-context" :
                         "read-eintr-saved-return-context");
        goto done;
    }
    if (restart ? (amount != 1 || read_result_byte != 'R') : (amount != -EINTR)) {
        result = outcome(FAIL, amount < 0 && amount >= -4095 ? (int)-amount : EPROTO,
                         restart ? "read-restart-real-replay" : "read-no-restart-real-eintr");
        goto done;
    }
    if (!restart && (read_all(data[0], &marker, 1) != 0 || marker != 'R')) {
        result = BAD("read-eintr-byte-still-pending");
        goto done;
    }
    if (wait_bounded(child, &status) != 0) {
        result = BAD("read-restart-child-deadline");
        goto done;
    }
    waited = 1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        result = outcome(FAIL, ECHILD, "read-restart-child-status");
done:
    if (!waited) {
        (void)kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    }
    close(data[0]); close(start[1]); close(ack[1]);
    read_ack_fd = -1;
    if (sigaction(SIGUSR1, &previous, NULL) != 0 ||
        sigprocmask(SIG_SETMASK, &original, NULL) != 0) {
        if (result.status == PASS) result = BAD("read-restart-restore-worker-signals");
    }
    return result;
}
#endif

static struct result read_restart_case(void)
{
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
    struct result result = read_restart_once(1);
    if (result.status != PASS) return result;
    return read_restart_once(0);
#else
    return outcome(BLOCKED, ENOSYS, "read-restart-signal-context-unavailable");
#endif
}

static struct result session_group_case(void)
{
    int channel[2], status;
    pid_t child, self = getpid();
    char marker;
    struct sigaction action, previous;
    struct result result;
    CHECK(setsid() == self, "setsid-create-isolated-session");
    EXPECT(getsid(0) == self && getpgid(0) == self, "setsid-publishes-session-and-group");
    errno = 0;
    EXPECT(setsid() == -1 && errno == EPERM, "setsid-group-leader-cannot-repeat");
    memset(&action, 0, sizeof(action)); action.sa_handler = SIG_IGN;
    CHECK(sigemptyset(&action.sa_mask) == 0 && sigaction(SIGTERM, &action, &previous) == 0,
          "group-kill-worker-ignore");
    CHECK(pipe2(channel, O_CLOEXEC) == 0, "group-kill-child-pipe");
    child = fork();
    CHECK(child >= 0, "group-kill-fork");
    if (child == 0) {
        sigset_t unblocked;
        struct timespec pause = { 0, 10000000 };
        unsigned ticks;
        close(channel[0]);
        action.sa_handler = SIG_DFL;
        if (sigaction(SIGTERM, &action, NULL) != 0 || sigemptyset(&unblocked) != 0 ||
            sigaddset(&unblocked, SIGTERM) != 0 ||
            sigprocmask(SIG_UNBLOCK, &unblocked, NULL) != 0) _exit(94);
        if (write_all(channel[1], "G", 1) != 0) _exit(95);
        close(channel[1]);
        for (ticks = 0; ticks < 200; ticks++) (void)nanosleep(&pause, NULL);
        _exit(96); /* A returned group signal must have terminated this child. */
    }
    close(channel[1]);
    if (read_all(channel[0], &marker, 1) != 0 || marker != 'G') {
        result = child_failure(child, "group-kill-child-ready");
        close(channel[0]);
        return result;
    }
    close(channel[0]);
    if (kill(0, SIGTERM) != 0) return child_failure(child, "group-kill-send");
    if (wait_bounded(child, &status) != 0) return child_failure(child, "group-kill-child-deadline");
    EXPECT(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM, "group-kill-real-child-termination");
    CHECK(sigaction(SIGTERM, &previous, NULL) == 0, "group-kill-restore-worker-handler");
    return outcome(PASS, 0, NULL);
}

static struct result fork_exec_case(const char *self)
{
    int data[2], errors[2], error = 0;
    pid_t child, parent = getpid();
    volatile unsigned private_value = 0x13579u;
    struct { pid_t pid; pid_t parent; uint32_t marker; } receipt;
    ssize_t n;
    struct result result = ppoll_timer_case();
    if (result.status != PASS) return result;
    result = read_restart_case();
    if (result.status != PASS) return result;
    CHECK(pipe(data) == 0, "exec-data-pipe");
    CHECK(pipe2(errors, O_CLOEXEC) == 0, "exec-error-pipe");
    child = fork();
    CHECK(child >= 0, "fork");
    if (child == 0) {
        char data_arg[24], close_arg[24];
        char *args[] = { (char *)self, "--exec-child", data_arg, close_arg,
                         "argument with spaces", NULL };
        char *env[] = { "CYXIA_OPENSSH_EXEC=exact-environment", NULL };
        close(data[0]); close(errors[0]);
        private_value = 0x24680u;
        snprintf(data_arg, sizeof(data_arg), "%d", data[1]);
        snprintf(close_arg, sizeof(close_arg), "%d", errors[1]);
        execve(self, args, env);
        error = errno;
        (void)write_all(errors[1], &error, sizeof(error));
        _exit(126);
    }
    close(data[1]); close(errors[1]);
    do { n = read(errors[0], &error, sizeof(error)); } while (n < 0 && errno == EINTR);
    close(errors[0]);
    if (n != 0) {
        int ignored;
        while (waitpid(child, &ignored, 0) < 0 && errno == EINTR) {}
        close(data[0]);
        return outcome(FAIL, n == (ssize_t)sizeof(error) ? error : EIO, "execve");
    }
    if (read_all(data[0], &receipt, sizeof(receipt)) < 0) {
        struct result result = child_failure(child, "exec-receipt");
        close(data[0]);
        return result;
    }
    close(data[0]);
    CHECK(wait_exact(child, 37) == 0, "exec-wait-status");
    EXPECT(receipt.pid == child && receipt.parent == parent &&
           receipt.marker == 0x53534831u && private_value == 0x13579u,
           "fork-memory-or-exec-identity");
    // Start the separate process-group experiment only after exec's child was
    // reaped, so an arbitrary --self never escapes the supervisor's group.
    return session_group_case();
}

static struct result scm_receiver(int socket)
{
    union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof(int))]; } control;
    struct msghdr message;
    struct iovec vector;
    struct cmsghdr *header;
    char marker, closed, content[7];
    int received;
    memset(&message, 0, sizeof(message));
    memset(&control, 0, sizeof(control));
    vector.iov_base = &marker; vector.iov_len = 1;
    message.msg_iov = &vector; message.msg_iovlen = 1;
    message.msg_control = control.bytes; message.msg_controllen = sizeof(control.bytes);
    CHECK(recvmsg(socket, &message, MSG_CMSG_CLOEXEC) == 1, "recvmsg-rights");
    header = CMSG_FIRSTHDR(&message);
    EXPECT(marker == 'F' && !(message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) &&
           header != NULL && header->cmsg_level == SOL_SOCKET &&
           header->cmsg_type == SCM_RIGHTS && header->cmsg_len == CMSG_LEN(sizeof(int)),
           "rights-envelope");
    memcpy(&received, CMSG_DATA(header), sizeof(received));
    CHECK(received >= 0, "received-fd");
    /* The sender sends this byte only after close(file) has completed. */
    CHECK(read_all(socket, &closed, 1) == 0, "sender-close-receipt");
    EXPECT(closed == 'C', "sender-close-receipt-bytes");
    EXPECT((fcntl(received, F_GETFD) & FD_CLOEXEC) != 0, "received-cloexec");
    CHECK(read_all(received, content, sizeof(content)) == 0, "received-fd-read");
    EXPECT(memcmp(content, "ssh-fd!", sizeof(content)) == 0, "rights-shared-offset");
    CHECK(close(received) == 0, "received-fd-close");
    return outcome(PASS, 0, NULL);
}

static struct result scm_case(const char *directory)
{
    char path[192], marker = 'F';
    int pair[2], file;
    pid_t child;
    struct result result;
    struct msghdr message;
    struct iovec vector;
    struct cmsghdr *header;
    union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof(int))]; } control;
    snprintf(path, sizeof(path), "%s/payload", directory);
    file = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CHECK(file >= 0, "rights-file");
    CHECK(write_all(file, "prefix:ssh-fd!", 14) == 0, "rights-file-write");
    CHECK(lseek(file, 7, SEEK_SET) == 7, "rights-file-offset");
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "rights-socketpair");
    child = fork();
    CHECK(child >= 0, "rights-fork");
    if (child == 0) {
        close(pair[0]); close(file);
        result = scm_receiver(pair[1]);
        (void)write_all(pair[1], &result, sizeof(result));
        close(pair[1]);
        _exit(39);
    }
    close(pair[1]);
    memset(&message, 0, sizeof(message)); memset(&control, 0, sizeof(control));
    vector.iov_base = &marker; vector.iov_len = 1;
    message.msg_iov = &vector; message.msg_iovlen = 1;
    message.msg_control = control.bytes; message.msg_controllen = sizeof(control.bytes);
    header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &file, sizeof(file));
    if (sendmsg(pair[0], &message, MSG_NOSIGNAL) != 1)
        return child_failure(child, "sendmsg-rights");
    if (close(file) != 0) return child_failure(child, "sender-close-rights");
    if (write_all(pair[0], "C", 1) != 0) return child_failure(child, "sender-close-ack");
    if (read_all(pair[0], &result, sizeof(result)) != 0)
        return child_failure(child, "rights-result");
    close(pair[0]);
    CHECK(wait_exact(child, 39) == 0, "rights-child-wait");
    return result;
}

static struct result random_case(void)
{
    unsigned char data[64];
    size_t filled = 0;
    unsigned attempts = 0;
    while (filled < sizeof(data) && attempts++ < 128) {
        ssize_t n = getrandom(data + filled, sizeof(data) - filled, 0);
        if (n < 0 && errno == EINTR) continue;
        CHECK(n > 0, "getrandom");
        EXPECT((size_t)n <= sizeof(data) - filled, "getrandom-length");
        filled += (size_t)n;
    }
    EXPECT(filled == sizeof(data), "getrandom-retry-bound");
    EXPECT(memcmp(data, data + 32, 32) != 0, "getrandom-repeated-block");
    memset(data, 0, sizeof(data));
    return outcome(PASS, 0, NULL);
}

static int ready(int fd, short events)
{
    struct pollfd item = { fd, events, 0 };
    int result;
    do { result = poll(&item, 1, 1500); } while (result < 0 && errno == EINTR);
    if (result == 0) { errno = ETIMEDOUT; return -1; }
    if (result < 0) return -1;
    if (!(item.revents & events)) { errno = EIO; return -1; }
    return 0;
}

static struct result tcp_case(void)
{
    int listener, client, accepted, error = 0;
    socklen_t length;
    struct sockaddr_in address, peer;
    char bytes[8];
    listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(listener >= 0, "tcp-socket");
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(listener, (struct sockaddr *)&address, sizeof(address)) == 0, "tcp-loopback-bind");
    CHECK(listen(listener, 1) == 0, "tcp-listen");
    length = sizeof(address);
    CHECK(getsockname(listener, (struct sockaddr *)&address, &length) == 0, "tcp-getsockname");
    EXPECT(length == sizeof(address) && address.sin_port != 0 &&
           address.sin_addr.s_addr == htonl(INADDR_LOOPBACK), "tcp-listen-address");
    client = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(client >= 0, "tcp-client-socket");
    if (connect(client, (struct sockaddr *)&address, sizeof(address)) < 0) {
        CHECK(errno == EINPROGRESS, "tcp-connect");
        CHECK(ready(client, POLLOUT) == 0, "tcp-connect-poll");
        length = sizeof(error);
        CHECK(getsockopt(client, SOL_SOCKET, SO_ERROR, &error, &length) == 0, "tcp-connect-error");
        if (error) return outcome(FAIL, error, "tcp-connect-completion");
    }
    CHECK(ready(listener, POLLIN) == 0, "tcp-listener-poll");
    length = sizeof(peer);
    accepted = accept4(listener, (struct sockaddr *)&peer, &length,
                       SOCK_NONBLOCK | SOCK_CLOEXEC);
    CHECK(accepted >= 0, "tcp-accept");
    EXPECT(length == sizeof(peer) && peer.sin_family == AF_INET &&
           peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK), "tcp-peer-address");
    CHECK(write_all(client, "cyx-ssh!", 8) == 0, "tcp-client-write");
    CHECK(ready(accepted, POLLIN) == 0, "tcp-server-read-poll");
    CHECK(read_all(accepted, bytes, sizeof(bytes)) == 0, "tcp-server-read");
    EXPECT(memcmp(bytes, "cyx-ssh!", 8) == 0, "tcp-request-bytes");
    CHECK(shutdown(client, SHUT_WR) == 0, "tcp-half-close");
    CHECK(ready(accepted, POLLIN) == 0, "tcp-eof-poll");
    EXPECT(read(accepted, bytes, 1) == 0, "tcp-half-close-eof");
    CHECK(write_all(accepted, "ssh-cyx!", 8) == 0, "tcp-server-write");
    CHECK(ready(client, POLLIN) == 0, "tcp-client-read-poll");
    CHECK(read_all(client, bytes, sizeof(bytes)) == 0, "tcp-client-read");
    EXPECT(memcmp(bytes, "ssh-cyx!", 8) == 0, "tcp-response-bytes");
    CHECK(close(accepted) == 0 && close(client) == 0 && close(listener) == 0, "tcp-close");
    return outcome(PASS, 0, NULL);
}

static struct result credentials_case(void)
{
    uid_t real_uid, effective_uid, saved_uid;
    gid_t real_gid, effective_gid, saved_gid, group = 0;
    if (geteuid() != 0) return outcome(BLOCKED, EPERM, "credentials-require-root-child");
    CHECK(setgroups(0, NULL) == 0, "clear-supplementary-groups");
    CHECK(setresgid(65534, 65534, 65534) == 0, "drop-all-gids");
    CHECK(setresuid(65534, 65534, 65534) == 0, "drop-all-uids");
    CHECK(getresuid(&real_uid, &effective_uid, &saved_uid) == 0, "getresuid-after-drop");
    CHECK(getresgid(&real_gid, &effective_gid, &saved_gid) == 0, "getresgid-after-drop");
    EXPECT(real_uid == 65534 && effective_uid == 65534 && saved_uid == 65534 &&
           real_gid == 65534 && effective_gid == 65534 && saved_gid == 65534,
           "credential-drop-must-change-all-identities");
    EXPECT(getgroups(0, NULL) == 0, "supplementary-groups-cleared");
    errno = 0;
    EXPECT(setuid(0) == -1 && errno == EPERM, "root-uid-must-not-return");
    errno = 0;
    EXPECT(setgid(0) == -1 && errno == EPERM, "root-gid-must-not-return");
    errno = 0;
    EXPECT(seteuid(0) == -1 && errno == EPERM, "effective-root-must-not-return");
    errno = 0;
    EXPECT(setegid(0) == -1 && errno == EPERM, "effective-root-group-must-not-return");
    errno = 0;
    EXPECT(setgroups(1, &group) == -1 && errno == EPERM, "groups-must-not-return");
    return outcome(PASS, 0, NULL);
}

static struct result chroot_case(const char *directory)
{
    char jail[192], inside[208], outside[208], cwd[32], marker;
    int fd;
    if (geteuid() != 0) return outcome(BLOCKED, EPERM, "chroot-requires-root-child");
    snprintf(jail, sizeof(jail), "%s/jail", directory);
    snprintf(inside, sizeof(inside), "%s/inside", jail);
    snprintf(outside, sizeof(outside), "%s/outside", directory);
    CHECK(mkdir(jail, 0700) == 0, "jail-directory");
    fd = open(inside, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CHECK(fd >= 0, "jail-inside-file");
    CHECK(write_all(fd, "I", 1) == 0 && close(fd) == 0, "jail-inside-write");
    fd = open(outside, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CHECK(fd >= 0, "jail-outside-file");
    CHECK(write_all(fd, "O", 1) == 0 && close(fd) == 0, "jail-outside-write");
    CHECK(chroot(jail) == 0, "chroot");
    CHECK(chdir("/") == 0, "chroot-chdir");
    CHECK(getcwd(cwd, sizeof(cwd)) != NULL, "chroot-getcwd");
    EXPECT(strcmp(cwd, "/") == 0, "chroot-root-path");
    fd = open("/inside", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0, "chroot-inside-visible");
    CHECK(read_all(fd, &marker, 1) == 0 && close(fd) == 0, "chroot-inside-read");
    EXPECT(marker == 'I', "chroot-inside-bytes");
    errno = 0;
    EXPECT(open("/outside", O_RDONLY) == -1 && errno == ENOENT, "chroot-outside-hidden");
    errno = 0;
    EXPECT(open("../../outside", O_RDONLY) == -1 && errno == ENOENT, "chroot-parent-clamped");
    errno = 0;
    EXPECT(open(outside, O_RDONLY) == -1 && errno == ENOENT, "chroot-old-absolute-hidden");
    return outcome(PASS, 0, NULL);
}

static volatile sig_atomic_t file_limit_signal;
static void on_file_limit(int signal_number) { file_limit_signal = signal_number; }

static struct result ramfs_write_case(int file)
{
#if defined(__linux__) && defined(SYS_write)
    static unsigned char payload[3073], observed[3073];
    struct stat status;
    struct rlimit partial = { 2050, 2050 };
    size_t i;
    for (i = 0; i < sizeof(payload); i++) payload[i] = (unsigned char)(i * 17u);
    /* Deliberately one raw syscall, never write_all or a libc retry loop. */
    EXPECT(syscall(SYS_write, file, payload, sizeof(payload)) == (long)sizeof(payload),
           "ramfs-write-3073-one-syscall");
    EXPECT(lseek(file, 0, SEEK_CUR) == (off_t)sizeof(payload), "ramfs-write-3073-offset");
    CHECK(fstat(file, &status) == 0, "ramfs-write-3073-stat");
    EXPECT(S_ISREG(status.st_mode) && status.st_size == (off_t)sizeof(payload),
           "ramfs-write-3073-size");
    CHECK(lseek(file, 0, SEEK_SET) == 0 && read_all(file, observed, sizeof(observed)) == 0,
          "ramfs-write-3073-readback");
    EXPECT(memcmp(payload, observed, sizeof(payload)) == 0, "ramfs-write-3073-binary-bytes");

    CHECK(lseek(file, 0, SEEK_SET) == 0, "ramfs-write-fault-seek");
    errno = 0;
    EXPECT(syscall(SYS_write, file, (void *)(uintptr_t)1, sizeof(payload)) == -1 && errno == EFAULT,
           "ramfs-write-invalid-range-fault");
    EXPECT(lseek(file, 0, SEEK_CUR) == 0, "ramfs-write-fault-no-offset-change");
    CHECK(fstat(file, &status) == 0, "ramfs-write-fault-stat");
    EXPECT(status.st_size == (off_t)sizeof(payload), "ramfs-write-fault-no-size-change");
    CHECK(read_all(file, observed, sizeof(observed)) == 0, "ramfs-write-fault-readback");
    EXPECT(memcmp(payload, observed, sizeof(payload)) == 0, "ramfs-write-fault-no-byte-change");

    CHECK(setrlimit(RLIMIT_FSIZE, &partial) == 0, "ramfs-write-fsize-partial-limit");
    CHECK(lseek(file, 0, SEEK_SET) == 0, "ramfs-write-fsize-partial-seek");
    for (i = 0; i < sizeof(payload); i++) payload[i] ^= 0x5a;
    file_limit_signal = 0;
    EXPECT(syscall(SYS_write, file, payload, sizeof(payload)) == 2050,
           "ramfs-write-fsize-real-short-write");
    EXPECT(file_limit_signal == 0 && lseek(file, 0, SEEK_CUR) == 2050,
           "ramfs-write-fsize-partial-offset-no-signal");
    errno = 0;
    EXPECT(syscall(SYS_write, file, payload, 1) == -1 && errno == EFBIG && file_limit_signal == SIGXFSZ,
           "ramfs-write-fsize-boundary-signal");
    file_limit_signal = 0;
    EXPECT(syscall(SYS_write, file, (void *)(uintptr_t)1, 0) == 0 && file_limit_signal == 0,
           "ramfs-write-zero-at-fsize-boundary");
    CHECK(fstat(file, &status) == 0, "ramfs-write-fsize-partial-stat");
    EXPECT(status.st_size == (off_t)sizeof(payload), "ramfs-write-fsize-preserves-old-suffix-size");
    CHECK(lseek(file, 0, SEEK_SET) == 0 && read_all(file, observed, sizeof(observed)) == 0,
          "ramfs-write-fsize-partial-readback");
    for (i = 0; i < sizeof(payload); i++) {
        unsigned char expected = (unsigned char)(i * 17u);
        if (i < 2050) expected ^= 0x5a;
        EXPECT(observed[i] == expected, "ramfs-write-fsize-preserves-old-suffix-bytes");
    }
    return outcome(PASS, 0, NULL);
#else
    (void)file;
    return outcome(BLOCKED, ENOSYS, "ramfs-write-raw-syscall-unavailable");
#endif
}

static struct result rlimit_case(const char *directory)
{
    int file, status, retained[2];
    pid_t unexpected;
    char path[192], marker;
    struct rlimit zero = { 0, 0 }, one = { 1, 1 }, actual;
    struct pollfd polls[2];
    struct sigaction action;
    struct result wide;
    snprintf(path, sizeof(path), "%s/limit-file", directory);
    file = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CHECK(file >= 0, "rlimit-file");
    CHECK(pipe2(retained, O_CLOEXEC) == 0, "rlimit-retained-pipe");
    /* With NOFILE=1, descriptor zero must already be occupied for new open
     * and dup to fail. Do not assume the caller supplied an open stdin.
     */
    if (fcntl(STDIN_FILENO, F_GETFD) == -1) {
        CHECK(errno == EBADF, "rlimit-stdin-status");
        CHECK(dup2(file, STDIN_FILENO) == STDIN_FILENO, "rlimit-occupy-stdin");
    }
    memset(&action, 0, sizeof(action)); action.sa_handler = on_file_limit;
    CHECK(sigemptyset(&action.sa_mask) == 0 && sigaction(SIGXFSZ, &action, NULL) == 0,
          "rlimit-signal-handler");
    wide = ramfs_write_case(file);
    if (wide.status != PASS) return wide;
    CHECK(setrlimit(RLIMIT_FSIZE, &zero) == 0, "setrlimit-fsize-zero");
    CHECK(getrlimit(RLIMIT_FSIZE, &actual) == 0, "getrlimit-fsize");
    EXPECT(actual.rlim_cur == 0 && actual.rlim_max == 0, "fsize-limit-effective");
    errno = 0;
    EXPECT(write(file, "X", 1) == -1 && errno == EFBIG && file_limit_signal == SIGXFSZ,
           "fsize-enforcement");
    /* OpenSSH 10.6p2 seccomp_filter sets NOFILE={1,1}, not zero: poll with
     * one entry must remain usable, even when the retained FD number is >1.
     * Only existing descriptors are used after this point, including the
     * supervisor's receipt pipe. No allocation is needed to report failure.
     */
    CHECK(setrlimit(RLIMIT_NOFILE, &one) == 0, "setrlimit-nofile-one");
    CHECK(getrlimit(RLIMIT_NOFILE, &actual) == 0, "getrlimit-nofile");
    EXPECT(actual.rlim_cur == 1 && actual.rlim_max == 1, "nofile-limit-effective");
    CHECK(write_all(retained[1], "L", 1) == 0, "nofile-retained-write");
    polls[0] = (struct pollfd){ retained[0], POLLIN, 0 };
    CHECK(poll(polls, 1, 0) == 1, "nofile-single-poll");
    EXPECT(polls[0].revents & POLLIN, "nofile-single-poll-readable");
    CHECK(read_all(retained[0], &marker, 1) == 0, "nofile-retained-read");
    EXPECT(marker == 'L', "nofile-retained-bytes");
    errno = 0;
    EXPECT(open(path, O_RDONLY) == -1 && errno == EMFILE, "nofile-new-open-denied");
    errno = 0;
    EXPECT(dup(retained[0]) == -1 && errno == EMFILE, "nofile-new-dup-denied");
    polls[0].revents = 0;
    polls[1] = polls[0];
    errno = 0;
    EXPECT(poll(polls, 2, 0) == -1 && errno == EINVAL, "nofile-multiple-poll-denied");
    CHECK(close(retained[0]) == 0 && close(retained[1]) == 0 && close(file) == 0,
          "rlimit-retained-close");
#ifdef RLIMIT_NPROC
    /* Root is exempt from Linux NPROC. Test the real non-root boundary after
     * the FSIZE/NOFILE checks, using only the already-open receipt descriptor.
     * The supervisor keeps its identity and remains able to remove our files.
     */
    if (geteuid() == 0) {
        CHECK(setgroups(0, NULL) == 0, "nproc-clear-groups");
        CHECK(setgid(65534) == 0, "nproc-drop-gid");
        CHECK(setuid(65534) == 0, "nproc-drop-uid");
        EXPECT(getuid() == 65534 && geteuid() == 65534 &&
               getgid() == 65534 && getegid() == 65534 && getgroups(0, NULL) == 0,
               "nproc-drop-identities-effective");
    }
    EXPECT(getuid() != 0 && geteuid() != 0, "nproc-non-root-required");
    CHECK(setrlimit(RLIMIT_NPROC, &zero) == 0, "setrlimit-nproc-zero");
    CHECK(getrlimit(RLIMIT_NPROC, &actual) == 0, "getrlimit-nproc");
    EXPECT(actual.rlim_cur == 0 && actual.rlim_max == 0, "nproc-limit-effective");
    errno = 0;
    unexpected = fork();
    if (unexpected == 0) _exit(0);
    if (unexpected > 0) {
        while (waitpid(unexpected, &status, 0) < 0 && errno == EINTR) {}
        return outcome(FAIL, EPROTO, "nproc-fork-not-denied");
    }
    EXPECT(errno == EAGAIN, "nproc-fork-errno");
#else
    (void)unexpected; (void)status;
    return outcome(BLOCKED, ENOSYS, "rlimit-nproc-unavailable");
#endif
    return outcome(PASS, 0, NULL);
}

#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
#if defined(__aarch64__)
#define PROBE_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#define PROBE_AUDIT_ARCH AUDIT_ARCH_X86_64
#endif

static int install_filter(struct sock_filter *filter, size_t count)
{
    struct sock_fprog program = {
        .len = (unsigned short)count, .filter = filter
    };
    if (count == 0 || count > 512) { errno = EINVAL; return -1; }
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

static struct result seccomp_effects(int denied_errno)
{
    const uint64_t magic = UINT64_C(0x0123456789abcdef);
    pid_t before = getpid();
    CHECK(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1, "seccomp-nnp-readback");
    CHECK(prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == SECCOMP_MODE_FILTER, "seccomp-mode-readback");
    errno = 0;
    EXPECT(syscall(SYS_getppid) == -1 && errno == denied_errno, "seccomp-denied-syscall-effect");
    EXPECT(syscall(SYS_getpid) == before && before > 0, "seccomp-allowed-syscall-effect");
    /* ERRNO(0) must skip execution and return zero. The selected sixth raw
     * argument spans two BPF loads; a neighboring value must remain allowed.
     */
    errno = 0;
    EXPECT(syscall(SYS_getpgid, 0L, 0L, 0L, 0L, 0L, magic) == 0 && errno == 0,
           "seccomp-errno-zero-sixth-argument");
    EXPECT(syscall(SYS_getpgid, 0L, 0L, 0L, 0L, 0L, magic ^ 1) > 0,
           "seccomp-sixth-argument-no-overmatch");
    errno = 0;
    EXPECT(syscall(SYS_getsid, 0L) == -1 && errno == 4095, "seccomp-errno-clamp-wire-value");
    errno = 0;
    EXPECT(prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0) == -1 && errno == EINVAL,
           "seccomp-nnp-irreversible");
    return outcome(PASS, 0, NULL);
}

static struct result seccomp_reject_malformed(void)
{
    struct sock_filter bad[][2] = {
        { BPF_STMT(BPF_JMP | BPF_JA, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) },
        { BPF_STMT(BPF_ALU | BPF_DIV | BPF_K, 0), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) },
        { BPF_STMT(BPF_LD | BPF_W | BPF_MEM, BPF_MEMWORDS), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) },
        { BPF_STMT(BPF_LD | BPF_W | BPF_MEM, 0), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) },
    };
    static const char *const stages[] = {
        "seccomp-reject-outside-jump", "seccomp-reject-zero-divisor",
        "seccomp-reject-outside-memory", "seccomp-reject-uninitialized-memory"
    };
    size_t i;
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        errno = 0;
        EXPECT(install_filter(bad[i], 2) == -1 && errno == EINVAL, stages[i]);
    }
    errno = 0;
    EXPECT(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, NULL) == -1 && errno == EFAULT,
           "seccomp-reject-bad-user-pointer");
    /* A failed installation must leave all earlier filters effective. */
    return seccomp_effects(EACCES);
}

/* Every nested experiment is sequential: supervisor + worker + one child.
 * The child's two-second bound leaves time for cleanup inside the outer
 * five-second case deadline. Exec uses one additional unpublished OS slot.
 */
static struct result seccomp_trigger_kill(uint32_t action, int wrong_arch)
{
    struct sigaction ignored;
    sigset_t blocked;
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PROBE_AUDIT_ARCH ^ (unsigned)wrong_arch, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, action),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, action),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    memset(&ignored, 0, sizeof(ignored)); ignored.sa_handler = SIG_IGN;
    CHECK(sigemptyset(&ignored.sa_mask) == 0 && sigaction(SIGSYS, &ignored, NULL) == 0,
          "seccomp-kill-ignore-signal");
    CHECK(sigemptyset(&blocked) == 0 && sigaddset(&blocked, SIGSYS) == 0 &&
          sigprocmask(SIG_BLOCK, &blocked, NULL) == 0, "seccomp-kill-block-signal");
    CHECK(install_filter(filter, sizeof(filter) / sizeof(filter[0])) == 0,
          "seccomp-install-kill-filter");
    (void)syscall(SYS_getppid);
    return outcome(FAIL, EPROTO, "seccomp-kill-returned-to-user");
}

static struct result seccomp_kill_case(uint32_t action, int wrong_arch)
{
    int channel[2], status;
    pid_t child;
    struct result result;
    CHECK(pipe2(channel, O_CLOEXEC | O_NONBLOCK) == 0, "seccomp-kill-pipe");
    child = fork();
    CHECK(child >= 0, "seccomp-kill-fork");
    if (child == 0) {
        close(channel[0]);
        result = seccomp_trigger_kill(action, wrong_arch);
        (void)write_all(channel[1], &result, sizeof(result));
        close(channel[1]);
        _exit(47);
    }
    close(channel[1]);
    if (wait_bounded(child, &status) != 0) {
        result = child_failure(child, "seccomp-kill-child-deadline");
    } else if (WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS) {
        result = outcome(PASS, 0, NULL);
    } else if (WIFEXITED(status) && WEXITSTATUS(status) == 47 &&
               read_all(channel[0], &result, sizeof(result)) == 0 && result.status == FAIL) {
        /* Preserve an actual installation/signal-setup errno from the child. */
    } else {
        result = outcome(FAIL, EPROTO, wrong_arch ? "seccomp-wrong-arch-not-sigsys" :
                         "seccomp-kill-thread-not-sigsys");
    }
    close(channel[0]);
    return result;
}

static struct result seccomp_exec_observations(pid_t expected_pid)
{
    struct result result = seccomp_effects(ENOSPC);
    unsigned long types[] = { AT_UID, AT_EUID, AT_GID, AT_EGID, AT_SECURE };
    unsigned long ids[] = { getuid(), geteuid(), getgid(), getegid(), 0 };
    size_t i;
    if (result.status != PASS) return result;
    EXPECT(getpid() == expected_pid, "seccomp-exec-preserves-pid");
#if defined(CYXIA_NATIVE_NO_DUMP) && CYXIA_NATIVE_NO_DUMP == 1
    EXPECT(prctl(PR_GET_DUMPABLE) == 0, "native-dump-policy-survives-exec");
#endif
    for (i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        unsigned long value;
        errno = 0;
        value = getauxval(types[i]);
        CHECK(errno == 0, "seccomp-exec-auxv-present");
        EXPECT(value == ids[i], "seccomp-exec-auxv-matches-credentials");
    }
    return outcome(PASS, 0, NULL);
}

static int seccomp_exec_child(int argc, char **argv)
{
    int channel, expected_pid;
    struct result result;
    if (argc != 5 || strcmp(argv[4], "inherited-filter-and-identity") ||
        getenv("CYXIA_OPENSSH_SECCOMP_EXEC") == NULL ||
        strcmp(getenv("CYXIA_OPENSSH_SECCOMP_EXEC"), "exact-environment")) return 90;
    channel = decimal_fd(argv[2]); expected_pid = decimal_fd(argv[3]);
    if (channel < 0 || expected_pid <= 0) return 91;
    result = seccomp_exec_observations((pid_t)expected_pid);
    if (write_all(channel, &result, sizeof(result)) != 0) return 92;
    close(channel);
    return 46;
}

static struct result seccomp_exec_prepare(const char *self, int channel)
{
    struct result result = seccomp_effects(EACCES);
    struct sock_filter child_filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSPC),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    char fd_arg[24], pid_arg[24];
    char *args[] = { (char *)self, "--seccomp-exec-child", fd_arg, pid_arg,
                     "inherited-filter-and-identity", NULL };
    char *env[] = { "CYXIA_OPENSSH_SECCOMP_EXEC=exact-environment", NULL };
    if (result.status != PASS) return result;
    /* This fourth filter belongs only to the child. A later parent check must
     * still see EACCES; exec must retain this newer ENOSPC result and NNP.
     */
    CHECK(install_filter(child_filter, sizeof(child_filter) / sizeof(child_filter[0])) == 0,
          "seccomp-fork-child-add-filter");
    result = seccomp_effects(ENOSPC);
    if (result.status != PASS) return result;
    if (geteuid() == 0) {
        CHECK(setgroups(0, NULL) == 0, "seccomp-exec-clear-groups");
        CHECK(setresgid(65534, 65534, 65534) == 0, "seccomp-exec-drop-gids");
        CHECK(setresuid(65534, 65534, 65534) == 0, "seccomp-exec-drop-uids");
    }
    EXPECT(getuid() != 0 && geteuid() != 0, "seccomp-exec-non-root-required");
    snprintf(fd_arg, sizeof(fd_arg), "%d", channel);
    snprintf(pid_arg, sizeof(pid_arg), "%ld", (long)getpid());
    execve(self, args, env);
    return BAD("seccomp-execve");
}

static struct result seccomp_fork_exec(const char *self)
{
    int channel[2], status;
    pid_t child;
    struct result result;
    /* The one result FD deliberately survives exec; the outer supervisor FD
     * is CLOEXEC and cannot be mistaken for this inner receipt.
     */
    CHECK(pipe2(channel, O_NONBLOCK) == 0, "seccomp-exec-pipe");
    child = fork();
    CHECK(child >= 0, "seccomp-inheritance-fork");
    if (child == 0) {
        close(channel[0]);
        result = seccomp_exec_prepare(self, channel[1]);
        (void)write_all(channel[1], &result, sizeof(result));
        close(channel[1]);
        _exit(46);
    }
    close(channel[1]);
    if (wait_bounded(child, &status) != 0) {
        result = child_failure(child, "seccomp-exec-child-deadline");
    } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 46) {
        result = outcome(FAIL, ECHILD, "seccomp-exec-child-status");
    } else if (read_all(channel[0], &result, sizeof(result)) != 0) {
        result = BAD("seccomp-exec-receipt");
    }
    close(channel[0]);
    if (result.status != PASS) return result;
    return seccomp_effects(EACCES);
}
#endif

#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
static struct result dumpability_controls(void)
{
    const unsigned long unused = 0xa5a55a5a12345678UL;
    CHECK(syscall(SYS_prctl, PR_SET_DUMPABLE, 0UL, unused, unused, unused, unused) == 0,
          "dump-disable-unused-registers");
    EXPECT(syscall(SYS_prctl, PR_GET_DUMPABLE, unused, unused, unused, unused, unused) == 0,
           "dump-get-disabled-unused-registers");
    CHECK(prctl(PR_SET_DUMPABLE, 0) == 0, "dump-disable-upstream-call-shape");
    errno = 0;
    EXPECT(syscall(SYS_prctl, PR_SET_DUMPABLE, 2UL, unused, unused, unused, unused) == -1 &&
           errno == EINVAL, "dump-invalid-value-rejected");
    EXPECT(prctl(PR_GET_DUMPABLE) == 0, "dump-rejection-preserves-disabled");
#if defined(CYXIA_NATIVE_NO_DUMP) && CYXIA_NATIVE_NO_DUMP == 1
    {
        uint64_t source = 0x8877665544332211ULL, destination = 0x1234567890abcdefULL;
        const uint64_t original = destination;
        struct iovec local = { &destination, sizeof(destination) };
        struct iovec remote = { &source, sizeof(source) };
        struct rlimit core, requested = { 1, 1 };
        errno = 0;
        EXPECT(prctl(PR_SET_DUMPABLE, 1) == -1 && errno == EPERM,
               "native-dump-enable-permanently-denied");
        EXPECT(prctl(PR_GET_DUMPABLE) == 0, "native-dump-enable-did-not-change-policy");
        CHECK(getrlimit(RLIMIT_CORE, &core) == 0, "native-core-limit-query");
        EXPECT(core.rlim_cur == 0 && core.rlim_max == 0, "native-core-limit-permanent-zero");
        errno = 0;
        EXPECT(setrlimit(RLIMIT_CORE, &requested) == -1 && errno == EPERM,
               "native-core-enable-denied");
        errno = 0;
        EXPECT(syscall(SYS_ptrace, (unsigned long)PTRACE_PEEKDATA, (long)getpid(),
                       &source, &destination) == -1 && errno == EPERM,
               "native-ptrace-memory-denied");
        EXPECT(destination == original, "native-ptrace-no-memory-effect");
        errno = 0;
        EXPECT(syscall(SYS_process_vm_readv, (long)getpid(), &local, 1UL,
                       &remote, 1UL, 0UL) == -1 && errno == EPERM,
               "native-process-vm-read-denied");
        EXPECT(destination == original, "native-process-vm-read-no-memory-effect");
        local.iov_base = &source;
        remote.iov_base = &destination;
        errno = 0;
        EXPECT(syscall(SYS_process_vm_writev, (long)getpid(), &local, 1UL,
                       &remote, 1UL, 0UL) == -1 && errno == EPERM,
               "native-process-vm-write-denied");
        EXPECT(destination == original && source == 0x8877665544332211ULL,
               "native-process-vm-write-no-memory-effect");
    }
#endif
    return outcome(PASS, 0, NULL);
}
#endif

static struct result seccomp_case(const char *self)
{
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
    /* This finite mechanism filter is not the upstream sshd allowlist. Three
     * worker filters plus one child filter fit the target's four/512 bounds.
     * SIGSYS experiments have core output disabled before either child starts.
     */
    struct rlimit no_core = { 0, 0 };
    struct result result;
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PROBE_AUDIT_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getsid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | SECCOMP_RET_DATA),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpgid, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[5]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x01234567, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[5])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x89abcdef, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_filter allow[] = { BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) };
    struct sock_filter newer[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    result = dumpability_controls();
    if (result.status != PASS) return result;
    CHECK(setrlimit(RLIMIT_CORE, &no_core) == 0, "seccomp-disable-core-output");
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "seccomp-no-new-privileges");
    CHECK(install_filter(filter, sizeof(filter) / sizeof(filter[0])) == 0,
          "seccomp-install-filter");
    filter[5].k = SECCOMP_RET_ALLOW;
    filter[13].k = SECCOMP_RET_ALLOW;
    result = seccomp_effects(EPERM); /* User buffer mutations cannot relax it. */
    if (result.status != PASS) return result;
    CHECK(install_filter(allow, 1) == 0, "seccomp-stack-allow");
    result = seccomp_effects(EPERM); /* A later ALLOW cannot relax a prior deny. */
    if (result.status != PASS) return result;
    CHECK(install_filter(newer, sizeof(newer) / sizeof(newer[0])) == 0, "seccomp-stack-errno");
    result = seccomp_effects(EACCES); /* Equal action priority uses newest data. */
    if (result.status != PASS) return result;
    result = seccomp_reject_malformed();
    if (result.status != PASS) return result;
    result = seccomp_fork_exec(self);
    if (result.status != PASS) return result;
    result = seccomp_kill_case(SECCOMP_RET_KILL_THREAD, 0);
    if (result.status != PASS) return result;
    result = seccomp_kill_case(SECCOMP_RET_KILL_PROCESS, 1);
    if (result.status != PASS) return result;
    return outcome(PASS, 0, NULL);
#else
    (void)self;
    return outcome(BLOCKED, ENOSYS, "seccomp-uapi-unavailable-for-architecture");
#endif
}

static const char *const cases[] = {
    "fork-exec", "scm-rights", "random", "tcp-listen", "credentials", "chroot", "rlimit", "seccomp"
};

static struct result dispatch(unsigned which, const char *self, const char *directory)
{
    switch (which) {
    case 0: return fork_exec_case(self);
    case 1: return scm_case(directory);
    case 2: return random_case();
    case 3: return tcp_case();
    case 4: return credentials_case();
    case 5: return chroot_case(directory);
    case 6: return rlimit_case(directory);
    case 7: return seccomp_case(self);
    default: return outcome(FAIL, EINVAL, "unknown-case");
    }
}

static void cleanup_directory(const char *directory)
{
    char path[224];
    static const char *const names[] = { "payload", "limit-file", "jail/inside", "outside" };
    unsigned i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", directory, names[i]);
        (void)unlink(path);
    }
    snprintf(path, sizeof(path), "%s/jail", directory);
    (void)rmdir(path); (void)rmdir(directory);
}

/* This mode is driven by a real SSH PTY, not the prerequisite supervisor.
 * All markers describe checked target behavior. Authentication, the shell's
 * identity and matching native process exits are checked by the host runner.
 */
static volatile sig_atomic_t pty_interrupts, pty_resizes;

static void pty_signal_seen(int number)
{
    if (number == SIGINT) ++pty_interrupts;
    if (number == SIGWINCH) ++pty_resizes;
}

static int pty_failure(const char *stage)
{
    fprintf(stderr, "CYXIA_SSH_PTY_ERROR stage=%s errno=%d\n", stage, errno);
    return 1;
}

static int pty_nonce_valid(const char *nonce)
{
    unsigned i;
    if (strlen(nonce) != 32) return 0;
    for (i = 0; i < 32; ++i)
        if (!((nonce[i] >= '0' && nonce[i] <= '9') ||
              (nonce[i] >= 'a' && nonce[i] <= 'f'))) return 0;
    return 1;
}

static int pty_wait_signal(volatile sig_atomic_t *seen)
{
    unsigned tick;
    struct timespec delay = { 0, 100000000 };
    for (tick = 0; tick < 100; ++tick) {
        struct pollfd input = { STDIN_FILENO, POLLIN, 0 };
        int result;
        if (*seen == 1) return 0;
        if (*seen != 0) { errno = EPROTO; return -1; }
        result = ppoll(&input, 1, &delay, NULL);
        if (result < 0 && errno != EINTR) return -1;
        if (result > 0) { errno = EPROTO; return -1; }
    }
    errno = ETIMEDOUT;
    return -1;
}

static int pty_child_failure(pid_t child, int release, int progress, const char *stage)
{
    int error = errno, status;
    close(release);
    close(progress);
    kill(child, SIGKILL);
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    errno = error;
    return pty_failure(stage);
}

static int pty_session(int argc, char **argv)
{
    const char *nonce, *name;
    char tty_path[64], input[160], expected[160];
    struct stat descriptor, path, reopened;
    struct termios modes;
    struct winsize window;
    struct sigaction action;
    pid_t shell, pid, sid, group, isolated;
    int original_flags, fresh, second, child_status, resume[2], progress[2];
    ssize_t received;
    if (argc != 3 || !pty_nonce_valid(argv[2])) {
        errno = EINVAL;
        return pty_failure("arguments");
    }
    nonce = argv[2];
    setvbuf(stdout, NULL, _IONBF, 0);
    pid = getpid(); shell = getppid(); sid = getsid(0); group = getpgrp();
    if (getuid() != 1000 || geteuid() != 1000 || getgid() != 1000 || getegid() != 1000)
        return pty_failure("ordinary-identity");
    if (!isatty(0) || !isatty(1) || !isatty(2) || pid != group || sid != shell ||
        tcgetpgrp(0) != group || tcgetsid(0) != sid)
        return pty_failure("foreground-session");
    name = ttyname(0);
    if (!name || strlen(name) >= sizeof(tty_path) || strncmp(name, "/dev/pts/", 9))
        return pty_failure("ttyname");
    strcpy(tty_path, name);
    if (!tty_path[9] || strspn(tty_path + 9, "0123456789") != strlen(tty_path + 9))
        return pty_failure("ttyname-digits");
    if (fstat(0, &descriptor) || stat(tty_path, &path) || !S_ISCHR(descriptor.st_mode) ||
        !S_ISCHR(path.st_mode) || descriptor.st_ino != path.st_ino ||
        descriptor.st_rdev != path.st_rdev || descriptor.st_uid != 1000 ||
        descriptor.st_gid != 1000 || path.st_uid != 1000 || path.st_gid != 1000 ||
        (descriptor.st_mode & 0777) != 0600 || (path.st_mode & 0777) != 0600)
        return pty_failure("slave-metadata");
    original_flags = fcntl(0, F_GETFL);
    fresh = open("/dev/tty", O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (original_flags < 0 || fresh < 0 || fstat(fresh, &reopened) ||
        !S_ISCHR(reopened.st_mode) || !(fcntl(fresh, F_GETFL) & O_NONBLOCK) ||
        fcntl(0, F_GETFL) != original_flags)
        return pty_failure("ctty-fresh-open-description");
    second = open("/dev/tty", O_WRONLY | O_NOCTTY);
    if (second < 0 || (fcntl(second, F_GETFL) & O_ACCMODE) != O_WRONLY ||
        (fcntl(second, F_GETFL) & O_NONBLOCK) || fcntl(fresh, F_SETFL, 0) ||
        fcntl(0, F_GETFL) != original_flags || close(second) || close(fresh))
        return pty_failure("ctty-independent-flags");
    if (tcgetattr(0, &modes) ||
        (modes.c_iflag & (ICRNL | IGNCR | INLCR | IXON)) != ICRNL ||
        (modes.c_oflag & (OPOST | ONLCR)) != (OPOST | ONLCR) ||
        (modes.c_lflag & (ICANON | ISIG | ECHO | ECHOE | ECHOK | ECHOCTL)) !=
            (ICANON | ISIG | ECHO | ECHOE | ECHOK | ECHOCTL) ||
        modes.c_cc[VINTR] != 3 || modes.c_cc[VERASE] != 8 || modes.c_cc[VEOF] != 4 ||
        cfgetispeed(&modes) != B19200 || cfgetospeed(&modes) != B19200 ||
        ioctl(0, TIOCGWINSZ, &window) || window.ws_row != 24 || window.ws_col != 80)
        return pty_failure("negotiated-modes-and-size");
    /* An inherited slave descriptor is not permission to steal another
     * session's controlling terminal. This child never changes the parent SID.
     */
    if (pipe2(resume, O_CLOEXEC)) return pty_failure("isolation-resume-pipe");
    if (pipe2(progress, O_CLOEXEC | O_NONBLOCK)) {
        close(resume[0]); close(resume[1]);
        return pty_failure("isolation-progress-pipe");
    }
    isolated = fork();
    if (isolated < 0) {
        close(resume[0]); close(resume[1]); close(progress[0]); close(progress[1]);
        return pty_failure("isolation-fork");
    }
    if (isolated == 0) {
        char release;
        close(resume[1]);
        close(progress[0]);
        if (setsid() != getpid()) _exit(71);
        errno = 0;
        if (ioctl(0, TIOCSCTTY, 0) != -1 || errno != EPERM) _exit(72);
        errno = 0;
        fresh = open("/dev/tty", O_RDWR | O_NOCTTY);
        if (fresh != -1 || errno != ENXIO) _exit(73);
        /* SIGCONT must resume even when its user disposition is ignored. */
        if (signal(SIGCONT, SIG_IGN) == SIG_ERR || raise(SIGSTOP)) _exit(74);
        if (write_all(progress[1], "R", 1)) _exit(76);
        close(progress[1]);
        if (read_all(resume[0], &release, 1) || release != 'X') _exit(75);
        close(resume[0]);
        _exit(0);
    }
    close(resume[0]);
    close(progress[1]);
    /* The resume pipe keeps the child alive until the continued notification
     * has actually been consumed; a fast exit cannot replace that evidence.
     */
    /* The positive PID also synchronizes with setsid: a negative group wait
     * before the child creates its group would legitimately return ECHILD. */
    do fresh = waitpid(isolated, &child_status, WUNTRACED); while (fresh < 0 && errno == EINTR);
    if (fresh != isolated || !WIFSTOPPED(child_status) || WSTOPSIG(child_status) != SIGSTOP)
        return pty_child_failure(isolated, resume[1], progress[0], "isolated-group-stop-wait");
    /* Let the scheduler run while the parent waits: the instruction after
     * SIGSTOP must not write progress until a real SIGCONT resumes the child.
     */
    struct pollfd stopped_progress = { progress[0], POLLIN, 0 };
    do fresh = poll(&stopped_progress, 1, 50); while (fresh < 0 && errno == EINTR);
    if (fresh != 0)
        return pty_child_failure(isolated, resume[1], progress[0], "isolated-no-progress-while-stopped");
    errno = 0;
    if (read(progress[0], input, 1) != -1 || errno != EAGAIN)
        return pty_child_failure(isolated, resume[1], progress[0], "isolated-stopped-progress-empty");
    if (kill(isolated, SIGCONT))
        return pty_child_failure(isolated, resume[1], progress[0], "isolated-group-continue");
    do fresh = waitpid(-isolated, &child_status, WCONTINUED); while (fresh < 0 && errno == EINTR);
    if (fresh != isolated || !WIFCONTINUED(child_status))
        return pty_child_failure(isolated, resume[1], progress[0], "isolated-group-continued-wait");
    stopped_progress.revents = 0;
    do fresh = poll(&stopped_progress, 1, 1000); while (fresh < 0 && errno == EINTR);
    if (fresh != 1 || !(stopped_progress.revents & POLLIN) ||
        read(progress[0], input, 1) != 1 || input[0] != 'R')
        return pty_child_failure(isolated, resume[1], progress[0], "isolated-real-progress-after-continue");
    if (write_all(resume[1], "X", 1))
        return pty_child_failure(isolated, resume[1], progress[0], "isolated-group-resume-release");
    close(resume[1]);
    close(progress[0]);
    do fresh = waitpid(isolated, &child_status, 0); while (fresh < 0 && errno == EINTR);
    if (fresh != isolated || !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0 ||
        tcgetpgrp(0) != group || tcgetsid(0) != sid)
        return pty_failure("foreign-session-isolation");
    errno = 0;
    if (waitpid(isolated, &child_status, WNOHANG) != -1 || errno != ECHILD)
        return pty_failure("isolated-child-reaped-once");
    memset(&action, 0, sizeof(action));
    action.sa_handler = pty_signal_seen;
    if (sigemptyset(&action.sa_mask) || sigaction(SIGINT, &action, NULL) ||
        sigaction(SIGWINCH, &action, NULL)) return pty_failure("signal-handlers");
    printf("CYXIA_SSH_PTY_READY nonce=%s uid=%lu gid=%lu pid=%ld ppid=%ld sid=%ld "
           "pgrp=%ld foreground=%ld tty=%s rows=%u cols=%u erase=%u "
           "ispeed_code=%u ospeed_code=%u isolated_pid=%ld\n",
           nonce, (unsigned long)geteuid(), (unsigned long)getegid(), (long)pid, (long)shell,
           (long)sid, (long)group, (long)tcgetpgrp(0), tty_path,
           window.ws_row, window.ws_col, modes.c_cc[VERASE],
           (unsigned)cfgetispeed(&modes), (unsigned)cfgetospeed(&modes), (long)isolated);
    snprintf(expected, sizeof(expected), "PTY_EDIT_%s_hello\n", nonce);
    do received = read(0, input, sizeof(input)); while (received < 0 && errno == EINTR);
    if (received != (ssize_t)strlen(expected) || memcmp(input, expected, strlen(expected)))
        return pty_failure("canonical-input-and-erase");
    printf("CYXIA_SSH_PTY_LINE nonce=%s bytes=%ld\n", nonce, (long)received);
    printf("CYXIA_SSH_PTY_INT_READY nonce=%s\n", nonce);
    if (pty_wait_signal(&pty_interrupts)) return pty_failure("foreground-interrupt");
    printf("\nCYXIA_SSH_PTY_INT nonce=%s count=%d\n", nonce, (int)pty_interrupts);
    pty_resizes = 0;
    printf("CYXIA_SSH_PTY_WINCH_READY nonce=%s\n", nonce);
    if (pty_wait_signal(&pty_resizes) || ioctl(0, TIOCGWINSZ, &window) ||
        window.ws_row != 31 || window.ws_col != 97 || pty_interrupts != 1)
        return pty_failure("window-change-signal-and-size");
    printf("CYXIA_SSH_PTY_WINCH nonce=%s count=%d rows=%u cols=%u\n", nonce,
           (int)pty_resizes, window.ws_row, window.ws_col);
    printf("CYXIA_SSH_PTY_EOF_READY nonce=%s\n", nonce);
    do received = read(0, input, sizeof(input)); while (received < 0 && errno == EINTR);
    if (received != 0) return pty_failure("canonical-eof");
    printf("CYXIA_SSH_PTY_EOF nonce=%s bytes=0\n", nonce);
    printf("CYXIA_SSH_PTY_DONE nonce=%s pid=%ld\n", nonce, (long)pid);
    return 0;
}

int main(int argc, char **argv)
{
    const char *selected = NULL, *self = NULL;
    unsigned which, ticks;
    int i, channel[2], child_status = 0, directory_owned = 0;
    pid_t child = -1, waited = 0;
    char directory[96] = { 0 };
    struct result result = outcome(FAIL, EINVAL, "arguments");
    struct timespec pause = { 0, 10000000 };
    if (argc > 1 && !strcmp(argv[1], "--exec-child")) return exec_child(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "--pty-session")) return pty_session(argc, argv);
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
    if (argc > 1 && !strcmp(argv[1], "--seccomp-exec-child")) return seccomp_exec_child(argc, argv);
#endif
    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--case") && !selected && i + 1 < argc) selected = argv[++i];
        else if (!strcmp(argv[i], "--self") && !self && i + 1 < argc) self = argv[++i];
        else { fputs("usage: openssh-probe --case NAME [--self ABSOLUTE-PATH]\n", stderr); return FAIL; }
    }
    for (which = 0; which < sizeof(cases) / sizeof(cases[0]); which++)
        if (selected && !strcmp(selected, cases[which])) break;
    if (which == sizeof(cases) / sizeof(cases[0]) ||
        ((which == 0 || which == 7) && (!self || self[0] != '/'))) {
        fputs("unknown case or missing absolute --self for fork-exec/seccomp\n", stderr);
        return FAIL;
    }
    /* No random filename dependency: mkdir(O_EXCL semantics) rejects a prior
     * path. A bounded suffix search tolerates the target rebooting with PID 1.
     */
    if (which == 1 || which == 5 || which == 6) {
        for (ticks = 0; ticks < 16; ticks++) {
            snprintf(directory, sizeof(directory), "/tmp/openssh-probe-%ld-%u", (long)getpid(), ticks);
            if (mkdir(directory, 0700) == 0) { directory_owned = 1; break; }
            if (errno != EEXIST) { result = BAD("temporary-directory"); goto report; }
        }
        if (ticks == 16) { result = outcome(FAIL, EEXIST, "temporary-directory-bound"); directory[0] = 0; goto report; }
    }
    /* A missing receipt must not block on an inherited grandchild FD after
     * the worker has already exited. The result fits one atomic pipe write.
     */
    if (pipe2(channel, O_CLOEXEC | O_NONBLOCK) < 0) { result = BAD("supervisor-pipe"); goto report; }
    child = fork();
    if (child < 0) { result = BAD("supervisor-fork"); close(channel[0]); close(channel[1]); goto report; }
    if (child == 0) {
        close(channel[0]);
        result = dispatch(which, self, directory);
        if (write_all(channel[1], &result, sizeof(result)) < 0) _exit(125);
        close(channel[1]);
        _exit(result.status);
    }
    close(channel[1]);
    for (ticks = 0; ticks < 500; ticks++) {
        waited = waitpid(child, &child_status, WNOHANG);
        if (waited == child) break;
        if (waited < 0 && errno != EINTR) break;
        (void)nanosleep(&pause, NULL);
    }
    if (waited != child) {
        int error = waited < 0 ? errno : ETIMEDOUT;
        (void)kill(child, SIGKILL);
        while (waitpid(child, &child_status, 0) < 0 && errno == EINTR) {}
        result = outcome(FAIL, error, "child-deadline-or-wait");
    } else if (!WIFEXITED(child_status)) {
        result = outcome(FAIL, EINTR, "child-terminated-by-signal");
    } else if (read_all(channel[0], &result, sizeof(result)) < 0) {
        result = BAD("child-result-missing");
    } else if ((result.status != PASS && result.status != FAIL && result.status != BLOCKED) ||
               WEXITSTATUS(child_status) != result.status || result.error < 0 ||
               (result.status == PASS && result.error != 0)) {
        result = outcome(FAIL, EPROTO, "child-result-status-mismatch");
    }
    close(channel[0]);
report:
    if (directory_owned) cleanup_directory(directory);
    if (result.stage[0]) fprintf(stderr, "OPENSSH_PROBE_DETAIL stage=%.*s\n", 63, result.stage);
    printf("OPENSSH_PROBE case=%s status=%s errno=%d\n", cases[which],
           result.status == PASS ? "PASS" : result.status == BLOCKED ? "BLOCKED" : "FAIL",
           result.error);
    return result.status;
}
