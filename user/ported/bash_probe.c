/* Bash prerequisite semantic probes, not a libc implementation or emulation.
 *
 * Each --case performs real libc operations and fails on missing semantics.
 * Run in a dedicated writable test directory; exec/ofd create one exclusive file.
 * Resource bounds: one child, one four-byte file, one 8192-byte allocation,
 * at most four descriptors,
 * and at most sixteen retries for an interrupted wait. No TTY is required.
 *
 * --host-timeout enables a HOST_REFERENCE-only alarm watchdog. A CyxiaOS run
 * must use its independently bounded supervisor/runner; this program does not
 * assume that alarm/setitimer exists on the target. Target compilation and
 * native execution were NOT_RUN when this probe was introduced. Host PASS
 * records test-oracle behavior only, never CyxiaOS support.
 *
 * Usage: bash-probe --case fork-wait|exec|cloexec|ofd|pipe|signal
 *                   [--self /absolute/path/to/bash-probe] [--host-timeout 5]
 * --self is required for exec and cloexec. Internal self-exec modes are not
 * independent acceptance cases and must only be reached by their parent case.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *case_name = "cli";
static volatile sig_atomic_t delivered;
static volatile unsigned int image_word = 0x314159u;
static _Thread_local volatile unsigned int tls_word = 0x271828u;

static int fail(const char *step)
{
    int saved = errno;
    fprintf(stderr, "BASH_PROBE case=%s FAIL step=%s errno=%d\n", case_name, step, saved);
    return 1;
}

static int pass(void)
{
    if (printf("BASH_PROBE case=%s PASS\n", case_name) < 0 || fflush(stdout) != 0)
        return 1;
    return 0;
}

static int number(const char *text, unsigned long maximum, unsigned long *out)
{
    char *end;
    const char *p;
    unsigned long value;
    if (!text || !*text) return 0;
    for (p = text; *p; ++p)
        if (*p < '0' || *p > '9') return 0;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno || *end || value > maximum) return 0;
    *out = value;
    return 1;
}

static void host_deadline(int signum)
{
    (void)signum;
    _exit(124);
}

static void signal_handler(int signum)
{
    if (signum == SIGUSR1) ++delivered;
}

static int close_once(int *descriptor)
{
    int value = *descriptor;
    *descriptor = -1;
    return value < 0 ? 0 : close(value);
}

static pid_t wait_child(pid_t child, int *status)
{
    unsigned int attempt;
    for (attempt = 0; attempt < 16; ++attempt) {
        pid_t result = waitpid(child, status, 0);
        if (result >= 0 || errno != EINTR) return result;
    }
    errno = EINTR;
    return -1;
}

static int fork_wait_case(void)
{
    volatile unsigned int private_word = 0x13579u;
    unsigned char *allocation = malloc(8192);
    volatile unsigned char *heap = allocation;
    int status = -1, result = 1;
    pid_t parent = getpid();
    pid_t parent_group = getpgrp(), parent_session = getsid(0);
    pid_t child;
    if (!allocation) return fail("private-heap-allocation");
    if (parent <= 0 || parent_group <= 0 || parent_session <= 0) {
        fail("parent-process-identity"); goto out;
    }
    heap[0] = 0x12; heap[4096] = 0x34; heap[8191] = 0x56;
    child = fork();
    if (child < 0) { fail("fork"); goto out; }
    if (child == 0) {
        if (getpgrp() != parent_group || getpgid(getpid()) != parent_group
            || getsid(0) != parent_session || getsid(getpid()) != parent_session)
            _exit(93);
        if (private_word != 0x13579u || getpid() == parent
            || image_word != 0x314159u || tls_word != 0x271828u
            || heap[0] != 0x12 || heap[4096] != 0x34 || heap[8191] != 0x56)
            _exit(91);
        private_word = 0x2468u;
        image_word = 0x654321u; tls_word = 0x876543u;
        heap[0] = 0xa1; heap[4096] = 0xb2; heap[8191] = 0xc3;
        _exit(private_word == 0x2468u && image_word == 0x654321u
              && tls_word == 0x876543u && heap[0] == 0xa1
              && heap[4096] == 0xb2 && heap[8191] == 0xc3 ? 37 : 92);
    }
    if (wait_child(child, &status) != child) { fail("waitpid"); goto out; }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 37) {
        fail("child-exit-status"); goto out;
    }
    if (private_word != 0x13579u || getpid() != parent
        || getpgrp() != parent_group || getsid(0) != parent_session
        || image_word != 0x314159u || tls_word != 0x271828u
        || heap[0] != 0x12 || heap[4096] != 0x34 || heap[8191] != 0x56) {
        fail("private-stack-image-heap-tls"); goto out;
    }
    result = pass();
out:
    free(allocation);
    return result;
}

static int exec_child(int argc, char **argv)
{
    unsigned long expected, expected_group, expected_session;
    const char *stage = getenv("BASH_PROBE_STAGE");
    case_name = "exec";
    if (argc != 6 || !number(argv[2], INT_MAX, &expected) || expected == 0
        || !number(argv[4], INT_MAX, &expected_group) || expected_group == 0
        || !number(argv[5], INT_MAX, &expected_session) || expected_session == 0)
        return fail("self-exec-arguments");
    if (getpid() != (pid_t)expected) return fail("exec-preserves-pid");
    if (getpgrp() != (pid_t)expected_group || getpgid(getpid()) != (pid_t)expected_group
        || getsid(0) != (pid_t)expected_session || getsid(getpid()) != (pid_t)expected_session)
        return fail("exec-preserves-group-session");
    if (!stage || strcmp(stage, "exec") || strcmp(argv[3], "literal argument with spaces")
        || getenv("BASH_PROBE_OLD_ENV") != NULL)
        return fail("exec-argv-environment");
    return pass();
}

static int exec_case(const char *self)
{
    volatile unsigned int old_image = 0xabcdu;
    pid_t before = getpid();
    pid_t before_group = getpgrp(), before_session = getsid(0);
    char pid[32], group[32], session[32], invalid_path[64], byte;
    int invalid_fd = -1, invalid_created = 0;
    char *env[] = {"BASH_PROBE_STAGE=exec", NULL};
    char *args[] = {(char *)self, "--exec-child", pid, "literal argument with spaces",
                    group, session, NULL};
    if (before <= 0 || before_group <= 0 || before_session <= 0)
        return fail("pre-exec-process-identity");
    if (snprintf(pid, sizeof pid, "%ld", (long)before) < 0
        || snprintf(group, sizeof group, "%ld", (long)before_group) < 0
        || snprintf(session, sizeof session, "%ld", (long)before_session) < 0)
        return fail("process-identity-format");
    /* An empty pathname cannot resolve an executable. Its failure must leave
     * this image, PID and local state intact. No invented syscall is used. */
    errno = 0;
    if (execve("", args, env) != -1 || errno != ENOENT) return fail("exec-failure-errno");
    if (getpid() != before || old_image != 0xabcdu
        || getpgrp() != before_group || getsid(0) != before_session)
        return fail("exec-failure-retains-image");
    if (snprintf(invalid_path, sizeof invalid_path, "bash-probe-%ld-exec.tmp", (long)before) < 0)
        return fail("exec-invalid-path-format");
    invalid_fd = open(invalid_path, O_RDWR | O_CREAT | O_EXCL, 0700);
    if (invalid_fd < 0) return fail("exec-invalid-create");
    invalid_created = 1;
    if (write(invalid_fd, "bad\n", 4) != 4 || close_once(&invalid_fd) != 0) {
        fail("exec-invalid-write-close"); goto failed;
    }
    /* Linux rejects an image open for writing with ETXTBSY before parsing it.
     * Keep only a readonly CLOEXEC reference when checking the ENOEXEC path. */
    invalid_fd = open(invalid_path, O_RDONLY);
    if (invalid_fd < 0 || fcntl(invalid_fd, F_SETFD, FD_CLOEXEC) != 0) {
        fail("exec-invalid-prepare"); goto failed;
    }
    errno = 0;
    if (execve(invalid_path, args, env) != -1 || errno != ENOEXEC) {
        fail("exec-invalid-format-errno"); goto failed;
    }
    if (getpid() != before || old_image != 0xabcdu
        || getpgrp() != before_group || getsid(0) != before_session
        || fcntl(invalid_fd, F_GETFD) != FD_CLOEXEC
        || read(invalid_fd, &byte, 1) != 1 || byte != 'b') {
        fail("exec-invalid-retains-image-fd"); goto failed;
    }
    if (close_once(&invalid_fd) != 0 || unlink(invalid_path) != 0) {
        fail("exec-invalid-cleanup"); goto failed;
    }
    invalid_created = 0;
    if (setenv("BASH_PROBE_OLD_ENV", "must-not-survive", 1) != 0)
        return fail("setenv");
    execve(self, args, env);
    return fail("self-exec-returned");
failed:
    close_once(&invalid_fd);
    if (invalid_created) unlink(invalid_path);
    return 1;
}

static int cloexec_child(int argc, char **argv)
{
    unsigned long read_number, closed_number;
    int flags, read_fd;
    char byte;
    const char *stage = getenv("BASH_PROBE_STAGE");
    case_name = "cloexec";
    if (argc != 4 || !number(argv[2], INT_MAX, &read_number)
        || !number(argv[3], INT_MAX, &closed_number)
        || read_number == closed_number || !stage || strcmp(stage, "cloexec"))
        return fail("cloexec-child-arguments");
    errno = 0;
    if (fcntl((int)closed_number, F_GETFD) != -1 || errno != EBADF)
        return fail("cloexec-descriptor-remains-open");
    read_fd = (int)read_number;
    flags = fcntl(read_fd, F_GETFD);
    if (flags < 0 || (flags & FD_CLOEXEC)) return fail("unmarked-descriptor-not-inherited");
    if (read(read_fd, &byte, 1) != 1 || byte != 'C') return fail("inherited-pipe-data");
    if (read(read_fd, &byte, 1) != 0) return fail("cloexec-final-writer-eof");
    if (close_once(&read_fd) != 0) return fail("inherited-pipe-close");
    return pass();
}

static int cloexec_case(const char *self)
{
    int descriptors[2] = {-1, -1};
    int flags, result = 1;
    char reader[24], writer[24];
    char *args[] = {(char *)self, "--cloexec-child", reader, writer, NULL};
    char *env[] = {"BASH_PROBE_STAGE=cloexec", NULL};
    if (pipe(descriptors) != 0) return fail("pipe");
    if (write(descriptors[1], "C", 1) != 1) { fail("pipe-write"); goto out; }
    flags = fcntl(descriptors[1], F_GETFD);
    if (flags < 0 || fcntl(descriptors[1], F_SETFD, flags | FD_CLOEXEC) != 0) {
        fail("set-cloexec"); goto out;
    }
    flags = fcntl(descriptors[0], F_GETFD);
    if (flags < 0 || fcntl(descriptors[0], F_SETFD, flags & ~FD_CLOEXEC) != 0) {
        fail("clear-reader-cloexec"); goto out;
    }
    if (snprintf(reader, sizeof reader, "%d", descriptors[0]) < 0
        || snprintf(writer, sizeof writer, "%d", descriptors[1]) < 0) {
        fail("descriptor-format"); goto out;
    }
    execve(self, args, env);
    fail("cloexec-self-exec-returned");
out:
    close_once(&descriptors[0]);
    close_once(&descriptors[1]);
    return result;
}

static int ofd_case(void)
{
    char path[64], byte;
    int descriptor = -1, created = 0, flags, status = -1, result = 1;
    pid_t child;
    if (snprintf(path, sizeof path, "bash-probe-%ld-ofd.tmp", (long)getpid()) < 0)
        return fail("path-format");
    descriptor = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (descriptor < 0) return fail("create-exclusive-file");
    created = 1;
    if (write(descriptor, "ABCD", 4) != 4 || lseek(descriptor, 0, SEEK_SET) != 0) {
        fail("prepare-file"); goto out;
    }
    flags = fcntl(descriptor, F_GETFD);
    if (flags < 0 || (flags & FD_CLOEXEC)) { fail("initial-fd-flags"); goto out; }
    child = fork();
    if (child < 0) { fail("fork"); goto out; }
    if (child == 0) {
        if (read(descriptor, &byte, 1) != 1 || byte != 'A') _exit(93);
        if (fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC) != 0) _exit(94);
        if (close_once(&descriptor) != 0) _exit(95);
        _exit(39);
    }
    if (wait_child(child, &status) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 39) {
        fail("child-read-close-wait"); goto out;
    }
    if (fcntl(descriptor, F_GETFD) != flags) { fail("fork-fdtable-independence"); goto out; }
    if (read(descriptor, &byte, 1) != 1 || byte != 'B' || lseek(descriptor, 0, SEEK_CUR) != 2) {
        fail("fork-shared-ofd-offset"); goto out;
    }
    if (close_once(&descriptor) != 0) { fail("parent-file-close"); goto out; }
    if (unlink(path) != 0) { fail("file-cleanup"); goto out; }
    created = 0;
    result = pass();
out:
    close_once(&descriptor);
    if (created) unlink(path);
    return result;
}

static int pipe_case(void)
{
    int descriptors[2] = {-1, -1}, duplicate = -1, flags, result = 1, action_saved = 0;
    struct sigaction ignore, previous;
    char bytes[4];
    if (pipe(descriptors) != 0) return fail("pipe");
    duplicate = dup(descriptors[1]);
    if (duplicate < 0) { fail("duplicate-writer"); goto out; }
    if (write(descriptors[1], "pipe", 4) != 4 || close_once(&descriptors[1]) != 0) {
        fail("pipe-write-close-first-writer"); goto out;
    }
    if (read(descriptors[0], bytes, sizeof bytes) != 4 || memcmp(bytes, "pipe", 4)) {
        fail("pipe-data"); goto out;
    }
    flags = fcntl(descriptors[0], F_GETFL);
    if (flags < 0 || fcntl(descriptors[0], F_SETFL, flags | O_NONBLOCK) != 0) {
        fail("nonblocking-read"); goto out;
    }
    errno = 0;
    if (read(descriptors[0], bytes, 1) != -1 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
        fail("remaining-writer-prevents-eof"); goto out;
    }
    if (close_once(&duplicate) != 0 || read(descriptors[0], bytes, 1) != 0) {
        fail("last-writer-produces-eof"); goto out;
    }
    if (close_once(&descriptors[0]) != 0 || pipe(descriptors) != 0) {
        fail("second-pipe"); goto out;
    }
    memset(&ignore, 0, sizeof ignore);
    ignore.sa_handler = SIG_IGN;
    if (sigemptyset(&ignore.sa_mask) != 0 || sigaction(SIGPIPE, &ignore, &previous) != 0) {
        fail("ignore-sigpipe"); goto out;
    }
    action_saved = 1;
    if (close_once(&descriptors[0]) != 0) { fail("last-reader-close"); goto out; }
    errno = 0;
    if (write(descriptors[1], "x", 1) != -1 || errno != EPIPE) {
        fail("no-readers-epipe"); goto out;
    }
    if (close_once(&descriptors[1]) != 0 || sigaction(SIGPIPE, &previous, NULL) != 0) {
        fail("pipe-cleanup"); goto out;
    }
    action_saved = 0;
    result = pass();
out:
    close_once(&descriptors[0]);
    close_once(&descriptors[1]);
    close_once(&duplicate);
    if (action_saved) sigaction(SIGPIPE, &previous, NULL);
    return result;
}

static int signal_case(void)
{
    struct sigaction action, previous;
    sigset_t set, old_mask, unblocked;
    int action_saved = 0, mask_saved = 0, result = 1;
    memset(&action, 0, sizeof action);
    action.sa_handler = signal_handler;
    delivered = 0;
    if (sigemptyset(&action.sa_mask) != 0 || sigemptyset(&set) != 0
        || sigaddset(&set, SIGUSR1) != 0) return fail("signal-sets");
    if (sigaction(SIGUSR1, &action, &previous) != 0) return fail("sigaction");
    action_saved = 1;
    if (sigprocmask(SIG_BLOCK, &set, &old_mask) != 0) { fail("block-signal"); goto out; }
    mask_saved = 1;
    if (kill(getpid(), SIGUSR1) != 0 || delivered != 0) { fail("blocked-signal-not-delivered"); goto out; }
    unblocked = old_mask;
    if (sigdelset(&unblocked, SIGUSR1) != 0 || sigprocmask(SIG_SETMASK, &unblocked, NULL) != 0) {
        fail("unblock-signal"); goto out;
    }
    if (delivered != 1) { fail("pending-signal-delivery"); goto out; }
    if (sigprocmask(SIG_SETMASK, &old_mask, NULL) != 0) { fail("restore-signal-mask"); goto out; }
    mask_saved = 0;
    if (sigaction(SIGUSR1, &previous, NULL) != 0) { fail("restore-signal-action"); goto out; }
    action_saved = 0;
    result = pass();
out:
    if (mask_saved) sigprocmask(SIG_SETMASK, &old_mask, NULL);
    if (action_saved) sigaction(SIGUSR1, &previous, NULL);
    return result;
}

static int usage(void)
{
    fputs("usage: bash-probe --case fork-wait|exec|cloexec|ofd|pipe|signal "
          "[--self PATH] [--host-timeout 1..60]\n", stderr);
    return 2;
}

int main(int argc, char **argv)
{
    const char *self = NULL, *selected = NULL;
    unsigned long seconds = 0;
    int i, timeout_seen = 0;
    if (argc > 1 && !strcmp(argv[1], "--exec-child")) return exec_child(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "--cloexec-child")) return cloexec_child(argc, argv);
    for (i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--case") && !selected && i + 1 < argc) selected = argv[++i];
        else if (!strcmp(argv[i], "--self") && !self && i + 1 < argc) self = argv[++i];
        else if (!strcmp(argv[i], "--host-timeout") && !timeout_seen && i + 1 < argc) {
            timeout_seen = 1;
            if (!number(argv[++i], 60, &seconds) || seconds == 0) return usage();
        } else return usage();
    }
    if (!selected) return usage();
    if ((!strcmp(selected, "exec") || !strcmp(selected, "cloexec")) && (!self || !*self))
        return usage();
    if (strcmp(selected, "fork-wait") && strcmp(selected, "exec") && strcmp(selected, "cloexec")
        && strcmp(selected, "ofd") && strcmp(selected, "pipe") && strcmp(selected, "signal"))
        return usage();
    case_name = selected;
    if (seconds) {
        struct sigaction action;
        memset(&action, 0, sizeof action);
        action.sa_handler = host_deadline;
        if (sigemptyset(&action.sa_mask) != 0 || sigaction(SIGALRM, &action, NULL) != 0)
            return fail("host-watchdog");
        alarm((unsigned int)seconds);
    }
    if (!strcmp(selected, "fork-wait")) return fork_wait_case();
    if (!strcmp(selected, "exec")) return exec_case(self);
    if (!strcmp(selected, "cloexec")) return cloexec_case(self);
    if (!strcmp(selected, "ofd")) return ofd_case();
    if (!strcmp(selected, "pipe")) return pipe_case();
    return signal_case();
}
