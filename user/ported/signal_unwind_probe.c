/* Actual target-libc nonlocal signal returns; no host emulation or test ABI. */
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

enum { NORMAL, JUMP_OUT, NESTED_OUTER, NESTED_INNER, RECURSE, FORK_HANDLER, BAD_CONTEXT };
static volatile sig_atomic_t mode, calls, depth, bad, expected_alt, child_pid;
static _Thread_local volatile unsigned tls_cookie = 0x43595849;
static sigjmp_buf outside, inside;
static unsigned char alternate[65536] __attribute__((aligned(16)));

static int fail(const char *where) {
    printf("SIGNAL_UNWIND_PROBE FAIL %s errno=%d bad=%d\n", where, errno, bad);
    return 1;
}
static void passed(const char *stage) { printf("SIGNAL_UNWIND_PROBE %s PASS\n", stage); }

static void handle(int number, siginfo_t *info, void *opaque) {
    volatile unsigned char marker = 0;
    uintptr_t here = (uintptr_t)&marker;
    int on_alt = here >= (uintptr_t)alternate && here < (uintptr_t)alternate + sizeof alternate;
    if (!info || info->si_signo != number || !opaque || tls_cookie != 0x43595849 || on_alt != expected_alt)
        bad = 1;
    ++calls;
    if (mode == JUMP_OUT) siglongjmp(outside, 1);
    if (mode == NESTED_INNER) siglongjmp(inside, 1);
    if (mode == NESTED_OUTER) {
        if (sigsetjmp(inside, 1) == 0) {
            mode = NESTED_INNER;
            if (raise(SIGUSR2)) bad = 2;
            bad = 3;
        }
        mode = NESTED_OUTER;
        return;
    }
    if (mode == RECURSE) {
        ++depth;
        if (depth < 8 && raise(SIGUSR1)) bad = 4;
        --depth;
    } else if (mode == FORK_HANDLER) {
        child_pid = fork();
        if (child_pid < 0) bad = 5;
    } else if (mode == BAD_CONTEXT) {
        ucontext_t *context = opaque;
#if defined(__aarch64__)
        context->uc_mcontext.pc = 0;
#elif defined(__x86_64__)
        context->uc_mcontext.gregs[REG_RIP] = 0;
#else
#error unsupported probe ISA
#endif
    }
}

static int install(int number, int flags, int masked) {
    struct sigaction action = {0};
    action.sa_sigaction = handle;
    action.sa_flags = SA_SIGINFO | flags;
    if (sigemptyset(&action.sa_mask) || (masked && sigaddset(&action.sa_mask, masked))) return -1;
    return sigaction(number, &action, NULL);
}

static int mask_has(int number) {
    sigset_t current;
    if (sigprocmask(SIG_SETMASK, NULL, &current)) return -1;
    return sigismember(&current, number);
}

static int repeat_jump(int on_alt) {
    calls = bad = 0; expected_alt = on_alt; mode = JUMP_OUT;
    if (install(SIGUSR1, on_alt ? SA_ONSTACK : 0, 0)) return fail("jump action");
    for (volatile int round = 0; round < 12; ++round) {
        if (sigsetjmp(outside, 1) == 0) {
            if (raise(SIGUSR1)) return fail("jump raise");
            return fail("jump returned normally");
        }
        if (calls != round + 1 || bad || mask_has(SIGUSR1) != 0) return fail("jump count/mask");
        stack_t stack;
        if (sigaltstack(NULL, &stack) || (stack.ss_flags & SS_ONSTACK)) return fail("escaped altstack state");
    }
    return 0;
}

static int wait_child(pid_t pid, int signal) {
    int status; pid_t got;
    do got = waitpid(pid, &status, 0); while (got < 0 && errno == EINTR);
    if (got != pid) return -1;
    if (signal) return WIFSIGNALED(status) && WTERMSIG(status) == signal ? 0 : -1;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    sigset_t empty;
    if (sigemptyset(&empty) || sigprocmask(SIG_SETMASK, &empty, NULL)) return fail("initial mask");
    if (repeat_jump(0)) return 1;
    passed("NORMAL_LONGJMP");

    stack_t stack = {.ss_sp = alternate, .ss_size = sizeof alternate};
    if (sigaltstack(&stack, NULL) || repeat_jump(1)) return fail("alternate jump");
    stack.ss_flags = SS_DISABLE;
    if (sigaltstack(&stack, NULL)) return fail("disable escaped alternate stack");
    expected_alt = 0;
    passed("ALTSTACK_LONGJMP");

    calls = bad = 0; mode = NESTED_OUTER;
    if (install(SIGUSR1, 0, 0) || install(SIGUSR2, 0, 0) || raise(SIGUSR1) ||
        calls != 2 || bad || mask_has(SIGUSR1) || mask_has(SIGUSR2)) return fail("nested nonlocal return");
    passed("NESTED_LONGJMP");

    calls = bad = depth = 0; mode = RECURSE;
    if (install(SIGUSR1, SA_NODEFER, 0) || raise(SIGUSR1) || calls != 8 || depth || bad)
        return fail("nested ordinary returns");
    passed("NESTED_RETURNS");

    sigset_t saved;
    if (sigemptyset(&saved) || sigaddset(&saved, SIGUSR2) ||
        sigprocmask(SIG_SETMASK, &saved, NULL) || install(SIGUSR1, 0, SIGTERM)) return fail("mask setup");
    mode = JUMP_OUT; calls = bad = 0;
    if (sigsetjmp(outside, 1) == 0) {
        if (raise(SIGUSR1)) return fail("mask jump raise");
        return fail("mask jump returned");
    }
    if (calls != 1 || bad || mask_has(SIGUSR1) != 0 || mask_has(SIGTERM) != 0 ||
        mask_has(SIGUSR2) != 1 || sigprocmask(SIG_SETMASK, &empty, NULL)) return fail("saved signal mask");
    passed("MASK_RESTORE");

    mode = FORK_HANDLER; child_pid = -1; bad = 0;
    if (install(SIGUSR1, 0, 0) || raise(SIGUSR1)) return fail("fork handler raise");
    if (child_pid == 0) _exit(bad || mask_has(SIGUSR1) ? 2 : 0);
    if (child_pid < 0 || bad || wait_child(child_pid, 0)) return fail("fork handler return");
    passed("FORK_HANDLER");

    pid_t invalid = fork();
    if (invalid < 0) return fail("bad context fork");
    if (!invalid) {
        mode = BAD_CONTEXT;
        if (install(SIGUSR1, 0, 0) || raise(SIGUSR1)) _exit(3);
        _exit(4);
    }
    if (wait_child(invalid, SIGSEGV)) return fail("bad context rejected");
    passed("BAD_CONTEXT_REJECT");

    mode = NORMAL; calls = bad = 0;
    if (install(SIGUSR1, 0, 0) || raise(SIGUSR1) || calls != 1 || bad || mask_has(SIGUSR1))
        return fail("ordinary return after jumps");
    passed("NORMAL_RETURN");
    puts("SIGNAL_UNWIND_PROBE PASS");
    return 0;
}
