/* NetworkConfigV1 static/dhcp/clear apply probe.
 *
 * Trusted immutable diagnostic image (`netcfg-probe`): the kernel launch
 * policy grants it ConfigAuthority::NmShim (the same value as the trusted
 * cyxia-nm-shim) and NativeNetAuthority::InternetClient so that the
 * post-clear socket refusal can be observed. It is not a general user
 * authority: only the exact image name launched from the trusted console.
 *
 * Scenarios (each line is `NETCFG_PROBE <label> ...`):
 *   static-write -> state source=static ipv4=10.0.2.16 prefix=24 gateway=10.0.2.2
 *   dhcp-write   -> state source=dhcp dhcp=assigned (QEMU user-net lease)
 *   invalid-write-> one malformed line is EINVAL and leaves state unchanged
 *   clear-write  -> state source=none (Service::disconnect via apply_pending_config)
 *   socket       -> after clear, socket(2) is refused ENETUNREACH
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <time.h>
#include <unistd.h>

static char state[512];
static int last_write_errno;

static void print_line(const char *buf, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c == '\n') fputs("\\n", stdout);
        else if (c >= 0x20 && c < 0x7f) putchar(c);
        else printf("\\x%02x", c);
    }
}

static int read_state(void)
{
    int fd = open("/proc/cyxia/network", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, state, sizeof state - 1);
    close(fd);
    if (n <= 0) return -1;
    state[n] = 0;
    return (int)n;
}

static void emit_state(const char *label)
{
    if (read_state() < 0) {
        printf("NETCFG_PROBE %s state-read-fail errno=%d\n", label, errno);
        return;
    }
    printf("NETCFG_PROBE %s line=", label);
    print_line(state, strlen(state));
    printf("\n");
}

static int wait_state(const char *first, const char *second)
{
    for (int i = 0; i < 1500; i++) {
        if (read_state() > 0 && strstr(state, first)
            && (second == NULL || strstr(state, second))) return 0;
        struct timespec pause = { .tv_nsec = 10 * 1000 * 1000 };
        nanosleep(&pause, NULL);
    }
    return -1;
}

static int write_cfg(const char *label, const char *line)
{
    errno = 0;
    int fd = open("/proc/cyxia/network-config", O_WRONLY);
    if (fd < 0) {
        last_write_errno = errno;
        printf("NETCFG_PROBE %s open-fail errno=%d\n", label, last_write_errno);
        return -1;
    }
    errno = 0;
    ssize_t n = write(fd, line, strlen(line));
    last_write_errno = errno;
    close(fd);
    printf("NETCFG_PROBE %s rc=%zd errno=%d\n", label, n, last_write_errno);
    return n == (ssize_t)strlen(line) ? 0 : -1;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("NETCFG_PROBE start\n");
    emit_state("baseline");

    static const char static_line[] =
        "CYXIA_NETCFG v1 mode=static ipv4=10.0.2.16 prefix=24 gateway=10.0.2.2\n";
    static const char dhcp_line[] = "CYXIA_NETCFG v1 mode=dhcp\n";
    static const char clear_line[] = "CYXIA_NETCFG v1 mode=none\n";
    static const char bad_line[] =
        "CYXIA_NETCFG v1 mode=static ipv4=10.0.2.16 prefix=24\n";

    if (write_cfg("static-write", static_line) == 0
        && wait_state("source=static", "ipv4=10.0.2.16") == 0) {
        printf("NETCFG_PROBE static-ok\n");
    } else {
        printf("NETCFG_PROBE static-FAIL\n");
    }
    emit_state("after-static");

    if (write_cfg("dhcp-write", dhcp_line) == 0
        && wait_state("source=dhcp", "dhcp=assigned") == 0) {
        printf("NETCFG_PROBE dhcp-ok\n");
    } else {
        printf("NETCFG_PROBE dhcp-FAIL\n");
    }
    emit_state("after-dhcp");

    if (write_cfg("invalid-write", bad_line) != 0 && last_write_errno == EINVAL) {
        printf("NETCFG_PROBE invalid-einval\n");
    } else {
        printf("NETCFG_PROBE invalid-FAIL errno=%d\n", last_write_errno);
    }
    emit_state("after-invalid");

    if (write_cfg("clear-write", clear_line) == 0
        && wait_state("source=none", "ipv4=none") == 0) {
        printf("NETCFG_PROBE clear-ok\n");
    } else {
        printf("NETCFG_PROBE clear-FAIL\n");
    }
    emit_state("after-clear");

    errno = 0;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int socket_errno = errno;
    printf("NETCFG_PROBE socket rc=%d errno=%d\n", s, socket_errno);
    if (s < 0 && socket_errno == ENETUNREACH) {
        printf("NETCFG_PROBE socket-enetunreach\n");
    } else if (s >= 0) {
        struct sockaddr_in peer;
        memset(&peer, 0, sizeof peer);
        peer.sin_family = AF_INET;
        peer.sin_port = htons(80);
        inet_pton(AF_INET, "10.0.2.2", &peer.sin_addr);
        errno = 0;
        int r = connect(s, (struct sockaddr *)&peer, sizeof peer);
        printf("NETCFG_PROBE connect rc=%d errno=%d\n", r, errno);
        if (r < 0 && errno == ENETUNREACH) printf("NETCFG_PROBE socket-enetunreach\n");
        else printf("NETCFG_PROBE socket-FAIL\n");
        close(s);
    } else {
        printf("NETCFG_PROBE socket-FAIL\n");
    }

    if (write_cfg("recover-write", dhcp_line) == 0
        && wait_state("source=dhcp", "dhcp=assigned") == 0) {
        printf("NETCFG_PROBE recover-ok\n");
    } else {
        printf("NETCFG_PROBE recover-FAIL\n");
    }
    emit_state("after-recover");

    printf("NETCFG_PROBE done\n");
    return 0;
}
