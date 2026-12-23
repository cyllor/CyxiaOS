/*
 * net-web-probe: minimal trusted Linux-personality HTTP client for the x86
 * CyxiaOS network path.  It is deliberately not a general networking tool.
 *
 * Steps:
 *   1. read /proc/cyxia/network and refuse to continue without a ready IPv4 link;
 *   2. (optional, -DNETWEB_ENABLE_DNS=1) send one hand-built A query to the
 *      QEMU user-network resolver 10.0.2.3:53;
 *   3. AF_INET/TCP connect to 10.0.2.2:NETWEB_HTTP_PORT (QEMU slirp host
 *      gateway), send a fixed HTTP/1.1 GET, receive and report the status.
 *
 * Every step emits NETWEB_PROBE key=value lines.  Permission refusals (for
 * example EACCES from a build without the trusted InternetClient authority)
 * are reported as failures; this probe never invents a success.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef NETWEB_HTTP_HOST
#define NETWEB_HTTP_HOST "10.0.2.2"
#endif
#ifndef NETWEB_HTTP_PORT
#define NETWEB_HTTP_PORT 18080
#endif
#ifndef NETWEB_TIMEOUT_MS
#define NETWEB_TIMEOUT_MS 8000
#endif
#ifndef NETWEB_ENABLE_DNS
#define NETWEB_ENABLE_DNS 1
#endif

#ifndef NETWEB_STATE_PATH
#define NETWEB_STATE_PATH "/proc/cyxia/network"
#endif
#ifndef NETWEB_DNS_PATH
#define NETWEB_DNS_PATH "/proc/cyxia/network-dns"
#endif
#ifndef NETWEB_DNS_NAME
#define NETWEB_DNS_NAME "example.com"
#endif
#ifndef NETWEB_DNS_PORT
#define NETWEB_DNS_PORT 53
#endif
#ifndef NETWEB_PUBLIC_HTTP
#define NETWEB_PUBLIC_HTTP 0
#endif
#ifndef NETWEB_PUBLIC_PORT
#define NETWEB_PUBLIC_PORT 80
#endif
#if NETWEB_PUBLIC_HTTP && !NETWEB_ENABLE_DNS
#error "NETWEB_PUBLIC_HTTP requires NETWEB_ENABLE_DNS"
#endif

static void emit(const char *fmt, ...)
{
    va_list ap;
    fputs("NETWEB_PROBE ", stdout);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    fflush(stdout);
}

static void print_escaped(const char *buf, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c == '\n')
            fputs("\\n", stdout);
        else if (c >= 0x20 && c < 0x7f)
            putchar(c);
        else
            printf("\\x%02x", c);
    }
}

static void emit_escaped(const char *label, const char *buf, size_t n)
{
    printf("NETWEB_PROBE %s=", label);
    print_escaped(buf, n);
    putchar('\n');
    fflush(stdout);
}

static unsigned long long now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (unsigned long long)ts.tv_sec * 1000u + (unsigned long long)ts.tv_nsec / 1000000u;
}

/* Wait for one descriptor; returns 0 on timeout/error (errno set) and 1 when ready. */
static int wait_ready(int fd, short events)
{
    unsigned long long deadline = now_ms() + NETWEB_TIMEOUT_MS;
    for (;;) {
        unsigned long long now = now_ms();
        if (now >= deadline) {
            errno = ETIMEDOUT;
            return 0;
        }
        long long left = (long long)(deadline - now);
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, (int)(left > 0x7fffffffLL ? 0x7fffffffLL : left));
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc < 0)
            return 0;
        if (rc == 0)
            continue;
        return 1;
    }
}

static int has_crlf_headers(const char *buf, size_t n)
{
    for (size_t i = 0; i + 3 < n; i++)
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r'
            && buf[i + 3] == '\n')
            return 1;
    return 0;
}

static int nonblocking_socket(int type, int protocol)
{
#ifdef __linux__
    return socket(AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, protocol);
#else
    /* Host-side test build only; the guest Linux ABI passes the flags above. */
    int fd = socket(AF_INET, type, protocol);
    if (fd < 0)
        return -1;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
#endif
}

static int read_state(char *out, size_t cap, ssize_t *out_n)
{
    int fd = open(NETWEB_STATE_PATH, O_RDONLY);
    if (fd < 0) {
        emit("state-open-fail errno=%d", errno);
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) == 0)
        emit("state-fstat mode=%o uid=%d size=%lld", (unsigned)st.st_mode,
             (int)st.st_uid, (long long)st.st_size);
    else
        emit("state-fstat-fail errno=%d", errno);
    ssize_t n = read(fd, out, cap - 1);
    int saved = errno;
    close(fd);
    if (n <= 0) {
        emit("state-read-fail rc=%zd errno=%d", n, saved);
        return -1;
    }
    out[n] = '\0';
    *out_n = n;
    printf("NETWEB_PROBE state-read=%zd line=", n);
    print_escaped(out, (size_t)n);
    putchar('\n');
    fflush(stdout);
    return 0;
}

static int state_field(const char *line, const char *key, char *out, size_t cap)
{
    char needle[64];
    if (snprintf(needle, sizeof needle, " %s=", key) >= (int)sizeof needle)
        return 0;
    const char *at = strstr(line, needle);
    if (!at)
        return 0;
    at += strlen(needle);
    size_t n = strcspn(at, " \r\n");
    if (n == 0 || n >= cap)
        return 0;
    memcpy(out, at, n);
    out[n] = '\0';
    return 1;
}

#if NETWEB_ENABLE_DNS
static size_t dns_build_query(unsigned char *q, size_t cap, unsigned id,
                              const char *name)
{
    if (cap < 12 + 1 + 1 + 2 + 2)
        return 0;
    memset(q, 0, 12);
    q[0] = (unsigned char)(id >> 8);
    q[1] = (unsigned char)id;
    q[2] = 0x01; /* recursion desired */
    q[5] = 1;    /* one question */
    size_t at = 12;
    const char *p = name;
    for (;;) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63 || at + 1 + len + 5 > cap)
            return 0;
        q[at++] = (unsigned char)len;
        memcpy(q + at, p, len);
        at += len;
        if (!dot)
            break;
        p = dot + 1;
    }
    q[at++] = 0;
    q[at++] = 0;
    q[at++] = 1; /* A */
    q[at++] = 0;
    q[at++] = 1; /* IN */
    return at;
}

static int dns_skip_name(const unsigned char *r, size_t n, size_t off, size_t *next)
{
    size_t at = off;
    int pointers = 0;
    while (at < n) {
        unsigned char c = r[at];
        if (c == 0) {
            *next = at + 1;
            return 0;
        }
        if ((c & 0xc0) == 0xc0) {
            if (at + 2 > n || ++pointers > 8)
                return -1;
            unsigned target = ((unsigned)(c & 0x3f) << 8) | r[at + 1];
            if (target >= n)
                return -1;
            *next = at + 2;
            return 0;
        }
        if ((c & 0xc0) != 0)
            return -1;
        at += 1u + c;
        if (at > n)
            return -1;
    }
    return -1;
}

/* Returns 0 and writes dotted IPv4 on a first IN/A answer; -1 otherwise.
 * Compressed owner names are validated and skipped; CNAME answers are skipped
 * (the first A later in the same answer section is accepted). */
static int dns_first_a(const unsigned char *r, size_t n, unsigned id, char *ip, size_t cap,
                       int *cnames_out)
{
    if (n < 12 || r[0] != (unsigned char)(id >> 8) || r[1] != (unsigned char)id)
        return -1;
    if ((r[2] & 0x80) == 0 || (r[3] & 0x0f) != 0)
        return -1;
    int qd = (r[4] << 8) | r[5];
    int an = (r[6] << 8) | r[7];
    if (qd != 1 || an < 1)
        return -1;
    size_t off = 12;
    int cnames = 0;
    if (dns_skip_name(r, n, off, &off) != 0 || off + 4 > n)
        return -1;
    off += 4; /* qtype + qclass */
    for (int i = 0; i < an; i++) {
        if (dns_skip_name(r, n, off, &off) != 0 || off + 10 > n)
            return -1;
        unsigned type = (unsigned)((r[off] << 8) | r[off + 1]);
        unsigned class_ = (unsigned)((r[off + 2] << 8) | r[off + 3]);
        unsigned rdlen = (unsigned)((r[off + 8] << 8) | r[off + 9]);
        off += 10;
        if (off + rdlen > n)
            return -1;
        if (type == 5 && class_ == 1)
            cnames++;
        if (type == 1 && class_ == 1 && rdlen == 4) {
            if (snprintf(ip, cap, "%u.%u.%u.%u", r[off], r[off + 1], r[off + 2],
                         r[off + 3]) >= (int)cap)
                return -1;
            if (cnames_out)
                *cnames_out = cnames;
            return 0;
        }
        off += rdlen;
    }
    if (cnames_out)
        *cnames_out = cnames;
    return -1;
}

static int read_dns_server(char *server, size_t cap)
{
    char buf[256];
    int fd = open(NETWEB_DNS_PATH, O_RDONLY);
    if (fd < 0) {
        emit("dns-state-open-fail errno=%d", errno);
        return -1;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    int saved = errno;
    close(fd);
    if (n <= 0) {
        emit("dns-state-read-fail rc=%zd errno=%d", n, saved);
        return -1;
    }
    buf[n] = '\0';
    printf("NETWEB_PROBE dns-state-read=%zd line=", n);
    print_escaped(buf, (size_t)n);
    putchar('\n');
    fflush(stdout);
    if (!strstr(buf, "CYXIA_NETDNS v1 ")) {
        emit("dns-state-invalid");
        return -1;
    }
    const char *count = strstr(buf, " count=");
    if (!count) {
        emit("dns-state-invalid count");
        return -1;
    }
    int count_value = atoi(count + 7);
    if (count_value <= 0) {
        emit("dns-no-server count=%d", count_value);
        return -1;
    }
    const char *at = strstr(count, " server=");
    if (!at) {
        emit("dns-no-server count=%d", count_value);
        return -1;
    }
    at += 8;
    size_t len = strcspn(at, " \r\n");
    if (len == 0 || len >= cap) {
        emit("dns-server-invalid");
        return -1;
    }
    memcpy(server, at, len);
    server[len] = '\0';
    struct in_addr checked;
    if (inet_pton(AF_INET, server, &checked) != 1) {
        emit("dns-server-invalid");
        return -1;
    }
    emit("dns-server=%s", server);
    return 0;
}

static int dns_optional(char *resolved, size_t resolved_cap)
{
    unsigned char query[256], reply[512];
    char server_ip[32];
    if (read_dns_server(server_ip, sizeof server_ip) != 0)
        return 1;
    struct sockaddr_in server;
    memset(&server, 0, sizeof server);
    server.sin_family = AF_INET;
    server.sin_port = htons(NETWEB_DNS_PORT);
    if (inet_pton(AF_INET, server_ip, &server.sin_addr) != 1) {
        emit("dns-skip reason=bad-server");
        return 1;
    }
    int fd = nonblocking_socket(SOCK_DGRAM, 0);
    if (fd < 0) {
        emit("dns-socket-fail errno=%d", errno);
        return 1;
    }
    struct sockaddr_in local;
    memset(&local, 0, sizeof local);
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&local, sizeof local) != 0) {
        emit("dns-bind-fail errno=%d", errno);
        close(fd);
        return 1;
    }
    unsigned id = (unsigned)(now_ms() & 0xffffu);
    size_t qn = dns_build_query(query, sizeof query, id, NETWEB_DNS_NAME);
    emit("dns-query server=%s:%d name=%s id=%u bytes=%zu", server_ip,
         NETWEB_DNS_PORT, NETWEB_DNS_NAME, id, qn);
    if (qn == 0) {
        emit("dns-fail reason=build");
        close(fd);
        return 1;
    }
    ssize_t sent = sendto(fd, query, qn, 0, (struct sockaddr *)&server, sizeof server);
    if (sent != (ssize_t)qn) {
        emit("dns-send-fail rc=%zd errno=%d", sent, errno);
        close(fd);
        return 1;
    }
    if (!wait_ready(fd, POLLIN)) {
        emit("dns-recv-fail errno=%d", errno);
        close(fd);
        return 1;
    }
    ssize_t n = recvfrom(fd, reply, sizeof reply, 0, NULL, NULL);
    close(fd);
    if (n <= 0) {
        emit("dns-recv-fail rc=%zd errno=%d", n, errno);
        return 1;
    }
    char ip[32];
    int cnames = 0;
    if (dns_first_a(reply, (size_t)n, id, ip, sizeof ip, &cnames) != 0) {
        emit("dns-no-a bytes=%zd", n);
        return 1;
    }
    emit("dns-answer name=%s a=%s bytes=%zd cnames=%d", NETWEB_DNS_NAME, ip, n, cnames);
    if (snprintf(resolved, resolved_cap, "%s", ip) >= (int)resolved_cap)
        return 1;
    return 0;
}
#endif

static int tcp_http_to(const char *peer_host, int peer_port, const char *host_field,
                       const char *mode)
{
    char request[256];
    int rn = snprintf(request, sizeof request,
                      "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n"
                      "User-Agent: net-web-probe\r\n\r\n",
                      host_field);
    if (rn <= 0 || (size_t)rn >= sizeof request)
        return 1;

    int fd = nonblocking_socket(SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
        emit("tcp-socket-fail errno=%d", errno);
        emit("done result=FAIL stage=socket");
        return 1;
    }
    emit("http-request method=GET path=/ host=%s peer=%s:%d mode=%s", host_field,
         peer_host, peer_port, mode);
    emit("tcp-connect peer=%s:%d timeout_ms=%d", peer_host, peer_port,
         NETWEB_TIMEOUT_MS);
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof peer);
    peer.sin_family = AF_INET;
    peer.sin_port = htons((unsigned short)peer_port);
    if (inet_pton(AF_INET, peer_host, &peer.sin_addr) != 1) {
        emit("tcp-address-fail host=%s", peer_host);
        close(fd);
        emit("done result=FAIL stage=address");
        return 1;
    }
    unsigned long long started = now_ms();
    int rc = connect(fd, (struct sockaddr *)&peer, sizeof peer);
    if (rc != 0 && (errno == EINPROGRESS || errno == EAGAIN)) {
        if (!wait_ready(fd, POLLOUT)) {
            emit("tcp-connect-fail errno=%d", errno);
            close(fd);
            emit("done result=FAIL stage=connect");
            return 1;
        }
        int soerr = 0;
        socklen_t slen = sizeof soerr;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
            emit("tcp-connect-fail errno=%d", soerr != 0 ? soerr : errno);
            close(fd);
            emit("done result=FAIL stage=connect");
            return 1;
        }
    } else if (rc != 0) {
        emit("tcp-connect-fail errno=%d", errno);
        close(fd);
        emit("done result=FAIL stage=connect");
        return 1;
    }
    emit("tcp-connected elapsed_ms=%llu", now_ms() - started);

    size_t sent = 0;
    while (sent < (size_t)rn) {
        ssize_t n = send(fd, request + sent, (size_t)rn - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!wait_ready(fd, POLLOUT)) {
                emit("tcp-send-fail errno=%d", errno);
                close(fd);
                emit("done result=FAIL stage=send");
                return 1;
            }
            continue;
        }
        emit("tcp-send-fail errno=%d", errno);
        close(fd);
        emit("done result=FAIL stage=send");
        return 1;
    }
    emit("tcp-sent bytes=%zu", sent);

    char response[2048];
    size_t got = 0;
    while (got + 1 < sizeof response) {
        if (got >= 12 && has_crlf_headers(response, got))
            break;
        if (!wait_ready(fd, POLLIN)) {
            emit("tcp-recv-fail errno=%d", errno);
            close(fd);
            emit("done result=FAIL stage=recv");
            return 1;
        }
        ssize_t n = recv(fd, response + got, sizeof response - 1 - got, 0);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (n == 0)
            break;
        emit("tcp-recv-fail errno=%d", errno);
        close(fd);
        emit("done result=FAIL stage=recv");
        return 1;
    }
    close(fd);
    response[got] = '\0';
    emit("tcp-received bytes=%zu", got);
    if (got < 12 || memcmp(response, "HTTP/", 5) != 0) {
        emit("http-invalid bytes=%zu", got);
        emit("done result=FAIL stage=http");
        return 1;
    }
    char *space = memchr(response, ' ', got);
    int status = space ? atoi(space + 1) : 0;
    size_t first_len = strcspn(response, "\r\n");
    emit("http-status=%d", status);
    emit_escaped("http-line", response, first_len);
    int header_count = 0;
    size_t at = first_len;
    while (at < got) {
        if (response[at] == '\r')
            at++;
        if (at < got && response[at] == '\n')
            at++;
        if (at >= got)
            break;
        size_t line_len = strcspn(response + at, "\r\n");
        if (line_len == 0)
            break;
        emit_escaped("http-header", response + at, line_len);
        header_count++;
        at += line_len;
    }
    emit("http-headers=%d", header_count);
    if (status < 100 || status >= 400 || header_count == 0) {
        emit("done result=FAIL stage=http");
        return 1;
    }
    emit("done result=OK");
    return 0;
}

#if !NETWEB_PUBLIC_HTTP
static int tcp_http(void)
{
    char host_field[128];
    int n = snprintf(host_field, sizeof host_field, "%s:%d", NETWEB_HTTP_HOST,
                     NETWEB_HTTP_PORT);
    if (n <= 0 || (size_t)n >= sizeof host_field)
        return 1;
    return tcp_http_to(NETWEB_HTTP_HOST, NETWEB_HTTP_PORT, host_field, "host-fixture");
}
#endif

#if NETWEB_PUBLIC_HTTP
static int public_http(const char *resolved_ip)
{
    return tcp_http_to(resolved_ip, NETWEB_PUBLIC_PORT, NETWEB_DNS_NAME, "public-http");
}
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    char line[512];
    ssize_t n = 0;
    if (read_state(line, sizeof line, &n) != 0) {
        emit("done result=FAIL stage=state");
        return 2;
    }
    char stack[16], ipv4[32], prefix[16], gateway[32], source[16];
    if (!state_field(line, "stack", stack, sizeof stack)
        || !state_field(line, "ipv4", ipv4, sizeof ipv4)
        || !state_field(line, "prefix", prefix, sizeof prefix)
        || !state_field(line, "gateway", gateway, sizeof gateway)
        || !state_field(line, "source", source, sizeof source)) {
        emit("state-parse-fail");
        emit("done result=FAIL stage=state");
        return 2;
    }
    if (strcmp(stack, "ready") != 0 || strcmp(ipv4, "none") == 0
        || strcmp(ipv4, "0.0.0.0") == 0) {
        emit("state-not-ready stack=%s ipv4=%s source=%s", stack, ipv4, source);
        emit("done result=FAIL stage=state");
        return 2;
    }
    emit("state-ok stack=%s ipv4=%s prefix=%s gateway=%s source=%s", stack, ipv4,
         prefix, gateway, source);
#if NETWEB_ENABLE_DNS
    char resolved_ip[32] = "";
    if (dns_optional(resolved_ip, sizeof resolved_ip) != 0) {
        emit("done result=FAIL stage=dns");
        return 1;
    }
#else
    emit("dns-not-built");
#endif
#if NETWEB_PUBLIC_HTTP
#if NETWEB_ENABLE_DNS
    emit("http-target name=%s addr=%s port=%d", NETWEB_DNS_NAME, resolved_ip,
         NETWEB_PUBLIC_PORT);
    return public_http(resolved_ip);
#else
    emit("done result=FAIL stage=dns");
    return 1;
#endif
#else
    return tcp_http();
#endif
}
