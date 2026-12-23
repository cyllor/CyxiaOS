/* Userspace IPv4/A resolver helper. Linux ABI only; no new syscall. */
#define _GNU_SOURCE
#include "cyxia_resolv.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int resolv_socket(void)
{
#ifdef __linux__
    return socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
#else
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0
        || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
#endif
}

static unsigned long long resolv_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (unsigned long long)ts.tv_sec * 1000u + (unsigned long long)ts.tv_nsec / 1000000u;
}

int cyxia_resolv_servers(struct in_addr out[CYXIA_RESOLV_MAX_SERVERS])
{
    char buf[256];
    int fd = open(CYXIA_RESOLV_DNS_PATH, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    int saved = errno;
    close(fd);
    if (n <= 0) {
        errno = saved ? saved : EINVAL;
        return -1;
    }
    buf[n] = '\0';
    const char *base = strstr(buf, "CYXIA_NETDNS v1 ");
    if (!base) {
        errno = EINVAL;
        return -1;
    }
    const char *count = strstr(base, " count=");
    if (!count) {
        errno = EINVAL;
        return -1;
    }
    char *end = NULL;
    unsigned long want = strtoul(count + 7, &end, 10);
    if (end == count + 7 || want > CYXIA_RESOLV_MAX_SERVERS
        || (*end != ' ' && *end != '\n' && *end != '\r' && *end != '\0')) {
        errno = EINVAL;
        return -1;
    }
    const char *at = count;
    unsigned got = 0;
    while (got < want) {
        const char *tail = strstr(at, " server=");
        if (!tail)
            break;
        tail += 8;
        size_t len = strcspn(tail, " \r\n");
        if (len == 0 || len >= INET_ADDRSTRLEN) {
            errno = EINVAL;
            return -1;
        }
        char text[INET_ADDRSTRLEN];
        memcpy(text, tail, len);
        text[len] = '\0';
        if (inet_pton(AF_INET, text, &out[got]) != 1) {
            errno = EINVAL;
            return -1;
        }
        got++;
        at = tail + len;
    }
    if (got != want) {
        errno = EINVAL;
        return -1;
    }
    return (int)got;
}

static size_t resolv_build_query(unsigned char *q, size_t cap, unsigned id, const char *name)
{
    if (cap < 17 || !name || !*name)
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
        if (!dot || dot[1] == '\0') {
            q[at++] = 0;
            break;
        }
        p = dot + 1;
    }
    q[at++] = 0;
    q[at++] = 1; /* A */
    q[at++] = 0;
    q[at++] = 1; /* IN */
    return at;
}

static int resolv_skip_name(const unsigned char *r, size_t n, size_t off, size_t *next)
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
            if (target < 12 || target >= at)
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

static int resolv_first_a(const unsigned char *r, size_t n, unsigned id, struct in_addr *out)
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
    if (resolv_skip_name(r, n, off, &off) != 0 || off + 4 > n)
        return -1;
    off += 4;
    for (int i = 0; i < an; i++) {
        if (resolv_skip_name(r, n, off, &off) != 0 || off + 10 > n)
            return -1;
        unsigned type = ((unsigned)r[off] << 8) | r[off + 1];
        unsigned class_ = ((unsigned)r[off + 2] << 8) | r[off + 3];
        unsigned rdlen = ((unsigned)r[off + 8] << 8) | r[off + 9];
        off += 10;
        if (off + rdlen > n)
            return -1;
        if (type == 1 && class_ == 1 && rdlen == 4) {
            memcpy(out, r + off, 4);
            return 0;
        }
        off += rdlen;
    }
    return -1;
}

int cyxia_resolve_a(const char *name, unsigned attempts, unsigned timeout_ms,
                    struct in_addr *out)
{
    if (!name || !out || attempts == 0 || attempts > 4 || timeout_ms == 0
        || timeout_ms > 60000) {
        errno = EINVAL;
        return -1;
    }
    struct in_addr servers[CYXIA_RESOLV_MAX_SERVERS];
    int count = cyxia_resolv_servers(servers);
    if (count < 0)
        return -1;
    if (count == 0) {
        errno = ENOENT;
        return -1;
    }
    int fd = resolv_socket();
    if (fd < 0)
        return -1;
    unsigned char query[300], reply[512];
    for (int s = 0; s < count; s++) {
        struct sockaddr_in to;
        memset(&to, 0, sizeof to);
        to.sin_family = AF_INET;
        to.sin_port = htons(CYXIA_RESOLV_DNS_PORT);
        to.sin_addr = servers[s];
        for (unsigned a = 0; a < attempts; a++) {
            unsigned id = (unsigned)(resolv_now_ms() ^ ((unsigned long long)a << 32)
                                     ^ ((unsigned long long)s << 48))
                & 0xffffu;
            size_t qn = resolv_build_query(query, sizeof query, id, name);
            if (qn == 0) {
                close(fd);
                errno = EINVAL;
                return -1;
            }
            ssize_t sent = sendto(fd, query, qn, 0, (struct sockaddr *)&to, sizeof to);
            if (sent != (ssize_t)qn)
                continue;
            unsigned long long deadline = resolv_now_ms() + timeout_ms;
            for (;;) {
                unsigned long long now = resolv_now_ms();
                if (now >= deadline)
                    break;
                unsigned long long left = deadline - now;
                struct pollfd pfd = {fd, POLLIN, 0};
                int rc = poll(&pfd, 1, (int)left);
                if (rc < 0) {
                    if (errno == EINTR)
                        continue;
                    break;
                }
                if (rc == 0)
                    break;
                struct sockaddr_in from;
                socklen_t fromlen = sizeof from;
                ssize_t got = recvfrom(fd, reply, sizeof reply, 0,
                                       (struct sockaddr *)&from, &fromlen);
                if (got < 0) {
                    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                        continue;
                    break;
                }
                if (fromlen < sizeof from || from.sin_family != AF_INET
                    || from.sin_port != htons(CYXIA_RESOLV_DNS_PORT)
                    || from.sin_addr.s_addr != servers[s].s_addr)
                    continue;
                if (resolv_first_a(reply, (size_t)got, id, out) == 0) {
                    close(fd);
                    return 0;
                }
            }
        }
    }
    close(fd);
    errno = ETIMEDOUT;
    return -1;
}
