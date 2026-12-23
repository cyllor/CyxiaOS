/* Linux-personality read probe for /proc/cyxia/network (v1). */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void print_line(const char *buf, ssize_t n)
{
    for (ssize_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c == '\n') {
            fputs("\\n", stdout);
        } else if (c >= 0x20 && c < 0x7f) {
            putchar(c);
        } else {
            printf("\\x%02x", c);
        }
    }
}

static void read_dns(void)
{
    char buf[512];
    struct stat st;
    int fd = open("/proc/cyxia/network-dns", O_RDONLY);
    if (fd < 0) {
        printf("NETSTATE_PROBE dns-open-fail errno=%d\n", errno);
        return;
    }
    if (fstat(fd, &st) == 0)
        printf("NETSTATE_PROBE dns-fstat mode=%o uid=%d size=%lld\n",
               (unsigned)st.st_mode, (int)st.st_uid, (long long)st.st_size);
    else
        printf("NETSTATE_PROBE dns-fstat-fail errno=%d\n", errno);
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0) {
        printf("NETSTATE_PROBE dns-read-fail rc=%zd errno=%d\n", n, errno);
        close(fd);
        return;
    }
    buf[n] = 0;
    printf("NETSTATE_PROBE dns-read=%zd line=", n);
    print_line(buf, n);
    printf("\n");
    errno = 0;
    int wr = open("/proc/cyxia/network-dns", O_WRONLY);
    printf("NETSTATE_PROBE dns-open-wronly rc=%d errno=%d\n", wr, errno);
    if (wr >= 0) close(wr);
    errno = 0;
    int ur = unlink("/proc/cyxia/network-dns");
    printf("NETSTATE_PROBE dns-unlink rc=%d errno=%d\n", ur, errno);
    close(fd);
}

int main(void)
{
    char buf[512];
    struct stat st;
    setvbuf(stdout, NULL, _IONBF, 0);

    int fd = open("/proc/cyxia/network", O_RDONLY);
    if (fd < 0) {
        printf("NETSTATE_PROBE open-fail errno=%d\n", errno);
        return 1;
    }
    if (fstat(fd, &st) == 0)
        printf("NETSTATE_PROBE fstat mode=%o uid=%d size=%lld\n",
               (unsigned)st.st_mode, (int)st.st_uid, (long long)st.st_size);
    else
        printf("NETSTATE_PROBE fstat-fail errno=%d\n", errno);

    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0) {
        printf("NETSTATE_PROBE read-fail rc=%zd errno=%d\n", n, errno);
        close(fd);
        return 2;
    }
    buf[n] = 0;
    printf("NETSTATE_PROBE read=%zd line=", n);
    print_line(buf, n);
    printf("\n");

    ssize_t w = write(fd, "x", 1);
    printf("NETSTATE_PROBE write rc=%zd errno=%d\n", w, errno);
    errno = 0;
    int ur = unlink("/proc/cyxia/network");
    printf("NETSTATE_PROBE unlink rc=%d errno=%d\n", ur, errno);
    errno = 0;
    int wr = open("/proc/cyxia/network", O_WRONLY);
    printf("NETSTATE_PROBE open-wronly rc=%d errno=%d\n", wr, errno);
    if (wr >= 0) close(wr);

    read_dns();

    /* The config proposal path is writable only by the trusted
       ConfigAuthority::NmShim image. This probe has none: a valid line must
       be refused with EACCES and leave the store unchanged. */
    errno = 0;
    int cfd = open("/proc/cyxia/network-config", O_WRONLY);
    printf("NETSTATE_PROBE config-open-wronly rc=%d errno=%d\n", cfd, errno);
    if (cfd >= 0) {
        static const char clear[] = "CYXIA_NETCFG v1 mode=none\n";
        errno = 0;
        ssize_t cw = write(cfd, clear, sizeof clear - 1);
        printf("NETSTATE_PROBE config-write rc=%zd errno=%d\n", cw, errno);
        close(cfd);
    }

    printf("NETSTATE_PROBE done\n");
    close(fd);
    return 0;
}
