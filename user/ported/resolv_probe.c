/* Small trusted probe for the userspace cyxia_resolv helper and resolv.conf. */
#define _GNU_SOURCE
#include "cyxia_resolv.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    struct in_addr servers[CYXIA_RESOLV_MAX_SERVERS];
    int count = cyxia_resolv_servers(servers);
    if (count < 0) {
        printf("CYXIA_RESOLV_PROBE servers-fail errno=%d\n", errno);
        printf("CYXIA_RESOLV_PROBE done result=FAIL stage=servers\n");
        return 1;
    }
    printf("CYXIA_RESOLV_PROBE servers=%d\n", count);
    for (int i = 0; i < count; i++) {
        char text[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &servers[i], text, sizeof text))
            printf("CYXIA_RESOLV_PROBE server=%s\n", text);
    }
    if (count == 0) {
        printf("CYXIA_RESOLV_PROBE done result=FAIL stage=servers\n");
        return 1;
    }

    struct in_addr answer;
    if (cyxia_resolve_a("example.com", 2, 1000, &answer) != 0) {
        printf("CYXIA_RESOLV_PROBE resolve-fail errno=%d\n", errno);
        printf("CYXIA_RESOLV_PROBE done result=FAIL stage=resolve\n");
        return 1;
    }
    char text[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &answer, text, sizeof text)) {
        printf("CYXIA_RESOLV_PROBE inet-ntop-fail errno=%d\n", errno);
        printf("CYXIA_RESOLV_PROBE done result=FAIL stage=format\n");
        return 1;
    }
    printf("CYXIA_RESOLV_PROBE answer name=example.com a=%s\n", text);

    FILE *conf = fopen("/etc/resolv.conf", "r");
    if (!conf) {
        printf("CYXIA_RESOLV_PROBE resolv-conf=absent errno=%d\n", errno);
    } else {
        char line[128];
        while (fgets(line, sizeof line, conf)) {
            line[strcspn(line, "\r\n")] = '\0';
            printf("CYXIA_RESOLV_PROBE resolv-conf=%s\n", line);
        }
        fclose(conf);
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *resolved = NULL;
    int gai = getaddrinfo("example.com", "80", &hints, &resolved);
    if (gai == 0 && resolved) {
        struct sockaddr_in *addr = (struct sockaddr_in *)resolved->ai_addr;
        if (inet_ntop(AF_INET, &addr->sin_addr, text, sizeof text))
            printf("CYXIA_RESOLV_PROBE getaddrinfo a=%s\n", text);
        freeaddrinfo(resolved);
    } else {
        printf("CYXIA_RESOLV_PROBE getaddrinfo-fail errno=%d\n", gai);
    }
    printf("CYXIA_RESOLV_PROBE done result=OK\n");
    return 0;
}
