/*
 * Minimal userspace IPv4 A resolver for CyxiaOS (no new syscall).
 *
 * It reads the trusted read-only /proc/cyxia/network-dns line for the DHCP
 * server list and uses ordinary AF_INET SOCK_DGRAM + poll already provided by
 * the Linux personality. Only a process holding the trusted InternetClient
 * network authority (e.g. net-web-probe) can actually send; an ordinary
 * process gets the existing EACCES from the network service.
 *
 * The two macros below exist for host fixture builds only. The guest defaults
 * are the real proc path and DNS port 53.
 */
#ifndef CYXIA_RESOLV_H
#define CYXIA_RESOLV_H

#include <netinet/in.h>

#ifndef CYXIA_RESOLV_MAX_SERVERS
#define CYXIA_RESOLV_MAX_SERVERS 3
#endif
#ifndef CYXIA_RESOLV_DNS_PATH
#define CYXIA_RESOLV_DNS_PATH "/proc/cyxia/network-dns"
#endif
#ifndef CYXIA_RESOLV_DNS_PORT
#define CYXIA_RESOLV_DNS_PORT 53
#endif

/* Parse the current CYXIA_NETDNS v1 line into out[0..count-1] in DHCP order.
 * Returns the server count (0..3), or -1 with errno set (EINVAL/ENOENT). */
int cyxia_resolv_servers(struct in_addr out[CYXIA_RESOLV_MAX_SERVERS]);

/* Resolve an IPv4 IN/A name. Tries servers in DHCP order; `attempts` is per
 * server (1..4) and `timeout_ms` is the wait for each attempt. Returns 0 and
 * writes out on success; on failure returns -1 with errno set (EINVAL for a
 * malformed name/policy, ETIMEDOUT when no server produced an A answer, or
 * the socket/read errno). This is not a general getaddrinfo: no AAAA, IPv6,
 * search suffix, caching, EDNS, TCP fallback or retransmit tuning. */
int cyxia_resolve_a(const char *name, unsigned attempts, unsigned timeout_ms,
                    struct in_addr *out);

#endif
