/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE: socket address types only. There are no sockets: the
 * host supplies the bind (wg_bind_ops_t).
 */

#ifndef WG_BARE_SYS_SOCKET_H
#define WG_BARE_SYS_SOCKET_H

#include <stdint.h>

typedef uint16_t sa_family_t;
typedef uint32_t socklen_t;

#define AF_UNSPEC 0
#define AF_INET   2
#define AF_INET6  10

struct sockaddr {
    sa_family_t sa_family;
    char sa_data[14];
};

struct sockaddr_storage {
    sa_family_t ss_family;
    char ss_pad[126];
} __attribute__((aligned(8)));

#endif /* WG_BARE_SYS_SOCKET_H */
