/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE: address text conversion (platform/bare/wg_bare_libc.c).
 */

#ifndef WG_BARE_ARPA_INET_H
#define WG_BARE_ARPA_INET_H

#include <netinet/in.h>

/* AF_INET and AF_INET6. inet_ntop writes the RFC 5952 form. */
const char *inet_ntop(int af, const void *restrict src, char *restrict dst,
                      socklen_t size);
int inet_pton(int af, const char *restrict src, void *restrict dst);

#endif /* WG_BARE_ARPA_INET_H */
