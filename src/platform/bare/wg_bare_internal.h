/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE: what its own source files share. Not for hosts.
 */

#ifndef WG_BARE_INTERNAL_H
#define WG_BARE_INTERNAL_H

#include <stddef.h>

/* The host's random hook and fatal hook (wg_bare_libc.c). */
void wg_bare_random(void *buf, size_t len);
_Noreturn void wg_bare_fatal(const char *msg);

/* Readies libsodium (wg_bare_sodium.c). Returns 0. */
int wg_bare_sodium_init(void);

#endif /* WG_BARE_INTERNAL_H */
