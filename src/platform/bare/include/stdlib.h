/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE: the part of <stdlib.h> the library uses. The heap is the
 * one region the host passes to wg_bare_init().
 */

#ifndef WG_BARE_STDLIB_H
#define WG_BARE_STDLIB_H

#include <stddef.h>

void *malloc(size_t size);
void *calloc(size_t n, size_t size);
void *realloc(void *ptr, size_t size);
void free(void *ptr);
int posix_memalign(void **out, size_t align, size_t size);
unsigned long strtoul(const char *s, char **end, int base);
_Noreturn void abort(void);

#endif /* WG_BARE_STDLIB_H */
