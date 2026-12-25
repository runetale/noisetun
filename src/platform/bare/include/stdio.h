/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE: formatting into a buffer only. There are no streams:
 * FILE and fprintf are declared so that headers with unused stream helpers
 * compile, and a call to one fails at link time.
 */

#ifndef WG_BARE_STDIO_H
#define WG_BARE_STDIO_H

#include <stdarg.h>
#include <stddef.h>

typedef struct wg_bare_file FILE;

/* Conversions: d i u x X c s p %, with flags - and 0, a width, a precision
 * for s, and the lengths hh h l ll z. No floating point. */
int vsnprintf(char *buf, size_t size, const char *fmt, va_list ap);
int snprintf(char *buf, size_t size, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
int fprintf(FILE *f, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

#endif /* WG_BARE_STDIO_H */
