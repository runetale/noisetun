/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * The stdio the tests use, for the WG_PLATFORM_BARE test host
 * (tests/bare/bare_linux.c). It stands in front of the library's own
 * platform/bare/include/stdio.h, which has no streams.
 */

#ifndef WG_BARE_TEST_STDIO_H
#define WG_BARE_TEST_STDIO_H

#include <stdarg.h>
#include <stddef.h>

typedef struct wg_bare_file FILE;

extern FILE *const stdout;
extern FILE *const stderr;

int vsnprintf(char *buf, size_t size, const char *fmt, va_list ap);
int snprintf(char *buf, size_t size, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

int printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
int vprintf(const char *fmt, va_list ap);
int fprintf(FILE *f, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
int vfprintf(FILE *f, const char *fmt, va_list ap);
int puts(const char *s);
int fputs(const char *s, FILE *f);
int putchar(int c);
int fputc(int c, FILE *f);
int fflush(FILE *f);

/* Only "%02x": two hex digits into an unsigned int, which is all the
 * tests ask of it. Anything else stops the test. */
int sscanf(const char *s, const char *fmt, ...);

#endif /* WG_BARE_TEST_STDIO_H */
