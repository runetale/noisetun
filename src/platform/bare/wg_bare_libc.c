/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE: the C library functions the library and libsodium call,
 * over the host interface in wg_bare.h. See that header.
 *
 * Build this file with -fno-builtin: otherwise the compiler may turn the
 * loops in memcpy and memset into calls to memcpy and memset.
 *
 * Nothing here locks. The library's threads are fibers on one CPU
 * (WG_PLATFORM_COOP) and none of these functions yields.
 */

#ifdef WG_PLATFORM_BARE

#include "wg_bare.h"

#include "wg_bare_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int errno;

static wg_bare_host_t g_host;

/* ────────────────────────────────────────
 * Fatal errors and logging
 * ──────────────────────────────────────── */

static _Noreturn void bare_fatal(const char *msg)
{
    if (g_host.fatal)
        g_host.fatal(g_host.ctx, msg);
    for (;;) {
#if defined(__x86_64__)
        __asm__ volatile("pause");
#elif defined(__aarch64__)
        __asm__ volatile("yield");
#endif
    }
}

_Noreturn void abort(void)
{
    bare_fatal("noisetun: abort");
}

_Noreturn void wg_bare_assert_fail(const char *expr, const char *file, int line)
{
    char msg[256];
    snprintf(msg, sizeof(msg), "noisetun: assertion failed: %s (%s:%d)", expr, file,
             line);
    bare_fatal(msg);
}

void wg_bare_log(const char *line, size_t len)
{
    if (g_host.log)
        g_host.log(g_host.ctx, line, len);
}

/* ────────────────────────────────────────
 * Memory and strings
 * ──────────────────────────────────────── */

void *memcpy(void *restrict dst, const void *restrict src, size_t n)
{
#if defined(__x86_64__)
    void *ret = dst;
    __asm__ volatile("rep movsb" : "+D"(dst), "+S"(src), "+c"(n) : : "memory");
    return ret;
#else
    unsigned char *d = dst;
    const unsigned char *s = src;
    while (n--)
        *d++ = *s++;
    return dst;
#endif
}

void *memmove(void *dst, const void *src, size_t n)
{
    unsigned char *d = dst;
    const unsigned char *s = src;
    if (d == s || n == 0)
        return dst;
    if ((uintptr_t)d < (uintptr_t)s || (uintptr_t)d >= (uintptr_t)s + n)
        return memcpy(dst, src, n);
    while (n--)
        d[n] = s[n];
    return dst;
}

void *memset(void *s, int c, size_t n)
{
#if defined(__x86_64__)
    void *p = s;
    __asm__ volatile("rep stosb" : "+D"(p), "+c"(n) : "a"(c) : "memory");
    return s;
#else
    unsigned char *p = s;
    while (n--)
        *p++ = (unsigned char)c;
    return s;
#endif
}

int memcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = a, *y = b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i])
            return x[i] < y[i] ? -1 : 1;
    }
    return 0;
}

void *memchr(const void *s, int c, size_t n)
{
    const unsigned char *p = s;
    for (size_t i = 0; i < n; i++) {
        if (p[i] == (unsigned char)c)
            return (void *)(p + i);
    }
    return NULL;
}

size_t strlen(const char *s)
{
    size_t n = 0;
    while (s[n])
        n++;
    return n;
}

int strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n)
{
    for (; n; n--, a++, b++) {
        if (*a != *b)
            return (unsigned char)*a - (unsigned char)*b;
        if (!*a)
            break;
    }
    return 0;
}

char *strchr(const char *s, int c)
{
    for (;; s++) {
        if (*s == (char)c)
            return (char *)s;
        if (!*s)
            return NULL;
    }
}

char *strrchr(const char *s, int c)
{
    const char *last = NULL;
    for (;; s++) {
        if (*s == (char)c)
            last = s;
        if (!*s)
            return (char *)last;
    }
}

static int digit_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'Z')
        return c - 'A' + 10;
    return 99;
}

unsigned long strtoul(const char *s, char **end, int base)
{
    const char *p = s;
    bool neg = false, any = false, overflow = false;
    unsigned long v = 0;

    while (*p == ' ' || (*p >= '\t' && *p <= '\r'))
        p++;
    if (*p == '+' || *p == '-')
        neg = *p++ == '-';
    if ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') &&
        digit_value(p[2]) < 16) {
        p += 2;
        base = 16;
    } else if (base == 0) {
        base = p[0] == '0' ? 8 : 10;
    }
    if (base < 2 || base > 36) {
        errno = EINVAL;
        if (end)
            *end = (char *)s;
        return 0;
    }

    for (;; p++) {
        int d = digit_value(*p);
        if (d >= base)
            break;
        any = true;
        if (v > (ULONG_MAX - (unsigned long)d) / (unsigned long)base)
            overflow = true;
        else
            v = v * (unsigned long)base + (unsigned long)d;
    }

    if (end)
        *end = (char *)(any ? p : s);
    if (overflow) {
        errno = ERANGE;
        return ULONG_MAX;
    }
    return neg ? -v : v;
}

/* ────────────────────────────────────────
 * Heap
 *
 * First fit over an address-ordered list of free blocks, which are joined
 * with their neighbors as they are freed. The library takes most of its
 * memory when a device starts and returns it when the device closes, so
 * the list stays short.
 *
 * A block is a header and whole units of the header's size. An allocation
 * has a tag right before the pointer it returns; the tag leads back to the
 * block, which lets an aligned allocation sit anywhere inside its block.
 * ──────────────────────────────────────── */

typedef struct heap_blk {
    struct heap_blk *next; /* next free block, by address */
    size_t units;          /* size of this block, header included */
} heap_blk_t;

typedef struct {
    size_t size; /* bytes the caller asked for */
    size_t back; /* from the returned pointer back to the block; 0 once freed */
} heap_tag_t;

#define HEAP_UNIT sizeof(heap_blk_t)

_Static_assert(sizeof(heap_blk_t) == 16 && sizeof(heap_tag_t) == 16,
               "the heap aligns to 16 bytes with 16-byte headers");

static heap_blk_t *g_free;
static uintptr_t g_heap_lo, g_heap_hi;
static size_t g_heap_used, g_heap_peak;

static void heap_init(void *base, size_t len)
{
    uintptr_t lo = ((uintptr_t)base + HEAP_UNIT - 1) & ~(uintptr_t)(HEAP_UNIT - 1);
    uintptr_t hi = ((uintptr_t)base + len) & ~(uintptr_t)(HEAP_UNIT - 1);

    g_heap_lo = lo;
    g_heap_hi = hi;
    g_heap_used = 0;
    g_heap_peak = 0;
    g_free = (heap_blk_t *)lo;
    g_free->next = NULL;
    g_free->units = (hi - lo) / HEAP_UNIT;
}

/* A block whose payload holds nbytes, or NULL. */
static heap_blk_t *heap_take(size_t nbytes)
{
    size_t units = (nbytes + HEAP_UNIT - 1) / HEAP_UNIT + 1;
    heap_blk_t **link = &g_free;

    for (heap_blk_t *p = g_free; p; link = &p->next, p = p->next) {
        if (p->units < units)
            continue;
        if (p->units == units) {
            *link = p->next;
        } else {
            /* Cut the tail off, so the free list does not change. */
            p->units -= units;
            p += p->units;
            p->units = units;
        }
        g_heap_used += units * HEAP_UNIT;
        if (g_heap_used > g_heap_peak)
            g_heap_peak = g_heap_used;
        return p;
    }
    return NULL;
}

static void heap_give(heap_blk_t *b)
{
    heap_blk_t *prev = NULL, *next = g_free;

    g_heap_used -= b->units * HEAP_UNIT;
    while (next && (uintptr_t)next < (uintptr_t)b) {
        prev = next;
        next = next->next;
    }

    if (next && b + b->units == next) {
        b->units += next->units;
        b->next = next->next;
    } else {
        b->next = next;
    }
    if (prev && prev + prev->units == b) {
        prev->units += b->units;
        prev->next = b->next;
    } else if (prev) {
        prev->next = b;
    } else {
        g_free = b;
    }
}

static void *heap_alloc(size_t align, size_t size)
{
    size_t slack = align > HEAP_UNIT ? align : 0;

    if (size == 0)
        size = 1;
    if (size > (size_t)(g_heap_hi - g_heap_lo) ||
        slack > (size_t)(g_heap_hi - g_heap_lo)) {
        errno = ENOMEM;
        return NULL;
    }

    heap_blk_t *b = heap_take(size + slack + sizeof(heap_tag_t));
    if (!b) {
        errno = ENOMEM;
        return NULL;
    }

    uintptr_t p = (uintptr_t)(b + 1) + sizeof(heap_tag_t);
    if (slack)
        p = (p + align - 1) & ~(uintptr_t)(align - 1);

    heap_tag_t *tag = (heap_tag_t *)p - 1;
    tag->size = size;
    tag->back = p - (uintptr_t)b;
    return (void *)p;
}

static heap_tag_t *heap_tag_of(void *ptr)
{
    uintptr_t p = (uintptr_t)ptr;
    heap_tag_t *tag = (heap_tag_t *)ptr - 1;

    if (p < g_heap_lo + HEAP_UNIT + sizeof(heap_tag_t) || p >= g_heap_hi ||
        (p & (HEAP_UNIT - 1)) != 0 || tag->back == 0 || tag->back > p - g_heap_lo)
        bare_fatal(
            "noisetun: free or realloc of a pointer that is not a live allocation");
    return tag;
}

void *malloc(size_t size)
{
    return heap_alloc(0, size);
}

void *calloc(size_t n, size_t size)
{
    if (size != 0 && n > SIZE_MAX / size) {
        errno = ENOMEM;
        return NULL;
    }
    void *p = heap_alloc(0, n * size);
    if (p)
        memset(p, 0, n * size);
    return p;
}

void free(void *ptr)
{
    if (!ptr)
        return;
    heap_tag_t *tag = heap_tag_of(ptr);
    heap_blk_t *b = (heap_blk_t *)((uintptr_t)ptr - tag->back);
    tag->back = 0;
    heap_give(b);
}

void *realloc(void *ptr, size_t size)
{
    if (!ptr)
        return malloc(size);

    size_t old = heap_tag_of(ptr)->size;
    void *p = malloc(size);
    if (!p)
        return NULL;
    memcpy(p, ptr, old < size ? old : size);
    free(ptr);
    return p;
}

int posix_memalign(void **out, size_t align, size_t size)
{
    if (align < sizeof(void *) || (align & (align - 1)) != 0)
        return EINVAL;
    void *p = heap_alloc(align, size);
    if (!p)
        return ENOMEM;
    *out = p;
    return 0;
}

size_t wg_bare_heap_used(void)
{
    return g_heap_used;
}

size_t wg_bare_heap_peak(void)
{
    return g_heap_peak;
}

/* ────────────────────────────────────────
 * Formatting
 * ──────────────────────────────────────── */

typedef struct {
    char *buf;
    size_t size;
    size_t len; /* characters produced, stored or not */
} fmt_out_t;

static void fmt_putc(fmt_out_t *o, char c)
{
    if (o->len + 1 < o->size)
        o->buf[o->len] = c;
    o->len++;
}

static void fmt_pad(fmt_out_t *o, char c, int n)
{
    while (n-- > 0)
        fmt_putc(o, c);
}

/* Writes the digits of v, and neg's sign, in a field of width. */
static void fmt_number(fmt_out_t *o, unsigned long long v, unsigned base, bool upper,
                       bool neg, bool left, bool zero, int width)
{
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[24];
    int n = 0;

    do {
        tmp[n++] = digits[v % base];
        v /= base;
    } while (v);

    int pad = width - n - (neg ? 1 : 0);
    if (!left && !zero)
        fmt_pad(o, ' ', pad);
    if (neg)
        fmt_putc(o, '-');
    if (!left && zero)
        fmt_pad(o, '0', pad);
    while (n)
        fmt_putc(o, tmp[--n]);
    if (left)
        fmt_pad(o, ' ', pad);
}

int vsnprintf(char *buf, size_t size, const char *fmt, va_list ap)
{
    fmt_out_t o = {.buf = buf, .size = size, .len = 0};

    for (; *fmt; fmt++) {
        if (*fmt != '%') {
            fmt_putc(&o, *fmt);
            continue;
        }
        fmt++;

        bool left = false, zero = false;
        for (;; fmt++) {
            if (*fmt == '-')
                left = true;
            else if (*fmt == '0')
                zero = true;
            else if (*fmt != '+' && *fmt != ' ' && *fmt != '#')
                break; /* those three are read and have no effect */
        }

        int width = 0;
        if (*fmt == '*') {
            width = va_arg(ap, int);
            if (width < 0) {
                left = true;
                width = -width;
            }
            fmt++;
        } else {
            while (*fmt >= '0' && *fmt <= '9')
                width = width * 10 + (*fmt++ - '0');
        }

        int prec = -1;
        if (*fmt == '.') {
            fmt++;
            prec = 0;
            if (*fmt == '*') {
                prec = va_arg(ap, int);
                fmt++;
            } else {
                while (*fmt >= '0' && *fmt <= '9')
                    prec = prec * 10 + (*fmt++ - '0');
            }
        }

        /* 0: int, 1: long, 2: long long, 3: size_t, -1: short, -2: char */
        int len = 0;
        if (*fmt == 'l') {
            len = 1;
            if (*++fmt == 'l') {
                len = 2;
                fmt++;
            }
        } else if (*fmt == 'h') {
            len = -1;
            if (*++fmt == 'h') {
                len = -2;
                fmt++;
            }
        } else if (*fmt == 'z') {
            len = 3;
            fmt++;
        }

        switch (*fmt) {
        case 'd':
        case 'i': {
            long long v;
            if (len == 2)
                v = va_arg(ap, long long);
            else if (len == 1)
                v = va_arg(ap, long);
            else if (len == 3)
                v = (long long)va_arg(ap, size_t);
            else if (len == -1)
                v = (short)va_arg(ap, int);
            else if (len == -2)
                v = (signed char)va_arg(ap, int);
            else
                v = va_arg(ap, int);
            unsigned long long mag =
                v < 0 ? 0ULL - (unsigned long long)v : (unsigned long long)v;
            fmt_number(&o, mag, 10, false, v < 0, left, zero, width);
            break;
        }
        case 'u':
        case 'x':
        case 'X': {
            unsigned long long v;
            if (len == 2)
                v = va_arg(ap, unsigned long long);
            else if (len == 1)
                v = va_arg(ap, unsigned long);
            else if (len == 3)
                v = va_arg(ap, size_t);
            else if (len == -1)
                v = (unsigned short)va_arg(ap, unsigned int);
            else if (len == -2)
                v = (unsigned char)va_arg(ap, unsigned int);
            else
                v = va_arg(ap, unsigned int);
            fmt_number(&o, v, *fmt == 'u' ? 10 : 16, *fmt == 'X', false, left, zero,
                       width);
            break;
        }
        case 'p':
            fmt_putc(&o, '0');
            fmt_putc(&o, 'x');
            fmt_number(&o, (uintptr_t)va_arg(ap, void *), 16, false, false, left, zero,
                       width > 2 ? width - 2 : 0);
            break;
        case 'c':
            if (!left)
                fmt_pad(&o, ' ', width - 1);
            fmt_putc(&o, (char)va_arg(ap, int));
            if (left)
                fmt_pad(&o, ' ', width - 1);
            break;
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s)
                s = "(null)";
            int n = 0;
            while (s[n] && (prec < 0 || n < prec))
                n++;
            if (!left)
                fmt_pad(&o, ' ', width - n);
            for (int i = 0; i < n; i++)
                fmt_putc(&o, s[i]);
            if (left)
                fmt_pad(&o, ' ', width - n);
            break;
        }
        case '%':
            fmt_putc(&o, '%');
            break;
        case '\0':
            fmt--; /* a lone '%' at the end: stop at the terminator */
            break;
        case 'f':
        case 'F':
        case 'e':
        case 'E':
        case 'g':
        case 'G':
        case 'a':
        case 'A':
            /* Not supported. Take the argument all the same, so that those
             * after it are read from the right place, and show the
             * conversion itself. */
            (void)va_arg(ap, double);
            fmt_putc(&o, '%');
            fmt_putc(&o, *fmt);
            break;
        default:
            /* Unknown: show the conversion itself. What it would have taken
             * is not known, so later arguments may be misread. */
            fmt_putc(&o, '%');
            fmt_putc(&o, *fmt);
            break;
        }
    }

    if (size)
        buf[o.len < size ? o.len : size - 1] = '\0';
    return (int)o.len;
}

int snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n;
}

/* ────────────────────────────────────────
 * Address text
 * ──────────────────────────────────────── */

static int pton4(const char *src, uint8_t out[4])
{
    uint8_t tmp[4];
    int octets = 0;
    bool saw_digit = false;
    unsigned v = 0;

    for (;; src++) {
        char c = *src;
        if (c >= '0' && c <= '9') {
            if (saw_digit && v == 0)
                return 0; /* leading zero */
            v = v * 10 + (unsigned)(c - '0');
            if (v > 255)
                return 0;
            saw_digit = true;
        } else if (c == '.' || c == '\0') {
            if (!saw_digit || octets == 4)
                return 0;
            tmp[octets++] = (uint8_t)v;
            v = 0;
            saw_digit = false;
            if (c == '\0')
                break;
        } else {
            return 0;
        }
    }
    if (octets != 4)
        return 0;
    memcpy(out, tmp, 4);
    return 1;
}

static int pton6(const char *src, uint8_t out[16])
{
    uint8_t tmp[16] = {0};
    int pos = 0;       /* bytes written */
    int gap = -1;      /* where "::" was, in bytes */
    const char *group; /* start of the current group */
    unsigned v = 0;
    int ndigits = 0;

    if (src[0] == ':') {
        if (src[1] != ':')
            return 0;
        src++;
    }
    group = src;

    for (;; src++) {
        char c = *src;
        int d = digit_value(c);
        if (c != '\0' && d < 16) {
            if (++ndigits > 4)
                return 0;
            v = (v << 4) | (unsigned)d;
            continue;
        }
        if (c == ':') {
            if (ndigits == 0) {
                if (gap >= 0)
                    return 0; /* a second "::" */
                gap = pos;
                group = src + 1;
                continue;
            }
            if (src[1] == '\0' || pos + 2 > 16)
                return 0; /* a lone trailing ':' */
            tmp[pos++] = (uint8_t)(v >> 8);
            tmp[pos++] = (uint8_t)v;
            v = 0;
            ndigits = 0;
            group = src + 1;
            continue;
        }
        if (c == '.' && pos + 4 <= 16 && pton4(group, tmp + pos)) {
            pos += 4;
            ndigits = 0;
            break; /* a dotted quad ends the address */
        }
        if (c != '\0')
            return 0;
        break;
    }

    if (ndigits) {
        if (pos + 2 > 16)
            return 0;
        tmp[pos++] = (uint8_t)(v >> 8);
        tmp[pos++] = (uint8_t)v;
    }

    if (gap >= 0) {
        if (pos == 16)
            return 0; /* "::" must stand for at least one group */
        int tail = pos - gap;
        memmove(tmp + 16 - tail, tmp + gap, (size_t)tail);
        memset(tmp + gap, 0, (size_t)(16 - pos));
    } else if (pos != 16) {
        return 0;
    }

    memcpy(out, tmp, 16);
    return 1;
}

int inet_pton(int af, const char *restrict src, void *restrict dst)
{
    if (af == AF_INET)
        return pton4(src, dst);
    if (af == AF_INET6)
        return pton6(src, dst);
    errno = EAFNOSUPPORT;
    return -1;
}

static int ntop4(const uint8_t a[4], char *out, size_t size)
{
    return snprintf(out, size, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
}

const char *inet_ntop(int af, const void *restrict src, char *restrict dst,
                      socklen_t size)
{
    char tmp[INET6_ADDRSTRLEN];
    int n;

    if (af == AF_INET) {
        n = ntop4(src, tmp, sizeof(tmp));
    } else if (af == AF_INET6) {
        const uint8_t *a = src;
        unsigned words[8];
        int best = -1, best_len = 0;

        for (int i = 0; i < 8; i++)
            words[i] = ((unsigned)a[i * 2] << 8) | a[i * 2 + 1];

        /* The longest run of zero groups, if two or more, becomes "::". */
        for (int i = 0; i < 8;) {
            int j = i;
            while (j < 8 && words[j] == 0)
                j++;
            if (j - i > best_len && j - i >= 2) {
                best = i;
                best_len = j - i;
            }
            i = j > i ? j : i + 1;
        }

        /* ::a.b.c.d and ::ffff:a.b.c.d keep the dotted quad. */
        bool quad = best == 0 && (best_len == 6 || (best_len == 5 && words[5] == 0xffff));
        int ngroups = quad ? 6 : 8;

        n = 0;
        for (int i = 0; i < ngroups; i++) {
            if (i == best) {
                tmp[n++] = ':';
                i += best_len - 1;
                continue;
            }
            if (i != 0)
                tmp[n++] = ':';
            n += snprintf(tmp + n, sizeof(tmp) - (size_t)n, "%x", words[i]);
        }
        bool open_end = best >= 0 && best + best_len == ngroups;
        if (open_end || quad)
            tmp[n++] = ':';
        if (open_end && quad && best_len != ngroups)
            n--; /* "::" then the quad: the run's own ':' already separates them */
        if (quad)
            n += ntop4(a + 12, tmp + n, sizeof(tmp) - (size_t)n);
        tmp[n] = '\0';
    } else {
        errno = EAFNOSUPPORT;
        return NULL;
    }

    if ((size_t)n + 1 > size) {
        errno = ENOSPC;
        return NULL;
    }
    memcpy(dst, tmp, (size_t)n + 1);
    return dst;
}

/* ────────────────────────────────────────
 * Clocks and random bytes
 * ──────────────────────────────────────── */

int clock_gettime(clockid_t clk, struct timespec *ts)
{
    uint64_t ns;

    if (clk == CLOCK_MONOTONIC) {
        ns = g_host.monotonic_ns(g_host.ctx);
    } else if (clk == CLOCK_REALTIME) {
        ns = g_host.realtime_ns(g_host.ctx);
    } else {
        errno = EINVAL;
        return -1;
    }
    ts->tv_sec = (time_t)(ns / 1000000000ULL);
    ts->tv_nsec = (long)(ns % 1000000000ULL);
    return 0;
}

void wg_bare_random(void *buf, size_t len)
{
    g_host.random(g_host.ctx, buf, len);
}

_Noreturn void wg_bare_fatal(const char *msg)
{
    bare_fatal(msg);
}

/* ────────────────────────────────────────
 * Start
 * ──────────────────────────────────────── */

int wg_bare_init(const wg_bare_host_t *host)
{
    /* Room for the smallest device is far more than this; the check only
     * keeps the heap's own arithmetic sound. */
    if (!host || !host->heap || host->heap_len < 64 * HEAP_UNIT || !host->monotonic_ns ||
        !host->realtime_ns || !host->random)
        return -1;

    g_host = *host;
    heap_init(host->heap, host->heap_len);
    return wg_bare_sodium_init();
}

#else /* !WG_PLATFORM_BARE */

typedef int wg_bare_libc_unused; /* ISO C forbids an empty translation unit */

#endif /* WG_PLATFORM_BARE */
