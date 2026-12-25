/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * A WG_PLATFORM_BARE host that is a Linux x86-64 process: the library's
 * tests, unchanged, linked with no C library and run with system calls
 * alone. It is how the bare build is tested without a kernel to boot
 * (scripts/test_bare.sh).
 *
 * What a real host supplies is here in its smallest form: a block of
 * memory, the two clocks, random bytes and somewhere for text to go. The
 * rest is what the tests want that the library does not: stdio streams,
 * exit, and crypto_box_keypair.
 */

#include "platform/bare/wg_bare.h"

#include <sodium.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(__x86_64__)
#error "tests/bare/bare_linux.c is for x86-64 Linux"
#endif

#define SYS_write         1
#define SYS_clock_gettime 228
#define SYS_exit_group    231
#define SYS_getrandom     318

static long sys3(long nr, long a, long b, long c)
{
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return ret;
}

_Noreturn void _exit(int status)
{
    for (;;)
        sys3(SYS_exit_group, status, 0, 0);
}

_Noreturn void exit(int status)
{
    _exit(status);
}

static void write_all(int fd, const char *p, size_t len)
{
    while (len) {
        long n = sys3(SYS_write, fd, (long)p, (long)len);
        if (n <= 0)
            return;
        p += n;
        len -= (size_t)n;
    }
}

/* ────────────────────────────────────────
 * Host hooks
 * ──────────────────────────────────────── */

static uint64_t linux_clock(int clk)
{
    /* The kernel's timespec: two 64-bit words. */
    int64_t ts[2] = {0, 0};
    sys3(SYS_clock_gettime, clk, (long)ts, 0);
    return (uint64_t)ts[0] * 1000000000ULL + (uint64_t)ts[1];
}

static uint64_t host_monotonic_ns(void *ctx)
{
    (void)ctx;
    return linux_clock(1);
}

static uint64_t host_realtime_ns(void *ctx)
{
    (void)ctx;
    return linux_clock(0);
}

static void host_random(void *ctx, void *buf, size_t len)
{
    (void)ctx;
    unsigned char *p = buf;
    while (len) {
        long n = sys3(SYS_getrandom, (long)p, (long)len, 0);
        if (n <= 0)
            _exit(111);
        p += n;
        len -= (size_t)n;
    }
}

static void host_log(void *ctx, const char *line, size_t len)
{
    (void)ctx;
    write_all(2, line, len);
    write_all(2, "\n", 1);
}

static _Noreturn void host_fatal(void *ctx, const char *msg)
{
    (void)ctx;
    write_all(2, msg, strlen(msg));
    write_all(2, "\n", 1);
    _exit(134); /* what a shell shows for SIGABRT */
}

/* ────────────────────────────────────────
 * What the tests use beyond the library
 * ──────────────────────────────────────── */

struct wg_bare_file {
    int fd;
};

static struct wg_bare_file g_stdout = {1}, g_stderr = {2};
FILE *const stdout = &g_stdout;
FILE *const stderr = &g_stderr;

int vfprintf(FILE *f, const char *fmt, va_list ap)
{
    char buf[2048];
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    write_all(f->fd, buf, (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1);
    return n;
}

int fprintf(FILE *f, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vfprintf(f, fmt, ap);
    va_end(ap);
    return n;
}

int vprintf(const char *fmt, va_list ap)
{
    return vfprintf(stdout, fmt, ap);
}

int printf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vfprintf(stdout, fmt, ap);
    va_end(ap);
    return n;
}

int fputs(const char *s, FILE *f)
{
    write_all(f->fd, s, strlen(s));
    return 0;
}

int puts(const char *s)
{
    fputs(s, stdout);
    write_all(1, "\n", 1);
    return 0;
}

int fputc(int c, FILE *f)
{
    char ch = (char)c;
    write_all(f->fd, &ch, 1);
    return c;
}

int putchar(int c)
{
    return fputc(c, stdout);
}

int fflush(FILE *f)
{
    (void)f;
    return 0;
}

int sscanf(const char *s, const char *fmt, ...)
{
    if (strcmp(fmt, "%02x") != 0)
        host_fatal(NULL, "tests/bare: sscanf handles \"%02x\" only");

    unsigned v = 0;
    int n = 0;
    for (; n < 2; n++) {
        char c = s[n];
        unsigned d;
        if (c >= '0' && c <= '9')
            d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = (unsigned)(c - 'a') + 10;
        else if (c >= 'A' && c <= 'F')
            d = (unsigned)(c - 'A') + 10;
        else
            break;
        v = v << 4 | d;
    }
    if (n == 0)
        return 0;

    va_list ap;
    va_start(ap, fmt);
    *va_arg(ap, unsigned *) = v;
    va_end(ap);
    return 1;
}

time_t time(time_t *out)
{
    time_t t = (time_t)(linux_clock(0) / 1000000000ULL);
    if (out)
        *out = t;
    return t;
}

char *getenv(const char *name)
{
    (void)name;
    return NULL;
}

/* libsodium's own is in crypto_box, which the bare build leaves out. */
int crypto_box_keypair(unsigned char *pk, unsigned char *sk)
{
    randombytes_buf(sk, 32);
    return crypto_scalarmult_base(pk, sk);
}

/* ────────────────────────────────────────
 * Entry
 * ──────────────────────────────────────── */

#ifndef WG_BARE_TEST_HEAP
#define WG_BARE_TEST_HEAP (256u << 20)
#endif

static unsigned char g_heap[WG_BARE_TEST_HEAP];

int main(int argc, char **argv);
int wg_bare_test_start(void);

int wg_bare_test_start(void)
{
    static char name[] = "test";
    static char *argv[] = {name, NULL};
    wg_bare_host_t host = {
        .heap = g_heap,
        .heap_len = sizeof(g_heap),
        .monotonic_ns = host_monotonic_ns,
        .realtime_ns = host_realtime_ns,
        .random = host_random,
        .log = host_log,
        .fatal = host_fatal,
    };

    if (wg_bare_init(&host) != 0)
        host_fatal(NULL, "wg_bare_init failed");

    int rc = main(1, argv);

    printf("  bare heap: %lu KiB at peak, %lu bytes still held\n",
           (unsigned long)(wg_bare_heap_peak() >> 10),
           (unsigned long)wg_bare_heap_used());
    if (rc == 0 && wg_bare_heap_used() != 0) {
        printf("  FAIL: the test returned without freeing all it allocated\n");
        rc = 1;
    }
    return rc;
}

/* The kernel enters here with the stack 16-byte aligned and no return
 * address. */
__asm__(".text\n"
        ".globl _start\n"
        "_start:\n"
        "    xorl %ebp, %ebp\n"
        "    andq $-16, %rsp\n"
        "    call wg_bare_test_start\n"
        "    movl %eax, %edi\n"
        "    call _exit\n");
