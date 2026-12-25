/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE: the C library functions in
 * src/platform/bare/wg_bare_libc.c. The library's own tests reach most of
 * them only by the paths the library takes; this covers the rest.
 */

#include "platform/bare/wg_bare.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PASS(name) printf("  PASS: %s\n", name)

/* ──────────────────────────────────────── */

static void test_mem(void)
{
    uint8_t a[64], b[64];

    for (size_t i = 0; i < sizeof(a); i++)
        a[i] = (uint8_t)i;
    assert(memset(b, 0xAB, sizeof(b)) == b);
    for (size_t i = 0; i < sizeof(b); i++)
        assert(b[i] == 0xAB);
    assert(memcpy(b, a, sizeof(a)) == b);
    assert(memcmp(a, b, sizeof(a)) == 0);

    /* Overlap, both ways. */
    assert(memmove(b + 4, b, 32) == b + 4);
    for (size_t i = 0; i < 32; i++)
        assert(b[i + 4] == i);
    memcpy(b, a, sizeof(a));
    memmove(b, b + 4, 32);
    for (size_t i = 0; i < 32; i++)
        assert(b[i] == i + 4);

    b[10] = 0;
    assert(memcmp(a, b, 10) < 0 && memcmp(b, a, 10) > 0);
    assert(memcmp(a, b, 0) == 0);
    assert(memchr(a, 7, sizeof(a)) == a + 7);
    assert(memchr(a, 200, sizeof(a)) == NULL);

    assert(strlen("") == 0 && strlen("noise") == 5);
    assert(strcmp("abc", "abc") == 0 && strcmp("abc", "abd") < 0 && strcmp("b", "a") > 0);
    assert(strcmp("ab", "abc") < 0);
    assert(strncmp("abcx", "abcy", 3) == 0 && strncmp("abcx", "abcy", 4) < 0);

    const char *s = "key=va=lue";
    assert(strchr(s, '=') == s + 3 && strrchr(s, '=') == s + 6);
    assert(strchr(s, 'z') == NULL && strrchr(s, 'z') == NULL);
    assert(strchr(s, '\0') == s + 10);
    PASS("memory and strings");
}

static void test_strtoul(void)
{
    char *end;

    assert(strtoul("51820", &end, 10) == 51820 && *end == '\0');
    assert(strtoul("  42x", &end, 10) == 42 && *end == 'x');
    assert(strtoul("ff", &end, 16) == 255 && *end == '\0');
    assert(strtoul("0x1F", &end, 16) == 31 && *end == '\0');
    assert(strtoul("0x1F", &end, 0) == 31 && strtoul("017", &end, 0) == 15);
    assert(strtoul("0x", &end, 16) == 0 && *end == 'x');

    const char *none = "port";
    assert(strtoul(none, &end, 10) == 0 && end == none);

    errno = 0;
    assert(strtoul("99999999999999999999999", &end, 10) == ULONG_MAX);
    assert(errno == ERANGE && *end == '\0');
    errno = 0;
    assert(strtoul("18446744073709551615", &end, 10) == ULONG_MAX && errno == 0);
    PASS("strtoul");
}

static void expect_fmt(const char *want, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

static void expect_fmt(const char *want, const char *fmt, ...)
{
    char buf[128];
    va_list ap;

    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (strcmp(buf, want) != 0 || n != (int)strlen(want)) {
        printf("  FAIL: format \"%s\": got \"%s\" (%d), want \"%s\"\n", fmt, buf, n,
               want);
        assert(0 && "formatting");
    }
}

static void test_printf(void)
{
    expect_fmt("plain", "plain");
    expect_fmt("a=1 b=-2", "a=%d b=%d", 1, -2);
    expect_fmt("-2147483648", "%d", INT_MIN);
    expect_fmt("4294967295", "%u", UINT_MAX);
    expect_fmt("18446744073709551615", "%llu", ULLONG_MAX);
    expect_fmt("-9223372036854775808", "%lld", LLONG_MIN);
    expect_fmt("18446744073709551615", "%zu", SIZE_MAX);
    expect_fmt("0a ff 00", "%02x %02x %02x", 10, 255, 0);
    expect_fmt("DEADBEEF", "%X", 0xDEADBEEFu);
    expect_fmt("[   42]", "[%5d]", 42);
    expect_fmt("[42   ]", "[%-5d]", 42);
    expect_fmt("[-0042]", "[%05d]", -42);
    expect_fmt("[  -42]", "[%5d]", -42);
    expect_fmt("[ab   ]", "[%-5s]", "ab");
    expect_fmt("[   ab]", "[%5s]", "ab");
    expect_fmt("[ab]", "[%.2s]", "abcdef");
    expect_fmt("[abc]", "[%.*s]", 3, "abcdef");
    expect_fmt("[  7]", "[%*d]", 3, 7);
    expect_fmt("(null)", "%s", (const char *)NULL);
    expect_fmt("x%y", "x%cy", '%');
    expect_fmt("100%", "100%%");
    expect_fmt("255", "%hhu", 0x1FF);
    expect_fmt("0x1000", "%p", (void *)0x1000);

    /* Truncation: the result is cut and terminated, the length is not. */
    char small[6];
    assert(snprintf(small, sizeof(small), "%s", "handshake") == 9);
    assert(strcmp(small, "hands") == 0);
    assert(snprintf(NULL, 0, "%d", 12345) == 5);
    char one[1] = {'x'};
    assert(snprintf(one, sizeof(one), "abc") == 3 && one[0] == '\0');
    /* An unsupported conversion still takes its argument, and the flags
     * with no effect are read, so what follows is not misread. */
    char odd[32];
    assert(snprintf(odd, sizeof(odd), "%.1f|%d", 2.5, 7) == 4);
    assert(strcmp(odd, "%f|7") == 0);
    assert(snprintf(odd, sizeof(odd), "%+d|%#x|% d", 5, 255u, 9) == 6);
    assert(strcmp(odd, "5|ff|9") == 0);
    PASS("snprintf");
}

static void expect_ip6(const char *text, const char *canonical)
{
    uint8_t addr[16];
    char out[INET6_ADDRSTRLEN];

    if (inet_pton(AF_INET6, text, addr) != 1) {
        printf("  FAIL: inet_pton rejected \"%s\"\n", text);
        assert(0 && "inet_pton");
    }
    assert(inet_ntop(AF_INET6, addr, out, sizeof(out)) == out);
    if (strcmp(out, canonical) != 0) {
        printf("  FAIL: \"%s\" printed as \"%s\", want \"%s\"\n", text, out, canonical);
        assert(0 && "inet_ntop");
    }
}

static void test_inet(void)
{
    uint8_t a4[4];
    uint8_t a6[16];
    char out[INET6_ADDRSTRLEN];

    assert(inet_pton(AF_INET, "192.168.1.254", a4) == 1);
    assert(a4[0] == 192 && a4[1] == 168 && a4[2] == 1 && a4[3] == 254);
    assert(inet_ntop(AF_INET, a4, out, sizeof(out)) == out);
    assert(strcmp(out, "192.168.1.254") == 0);
    assert(inet_pton(AF_INET, "0.0.0.0", a4) == 1);
    assert(inet_pton(AF_INET, "255.255.255.255", a4) == 1);

    static const char *const bad4[] = {"",         "1.2.3",   "1.2.3.4.5", "256.1.1.1",
                                       "1.2.3.",   ".1.2.3",  "1..2.3",    "01.2.3.4",
                                       "1.2.3.4 ", "a.b.c.d", "1.2.3.-4"};
    for (size_t i = 0; i < sizeof(bad4) / sizeof(bad4[0]); i++)
        assert(inet_pton(AF_INET, bad4[i], a4) == 0);

    expect_ip6("::", "::");
    expect_ip6("::1", "::1");
    expect_ip6("1::", "1::");
    expect_ip6("fd00::1", "fd00::1");
    expect_ip6("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1");
    expect_ip6("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1");
    expect_ip6("2001:DB8::A", "2001:db8::a");
    expect_ip6("1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8");
    expect_ip6("1:0:3:4:5:6:7:8", "1:0:3:4:5:6:7:8"); /* one zero group stays */
    expect_ip6("0:0:3:4:5:6:0:0", "::3:4:5:6:0:0");   /* the first of equal runs */
    expect_ip6("1:2:3:4:5:6:7::", "1:2:3:4:5:6:7:0");
    expect_ip6("fe80::1:2:3:4", "fe80::1:2:3:4");
    expect_ip6("::ffff:192.0.2.1", "::ffff:192.0.2.1");
    expect_ip6("::192.0.2.1", "::192.0.2.1");
    expect_ip6("64:ff9b::192.0.2.33", "64:ff9b::c000:221");

    static const char *const bad6[] = {"",
                                       ":",
                                       ":::",
                                       "1::2::3",
                                       "1:2:3:4:5:6:7",
                                       "1:2:3:4:5:6:7:8:9",
                                       "12345::",
                                       "g::1",
                                       "1:2:3:4:5:6:7:8::",
                                       "::1.2.3",
                                       "1:",
                                       ":1",
                                       "::1 ",
                                       "1.2.3.4"};
    for (size_t i = 0; i < sizeof(bad6) / sizeof(bad6[0]); i++) {
        if (inet_pton(AF_INET6, bad6[i], a6) != 0) {
            printf("  FAIL: inet_pton accepted \"%s\"\n", bad6[i]);
            assert(0 && "inet_pton");
        }
    }

    /* A buffer one byte short. */
    assert(inet_pton(AF_INET6, "fd00::1", a6) == 1);
    errno = 0;
    assert(inet_ntop(AF_INET6, a6, out, 7) == NULL && errno == ENOSPC);
    assert(inet_ntop(AF_INET6, a6, out, 8) == out);

    errno = 0;
    assert(inet_pton(99, "1.2.3.4", a4) == -1 && errno == EAFNOSUPPORT);
    PASS("inet_pton and inet_ntop");
}

/* ──────────────────────────────────────── */

static uint32_t g_rng = 0x12345678;

static uint32_t rng(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

static void test_heap(void)
{
    size_t base = wg_bare_heap_used();

    /* Basic shapes. */
    void *p = malloc(0);
    assert(p != NULL);
    free(p);
    free(NULL);

    uint8_t *z = calloc(100, 7);
    assert(z != NULL);
    for (size_t i = 0; i < 700; i++)
        assert(z[i] == 0);
    assert(calloc(SIZE_MAX / 2, 4) == NULL);
    assert(malloc(SIZE_MAX - 64) == NULL);

    /* realloc keeps the contents, up and down. */
    for (size_t i = 0; i < 700; i++)
        z[i] = (uint8_t)i;
    z = realloc(z, 5000);
    assert(z != NULL);
    for (size_t i = 0; i < 700; i++)
        assert(z[i] == (uint8_t)i);
    z = realloc(z, 10);
    assert(z != NULL);
    for (size_t i = 0; i < 10; i++)
        assert(z[i] == (uint8_t)i);
    free(z);
    z = realloc(NULL, 32);
    assert(z != NULL);
    free(z);

    /* Alignment. */
    for (size_t align = sizeof(void *); align <= 4096; align <<= 1) {
        void *a = NULL;
        assert(posix_memalign(&a, align, 100) == 0 && a != NULL);
        assert(((uintptr_t)a & (align - 1)) == 0);
        memset(a, 0x5A, 100);
        free(a);
    }
    void *bad = NULL;
    assert(posix_memalign(&bad, 3, 100) == EINVAL);
    assert(posix_memalign(&bad, 48, 100) == EINVAL);
    void *tiny = malloc(1);
    assert(tiny != NULL && ((uintptr_t)tiny & 15) == 0);

    assert(wg_bare_heap_used() > base);

    /* Many blocks of mixed size and alignment, freed in a random order,
     * each checked for its own pattern: none overlaps another. */
    enum { N = 2000 };
    static struct {
        uint8_t *p;
        size_t len;
    } blk[N];

    for (int round = 0; round < 4; round++) {
        for (int i = 0; i < N; i++) {
            size_t len = 1 + rng() % 3000;
            void *q = NULL;
            if (rng() % 4 == 0) {
                size_t align = (size_t)16 << (rng() % 5);
                assert(posix_memalign(&q, align, len) == 0);
                assert(((uintptr_t)q & (align - 1)) == 0);
            } else {
                q = malloc(len);
            }
            assert(q != NULL);
            memset(q, i & 0xFF, len);
            blk[i].p = q;
            blk[i].len = len;
        }
        for (int i = N - 1; i > 0; i--) {
            int j = (int)(rng() % (uint32_t)(i + 1));
            uint8_t *tp = blk[i].p;
            size_t tl = blk[i].len;
            blk[i] = blk[j];
            blk[j].p = tp;
            blk[j].len = tl;
        }
        for (int i = 0; i < N; i++) {
            uint8_t v = blk[i].p[0];
            for (size_t k = 0; k < blk[i].len; k++)
                assert(blk[i].p[k] == v);
            free(blk[i].p);
        }
    }

    free(tiny);

    /* Everything is back, and in one piece: what was the peak can be had
     * again as a single block. */
    assert(wg_bare_heap_used() == base);
    size_t peak = wg_bare_heap_peak();
    void *big = malloc(peak);
    assert(big != NULL);
    free(big);
    assert(wg_bare_heap_used() == base);
    PASS("heap");
}

int main(void)
{
    printf("=== test_bare_libc ===\n");
    test_mem();
    test_strtoul();
    test_printf();
    test_inet();
    test_heap();
    printf("=== ALL PASSED ===\n");
    return 0;
}
