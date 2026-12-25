/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * Default logger implementation: stderr, or the host's log hook on
 * WG_PLATFORM_BARE.
 *
 * Reference: wireguard-go/device/logger.go
 */

#include "wg_logger.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>

#ifdef WG_PLATFORM_BARE
#include "platform/bare/wg_bare.h"
#endif

static void stderr_log(void *ctx, wg_log_level_t level, const char *fmt, ...)
{
    wg_log_level_t min_level = (wg_log_level_t)(uintptr_t)ctx;

    if (level < min_level)
        return;

    const char *prefix;
    switch (level) {
    case WG_LOG_VERBOSE:
        prefix = "[VERBOSE] ";
        break;
    case WG_LOG_ERROR:
        prefix = "[ERROR] ";
        break;
    default:
        prefix = "";
        break;
    }

    va_list ap;
    va_start(ap, fmt);

#ifdef WG_PLATFORM_BARE
    /* No stderr: the line goes to the host's log hook, cut at the buffer. */
    char line[512];
    int n = snprintf(line, sizeof(line), "%s", prefix);
    n += vsnprintf(line + n, sizeof(line) - (size_t)n, fmt, ap);
    wg_bare_log(line, (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1);
#else
#ifdef _WIN32
    _lock_file(stderr);
#else
    flockfile(stderr);
#endif
    fputs(prefix, stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
#ifdef _WIN32
    _unlock_file(stderr);
#else
    funlockfile(stderr);
#endif
#endif /* WG_PLATFORM_BARE */

    va_end(ap);
}

wg_logger_t wg_logger_default(wg_log_level_t min_level)
{
    return (wg_logger_t){
        .log = stderr_log,
        .ctx = (void *)(uintptr_t)min_level,
    };
}
