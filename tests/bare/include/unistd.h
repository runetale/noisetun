/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE test host: usleep and sleep come from the library's
 * fibers (platform/wg_coop.h); _exit from tests/bare/bare_linux.c.
 */

#ifndef WG_BARE_TEST_UNISTD_H
#define WG_BARE_TEST_UNISTD_H

#include "platform/wg_platform.h"

_Noreturn void _exit(int status);

#endif /* WG_BARE_TEST_UNISTD_H */
