#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2025-2026 Runetale Inc.
# Copyright (C) 2025-2026 gx14ac
#
# Tests the WG_PLATFORM_BARE build (docs/embedding.md): builds the library
# with scripts/build_bare.sh, links the library's tests against it with no C
# library, and runs each as a Linux x86-64 process that makes system calls
# only (tests/bare/bare_linux.c).
#
#   scripts/test_bare.sh <libsodium source tree> [<output directory>]
#
#   RUN   prefix to run a test binary with, for a host that is not x86-64
#         Linux: "qemu-x86_64", or a container command that ends where the
#         binary's path goes. The output directory must then be visible to
#         it under the same path. Default: none, run directly.
#   CC    as for build_bare.sh; must target x86_64 with no OS.

set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
sodium=${1:?usage: $0 <libsodium source tree> [<output directory>]}
out=${2:-"$root/build-bare"}

CC=${CC:-zig cc -target x86_64-freestanding-none}

"$root/scripts/build_bare.sh" "$sodium" "$out"

mkdir -p "$out/tests"

# Tests assert() with side effects, so NDEBUG stays undefined.
flags="-std=c11 -O2 -UNDEBUG -ffreestanding -fno-builtin -fno-stack-protector \
    -DWG_PLATFORM_BARE=1 -DWG_PLATFORM_COOP=1 -DWG_USE_OPENSSL=0 \
    -isystem $root/tests/bare/include \
    -isystem $root/src/platform/bare/include \
    -isystem $out/include -isystem $sodium/src/libsodium/include \
    -isystem $sodium/src/libsodium/include/sodium \
    -I$root/include -I$root/src"

# shellcheck disable=SC2086
$CC $flags ${CFLAGS:-} -c "$root/tests/bare/bare_linux.c" -o "$out/tests/bare_linux.o"

# The bare C library's own test, the tests the cooperative build runs
# (tests/CMakeLists.txt), and those that check the crypto against published
# vectors.
tests="device device_ping_pong timers queue ratelimiter pools workers peer session
       cookie replay transport indextable allowedips uapi_set pool_exhaustion
       types crypto rfc_vectors noise handshake"

failed=""
for t in bare_libc $tests; do
    bin=$out/tests/test_$t
    src=$root/tests/test_$t.c
    [ "$t" = bare_libc ] && src=$root/tests/bare/test_bare_libc.c
    # shellcheck disable=SC2086
    $CC $flags ${CFLAGS:-} -c "$src" -o "$bin.o"
    # shellcheck disable=SC2086
    $CC -nostdlib -static -Wl,-e,_start ${LDFLAGS:-} -o "$bin" \
        "$bin.o" "$out/tests/bare_linux.o" "$out/libnoisetun_bare.a"
    # shellcheck disable=SC2086
    if ${RUN:-} "$bin" >"$bin.log" 2>&1; then
        echo "PASS test_$t"
    else
        echo "FAIL test_$t (exit $?), see $bin.log"
        failed="$failed test_$t"
    fi
done

if [ -n "$failed" ]; then
    echo "failed:$failed" >&2
    exit 1
fi
echo "all bare tests passed"
