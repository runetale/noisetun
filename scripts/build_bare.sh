#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2025-2026 Runetale Inc.
# Copyright (C) 2025-2026 gx14ac
#
# Builds the library for a host with no operating system and no C library
# (WG_PLATFORM_BARE, docs/embedding.md): libnoisetun_bare.a, which holds the
# library, the part of libsodium it uses, and the C library functions both
# call. What the archive still needs from outside is listed at the end; it
# must be nothing.
#
#   scripts/build_bare.sh <libsodium source tree> [<output directory>]
#
# The libsodium tree is an unpacked release (1.0.20 is the one tested).
#
#   CC      compiler driver. Default: zig cc for x86_64 with no OS.
#   AR, NM  archiver and symbol lister to match. Default: zig ar, llvm-nm
#           or nm.
#   CFLAGS  added after the script's own flags. A kernel adds what its
#           ABI needs here (-mno-red-zone, -mcmodel=..., -fpie, ...).

set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
sodium=${1:?usage: $0 <libsodium source tree> [<output directory>]}
out=${2:-"$root/build-bare"}

CC=${CC:-zig cc -target x86_64-freestanding-none}
AR=${AR:-zig ar}
if [ -z "${NM:-}" ]; then
    if command -v llvm-nm >/dev/null 2>&1; then NM=llvm-nm; else NM=nm; fi
fi

sodium_src=$sodium/src/libsodium
[ -f "$sodium_src/include/sodium.h" ] || {
    echo "$0: $sodium is not a libsodium source tree" >&2
    exit 1
}

mkdir -p "$out/obj" "$out/include/sodium"

# A release tree has version.h only as a template that configure fills in.
ver=$(sed -n "s/^PACKAGE_VERSION='\(.*\)'/\1/p" "$sodium/configure")
major=$(sed -n 's/^SODIUM_LIBRARY_VERSION_MAJOR=//p' "$sodium/configure")
minor=$(sed -n 's/^SODIUM_LIBRARY_VERSION_MINOR=//p' "$sodium/configure")
sed -e "s/@VERSION@/$ver/" \
    -e "s/@SODIUM_LIBRARY_VERSION_MAJOR@/$major/" \
    -e "s/@SODIUM_LIBRARY_VERSION_MINOR@/$minor/" \
    -e "s/@SODIUM_LIBRARY_MINIMAL_DEF@//" \
    "$sodium_src/include/sodium/version.h.in" >"$out/include/sodium/version.h"

# -ffreestanding: no C library; the compiler's own headers (stdint.h,
# stdatomic.h, ...) are still there, and platform/bare/include has the rest.
# It also turns the compiler's built-in functions off, and -fbuiltin turns
# them back on: a memcpy of a few bytes is then a load and a store, not a
# call. Only wg_bare_libc.c, which defines those functions, goes without.
common="-std=c11 -O2 -ffreestanding -fno-stack-protector \
    -isystem $root/src/platform/bare/include \
    -isystem $out/include -isystem $sodium_src/include \
    -isystem $sodium_src/include/sodium"

wg_flags="-Wall -Wextra \
    -DWG_PLATFORM_BARE=1 -DWG_PLATFORM_COOP=1 -DWG_USE_OPENSSL=0 \
    -I$root/include -I$root/src"

# SODIUM_STATIC: no symbol visibility games. No HAVE_* macro for a system
# call or a vector unit is set, so libsodium takes its portable C code.
# HAVE_TI_MODE picks the 64-bit Poly1305 and Curve25519 where the compiler
# has a 128-bit integer; without it they are the 32-bit ones.
sodium_flags="-w -fbuiltin -DSODIUM_STATIC=1 -DCONFIGURED=1"
echo '__uint128_t wg_bare_probe;' >"$out/obj/probe_ti_mode.c"
# shellcheck disable=SC2086
if $CC ${CFLAGS:-} -c "$out/obj/probe_ti_mode.c" -o "$out/obj/probe_ti_mode.o" \
    2>/dev/null; then
    sodium_flags="$sodium_flags -DHAVE_TI_MODE=1"
    echo "libsodium: 64-bit limbs (HAVE_TI_MODE)"
else
    echo "libsodium: 32-bit limbs (the compiler has no 128-bit integer)"
fi

# What the library calls, and what those call.
sodium_files="
crypto_aead/chacha20poly1305/aead_chacha20poly1305.c
crypto_aead/xchacha20poly1305/aead_xchacha20poly1305.c
crypto_core/ed25519/ref10/ed25519_ref10.c
crypto_core/hchacha20/core_hchacha20.c
crypto_onetimeauth/poly1305/onetimeauth_poly1305.c
crypto_onetimeauth/poly1305/donna/poly1305_donna.c
crypto_scalarmult/crypto_scalarmult.c
crypto_scalarmult/curve25519/scalarmult_curve25519.c
crypto_scalarmult/curve25519/ref10/x25519_ref10.c
crypto_stream/chacha20/stream_chacha20.c
crypto_stream/chacha20/ref/chacha20_ref.c
crypto_verify/verify.c
sodium/codecs.c
sodium/runtime.c
sodium/utils.c
"

objs=""
compile() { # <object name> <source> <flags...>
    obj=$out/obj/$1.o
    src=$2
    shift 2
    # shellcheck disable=SC2086
    $CC $common "$@" ${CFLAGS:-} -c "$src" -o "$obj"
    objs="$objs $obj"
}

# The library: every source sources.txt lists for all platforms.
for f in $(awk '$1 !~ /^#/ && $2 == "all" { print $1 }' "$root/sources.txt"); do
    # shellcheck disable=SC2086
    compile "wg_$(echo "$f" | tr '/' '_')" "$root/$f" -fbuiltin $wg_flags
done
# shellcheck disable=SC2086
compile wg_bare_sodium "$root/src/platform/bare/wg_bare_sodium.c" -fbuiltin $wg_flags
# shellcheck disable=SC2086
compile wg_bare_libc "$root/src/platform/bare/wg_bare_libc.c" -fno-builtin $wg_flags
for f in $sodium_files; do
    # shellcheck disable=SC2086
    compile "sodium_$(echo "$f" | tr '/' '_')" "$sodium_src/$f" $sodium_flags
done

rm -f "$out/libnoisetun_bare.a"
# shellcheck disable=SC2086
$AR rcs "$out/libnoisetun_bare.a" $objs

# Symbols some object needs and no object defines.
# shellcheck disable=SC2086
undefined=$($NM $objs | awk '
    /^[^ ].*:$/ { next }
    NF == 2 && $1 == "U" { need[$2] = 1; next }
    NF == 3 && $2 ~ /^[A-TV-Za-tv-z]$/ { have[$3] = 1 }
    END { for (s in need) if (!(s in have)) print s }' | sort)

echo "built $out/libnoisetun_bare.a"
if [ -n "$undefined" ]; then
    echo "undefined symbols:" >&2
    echo "$undefined" | sed 's/^/  /' >&2
    exit 1
fi
echo "undefined symbols: none"
