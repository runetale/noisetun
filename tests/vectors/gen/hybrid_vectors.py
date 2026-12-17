#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Runetale Inc.
"""Vectors for the hybrid handshake, written from the Noise documents.

    python3 hybrid_vectors.py path/to/libsodium.{so,dylib} > ../wg_hybrid_vectors.h

This shares no code with src/noise/wg_noise.c, so that the two check each
other: BLAKE2s and HMAC come from Python's hashlib, X25519 and
ChaCha20-Poly1305 from the `cryptography` package, and ML-KEM-768 from
libsodium 1.0.22 or later. Output is deterministic.
"""

import ctypes
import hashlib
import hmac
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

NAME = b"Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s"
PROLOGUE = b"WireGuard v1 zx2c4 Jason@zx2c4.com"

sodium = ctypes.CDLL(sys.argv[1])
assert sodium.sodium_init() >= 0


def mlkem_public(seed):
    pk, sk = ctypes.create_string_buffer(1184), ctypes.create_string_buffer(2400)
    assert sodium.crypto_kem_mlkem768_seed_keypair(pk, sk, seed) == 0
    return pk.raw, sk.raw


def mlkem_encaps(pk, m):
    ct, ss = ctypes.create_string_buffer(1088), ctypes.create_string_buffer(32)
    assert sodium.crypto_kem_mlkem768_enc_deterministic(ct, ss, pk, m) == 0
    return ct.raw, ss.raw


def mlkem_decaps(ct, sk):
    ss = ctypes.create_string_buffer(32)
    assert sodium.crypto_kem_mlkem768_dec(ss, ct, sk) == 0
    return ss.raw


def dh(priv, pub):
    return X25519PrivateKey.from_private_bytes(priv).exchange(
        X25519PublicKey.from_public_bytes(pub)
    )


def public(priv):
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes_raw()


def fixed(label, n=32):
    out = b""
    while len(out) < n:
        out += hashlib.sha256(b"noisetun hybrid %s %d" % (label, len(out))).digest()
    return out[:n]


def clamped(label):
    k = bytearray(fixed(label))
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    return bytes(k)


class SymmetricState:
    """Noise section 5.2, with the CipherState inside."""

    def __init__(self):
        self.h = self.ck = hashlib.blake2s(NAME).digest()
        self.k, self.n = None, 0

    def hkdf(self, ikm, outputs):
        temp = hmac.new(self.ck, ikm, hashlib.blake2s).digest()
        out, last = [], b""
        for i in range(outputs):
            last = hmac.new(temp, last + bytes([i + 1]), hashlib.blake2s).digest()
            out.append(last)
        return out

    def mix_hash(self, data):
        self.h = hashlib.blake2s(self.h + data).digest()

    def mix_key(self, ikm):
        self.ck, self.k = self.hkdf(ikm, 2)
        self.n = 0

    def mix_key_and_hash(self, ikm):
        self.ck, temp, self.k = self.hkdf(ikm, 3)
        self.mix_hash(temp)
        self.n = 0

    def encrypt_and_hash(self, plaintext):
        nonce = b"\0\0\0\0" + struct.pack("<Q", self.n)
        self.n += 1
        out = ChaCha20Poly1305(self.k).encrypt(nonce, plaintext, self.h)
        self.mix_hash(out)
        return out


def vector(name, psk):
    si, sr = clamped(b"initiator static"), clamped(b"responder static")
    ei, er = clamped(b"initiator ephemeral"), clamped(b"responder ephemeral")
    kem_seed, kem_m = fixed(b"kem key seed", 64), fixed(b"kem encaps seed")
    index_i, index_r = 0x11223344, 0x55667788
    timestamp = bytes.fromhex("400000006955b90a00000000")
    kem_pk, kem_sk = mlkem_public(kem_seed)

    ss = SymmetricState()
    ss.mix_hash(PROLOGUE)
    ss.mix_hash(public(sr))  # <- s

    # -> e, es, e1, s, ss, {t}
    e = public(ei)
    ss.mix_hash(e)
    ss.mix_key(e)  # psk handshake: section 9.2
    ss.mix_key(dh(ei, public(sr)))
    e1 = ss.encrypt_and_hash(kem_pk)
    s = ss.encrypt_and_hash(public(si))
    ss.mix_key(dh(si, public(sr)))
    t = ss.encrypt_and_hash(timestamp)
    initiation = struct.pack("<II", 5, index_i) + e + e1 + s + t
    after_initiation = (ss.h, ss.ck)

    # <- e, ee, ekem1, se, psk, {}
    e = public(er)
    ss.mix_hash(e)
    ss.mix_key(e)
    ss.mix_key(dh(er, public(ei)))
    kem_ct, kem_ss = mlkem_encaps(kem_pk, kem_m)
    assert mlkem_decaps(kem_ct, kem_sk) == kem_ss
    ekem1 = ss.encrypt_and_hash(kem_ct)
    ss.mix_key(kem_ss)
    ss.mix_key(dh(er, public(si)))
    ss.mix_key_and_hash(psk)
    nothing = ss.encrypt_and_hash(b"")
    response = struct.pack("<III", 6, index_r, index_i) + e + ekem1 + nothing
    send, recv = ss.hkdf(b"", 2)

    return [
        ("name", name),
        ("initiator_static_private", si),
        ("responder_static_private", sr),
        ("initiator_ephemeral_private", ei),
        ("responder_ephemeral_private", er),
        ("preshared_key", psk),
        ("timestamp", timestamp),
        ("initiator_index", index_i),
        ("responder_index", index_r),
        ("kem_key_seed", kem_seed),
        ("kem_encaps_seed", kem_m),
        ("kem_public", kem_pk),
        ("kem_ciphertext", kem_ct),
        ("kem_shared", kem_ss),
        ("initiation", initiation),
        ("initiation_hash", after_initiation[0]),
        ("initiation_chaining_key", after_initiation[1]),
        ("response", response),
        ("response_hash", ss.h),
        ("response_chaining_key", ss.ck),
        ("initiator_send_key", send),
        ("initiator_recv_key", recv),
    ]


vectors = [vector("no psk", bytes(32)), vector("psk", fixed(b"preshared key"))]

print("""/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Runetale Inc.
 *
 * Generated by tests/vectors/gen/hybrid_vectors.py; do not edit.
 * The messages are without their MACs.
 */

#ifndef WG_HYBRID_VECTORS_H
#define WG_HYBRID_VECTORS_H

#include <stdint.h>

/* clang-format off */
typedef struct {""")
for field, value in vectors[0]:
    if isinstance(value, bytes):
        print(f"    uint8_t {field}[{len(value)}];")
    else:
        print(f"    {'uint32_t ' if isinstance(value, int) else 'const char *'}{field};")
print("} wg_hybrid_vector_t;\n\nstatic const wg_hybrid_vector_t wg_hybrid_vectors[] = {")
for v in vectors:
    print("    {")
    for field, value in v:
        if isinstance(value, bytes):
            print(f"        .{field} = {{")
            for i in range(0, len(value), 16):
                print("            " + " ".join(f"0x{b:02x}," for b in value[i : i + 16]))
            print("        },")
        elif isinstance(value, int):
            print(f"        .{field} = 0x{value:08x},")
        else:
            print(f'        .{field} = "{value}",')
    print("    },")
print("};\n/* clang-format on */\n\n#endif /* WG_HYBRID_VECTORS_H */")
