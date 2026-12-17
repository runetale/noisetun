# The hybrid post-quantum handshake

Someone who records WireGuard traffic today can decrypt it once a quantum computer breaks X25519. noisetun can run a hybrid handshake that also uses ML-KEM-768 (FIPS 203). The transport keys then depend on both exchanges, so an attacker has to break both.

It is an extension, not part of WireGuard. Both ends must be noisetun, and the embedder turns it on. Without that, nothing changes on the wire.

## The protocol

`Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s`, with WireGuard's prologue. This is WireGuard's own pattern plus the `e1` and `ekem1` tokens of Noise's Hybrid Forward Secrecy extension:

    -> e, es, e1, s, ss, {t}
    <- e, ee, ekem1, se, psk, {}

- **`e1`:** the initiator's ephemeral ML-KEM-768 public key, encrypted and hashed like any payload. The key from `es` encrypts both `e1` (nonce 0) and `s` (nonce 1).
- **`ekem1`:** the ciphertext encapsulated to `e1`, encrypted under the key from `ee`. The shared secret is then mixed into the chaining key.

| Message | Type | Size |
|---|---|---|
| Hybrid initiation | 5 | 1348 bytes |
| Hybrid response | 6 | 1196 bytes |

Everything else is WireGuard's: mac1 and mac2, cookie replies, timers, rekeying every two minutes and transport messages. A new ML-KEM key pair is made for every handshake and wiped with it.

### Packet size

With UDP and IP headers the hybrid messages are larger than anything a tunnel with a low MTU sends:

| | IPv4 | IPv6 |
|---|---|---|
| Hybrid initiation | 1376 bytes | 1396 bytes |
| Hybrid response | 1224 bytes | 1244 bytes |
| Full data packet, tunnel MTU 1420 | 1480 bytes | 1500 bytes |
| Full data packet, tunnel MTU 1280 | 1340 bytes | 1360 bytes |

So a path that carries full data packets at a tunnel MTU of 1280 may still be too narrow for the initiation. If it fragments the packet, the handshake works. If it drops the packet, every hybrid handshake fails, at first or at a rekey, while classical ones would work. noisetun does not detect this and never falls back to a classical handshake, not even in `HYBRID` mode, because then anyone who can drop packets could force a classical session. An embedder that lowers the MTU for such paths has to handle it, for example by sending handshakes over another path.

## What it does not do

- **Authentication is still X25519.** An attacker who has a quantum computer during the handshake can impersonate a peer. One who gets it later cannot read what was recorded.
- **There is no negotiation.** Stock WireGuard drops types 5 and 6. The embedder must know that a peer supports them before choosing a hybrid mode.
- **`HYBRID` is a preference.** It also answers classical handshakes, so whoever can make the peer believe this side lacks ML-KEM gets a classical session. Only `HYBRID_REQUIRED` rules that out.

## Using it

1. Implement `wg_mlkem768_ops_t`. Its three functions map directly onto libsodium 1.0.22 or later (`crypto_kem_mlkem768_seed_keypair`, `_enc_deterministic`, `_dec`) or Zig's `std.crypto.kem.ml_kem.MLKem768`. `tests/test_mlkem768.h` has the libsodium version.
2. Call `wg_device_set_mlkem768(dev, &ops, default_mode)` before `wg_device_up`. From then on the device answers hybrid handshakes.
3. When you learn what a peer supports, call `wg_device_set_peer_handshake(dev, &key, mode)`:

   | Mode | Starts | Answers |
   |---|---|---|
   | `CLASSICAL` | classical | both |
   | `HYBRID` | hybrid | both |
   | `HYBRID_REQUIRED` | hybrid | hybrid only |

   If a classical session is running, `HYBRID` replaces it without interrupting traffic. `HYBRID_REQUIRED` drops it at once, so traffic waits for the new handshake. The side that started the session starts that handshake right away; the other side waits half a second for it and then starts its own. A session that is already hybrid is kept, so setting `HYBRID` on both ends first and `HYBRID_REQUIRED` once `wg_device_get_peer_session` reports a hybrid session interrupts nothing.

   An ML-KEM failure is logged, and the handshake is tried again like one that got no answer.
4. `wg_device_get_peer_session` reports whether the session in use is hybrid.

Neither setter may be called from a TUN, bind or logger callback: both take the lock that `wg_device_down` holds while it joins the device's threads.

To allow hybrid sessions only, pass `WG_HANDSHAKE_MODE_HYBRID_REQUIRED` as `default_mode`. Setting it on each peer after adding it leaves a moment in which a classical session can form.

## Tests

- `test_hybrid_vectors` checks every message, hash and key against `tests/vectors/gen/hybrid_vectors.py`, a separate implementation in Python.
- `test_hybrid` covers what the messages refuse.
- `test_device_hybrid` runs two devices through each combination of modes and through mode changes on a running tunnel.

With a libsodium older than 1.0.22 the last two use a stand-in for ML-KEM, which tests the handshake around it but not ML-KEM itself.
