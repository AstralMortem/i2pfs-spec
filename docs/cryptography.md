# Cryptographic Foundations

---

## Primitive Selection

I2PFS v1 uses one cipher suite, identified as `suite = 0x01` in wire objects.

| Function | Algorithm | Rationale |
|---|---|---|
| AEAD | ChaCha20-Poly1305 (RFC 8439) | Constant-time in software on every CPU; no AES-NI dependency; 256-bit keys |
| Key agreement | X25519 (RFC 7748) | Constant-time; 32-byte keys; same curve as I2P's ECIES and Noise |
| Signatures | Ed25519 (RFC 8032), strict verification | 64-byte signatures; native to I2P; supports key blinding |
| Hash / KDF / XOF | BLAKE3 | Fast; one primitive serves as hash, KDF (`derive_key`) and XOF |
| Session handshake | Noise `NKpsk0_25519_ChaChaPoly_BLAKE2s` | Anonymous initiator, authenticated responder, PSK access check, 1 RTT |
| Passphrase KDF | Argon2id (RFC 9106) | Memory-hard; resists GPU/ASIC guessing of user passphrases |
| Randomness | OS CSPRNG (`getrandom`) | No user-space entropy pools |

HKDF-SHA256 from the v1.0 draft has been removed. BLAKE3's `derive_key` mode already provides domain separation through its context string. Using it everywhere removes one primitive and one dependency, and it gives every derivation one uniform form: `KDF(context, fixed-length inputs)`. The full list of contexts is in [Types](types-constants.md#kdf-contexts).

!!! danger "Implementation requirement"
    All secret-dependent operations (AEAD, X25519, Ed25519 signing, key derivation, MAC and tag comparison) **MUST** be constant-time. Use audited implementations such as RustCrypto, dalek or libsodium. **Never** compare tags or keys with `==` on byte slices that hold secrets; use `subtle::ConstantTimeEq`. Comparing ACIs and other public hashes with ordinary equality is fine.

---

## Key Derivation

```rust
pub fn kdf(context: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(context);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}
```

Rules:

1. Every context string starts with `"I2PFS v1 "` and is used for exactly one purpose.
2. Every input part has a fixed length, so concatenation is unambiguous. Variable-length data is never fed to the KDF directly; hash it first.
3. Key material is the input, never the context. Context strings are compile-time constants.

---

## Argon2id Parameters

`node.key` is sealed with a key from Argon2id, using these minimum parameters:

| Parameter | Minimum |
|---|---|
| Memory `m` | 65,536 KiB (64 MiB) |
| Iterations `t` | 3 |
| Parallelism `p` | 4 |
| Salt | 16 random bytes, stored in `node.key` |
| Output | 32 bytes |

Implementations MAY raise `m` and `t`. They MUST record the parameters they use if they deviate from the defaults, so that the key file stays portable.

---

## Nonce Strategy

!!! danger "Critical"
    Reusing a (key, nonce) pair with ChaCha20-Poly1305 reveals the XOR of two plaintexts and allows Poly1305 forgeries. I2PFS avoids the problem by construction: keys that encrypt more than one message never use random nonces, and keys that encrypt exactly one message use a fixed nonce.

| Use | Key | Nonce | Why it is safe |
|---|---|---|---|
| Content chunk *i* | `KDF(chunk key, content_root_key ‖ i)` | `0^12` | Each chunk key encrypts exactly one plaintext; `content_root_key` is fresh per publication |
| ReadCap wrapping | `KDF(readcap wrap, shared ‖ ek_pub ‖ recipient_pub)` | `0^12` | Fresh ephemeral key per entry, so each wrap key is used once |
| Block at rest | `KDF(storage block, storage_key ‖ aci)` | `0^12` | The plaintext of a given ACI never changes (it is content-addressed), so re-encrypting gives identical output |
| Locator | `KDF(provider locator, aci ‖ epoch)` | random 96-bit | Shared by every provider of one ACI in one epoch, so at most tens of messages per key and collision probability ≈ 2⁻⁸⁰ |
| MP value | `KDF(mp value, channel_pub ‖ epoch)` | random 96-bit | At most a few hundred updates per channel per epoch |
| Noise transport | Noise CipherState | 64-bit counter | Standard Noise; `Rekey()` every 1,024 messages |

---

## Forward Secrecy and Compromise Recovery

**Transport (AnonSwap).** Each session runs a fresh Noise handshake with ephemeral X25519 keys. Recorded traffic stays confidential even if the provider's Noise static key or the PSK later leaks. Inside a session, both sides call Noise `Rekey()` on their sending CipherState every `ANONSWAP_REKEY_INTERVAL` (1,024) messages. Rekey is one-way, so a key captured from memory cannot decrypt earlier messages in the same session.

**Post-compromise recovery** happens per session. Sessions last at most 600 s and every new session runs a new ephemeral DH, so an attacker who captured one session's keys loses access when that session ends. I2PFS has no in-session DH ratchet. The AnonSwap payload is mostly blocks that are already end-to-end encrypted, and sessions never outlive a tunnel, so a DH ratchet would add complexity for no meaningful gain.

!!! warning "v1.0 draft erratum"
    The v1.0 draft claimed post-compromise security from a "symmetric ratchet" that sent the new ratchet key **inside** the compromised channel. An attacker who holds the current keys reads that frame and follows the ratchet, so the construction gave no recovery at all. It has been removed in favour of Noise `Rekey()` plus short sessions.

**Content.** Content keys are not forward-secret by nature. A ReadCap decrypts its content for as long as the ciphertext exists. This is inherent to a storage system and is documented as a non-goal.

**Node keys.** Provider keys rotate every 24 h and DHT keys every 48 h. Old period keys are not stored: they are re-derived from `node_secret` when needed, then zeroized.

---

## Ed25519 Usage Rules

- Verification MUST use strict mode (`verify_strict` in `ed25519-dalek`), which rejects non-canonical encodings and small-order public keys.
- Signatures always cover a complete fixed-layout prefix of the record, starting at its type byte. Each record type has a distinct type byte, so cross-type signature confusion is impossible.
- Blinded signing for Mutable Pointers uses the RFC 8032 algorithm with a blinded scalar and a derived nonce prefix (see [Mutable Content](mutable-content.md#key-blinding)). Implementations MUST NOT reuse the master key's `hash_prefix` with the blinded scalar.

---

## X25519 Usage Rules

- Recipients MUST reject an all-zero shared secret (`was_contributory() == false` in `x25519-dalek`), which results from small-order ephemeral keys.
- Ephemeral keys MUST be generated fresh for every recipient entry, including dummy entries.

---

## Post-Quantum Migration Path

The v1 suite is not quantum-resistant for key agreement or signatures.

| Current | Planned replacement | Notes |
|---|---|---|
| X25519 (ReadCap wrapping, Noise) | X25519 + ML-KEM-768 hybrid (FIPS 203) | Recipient entries grow from 84 to ~1,170 bytes; `MAX_RECIPIENTS` would drop accordingly |
| Ed25519 (records) | ML-DSA-44 (FIPS 204) or hybrid | 2,420-byte signatures do not fit the 10 KiB DHT budget at current record counts; needs a record-format redesign |
| ChaCha20-Poly1305, BLAKE3 | unchanged | 256-bit symmetric security is adequate |

The highest-priority item is "harvest now, decrypt later" protection for wrapped ReadCaps, because a recorded root block can be stored indefinitely. A future suite `0x02` will introduce the hybrid KEM for recipient entries first. Content that must stay confidential against a future quantum adversary SHOULD be shared by passing ReadCaps out of band over a channel with post-quantum protection, rather than through recipient entries.

Every wire object carries `version` and, where relevant, `suite` fields, so a new suite can be deployed without ambiguity. See [Cryptographic Agility](security.md#cryptographic-agility-and-upgrades).
