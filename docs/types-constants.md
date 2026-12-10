# Types, Constants & Wire Formats

This page is the **normative reference** for every binary format, constant, registry and error code in I2PFS v1. If any other page disagrees with this one, this page wins and the other page is an erratum.

---

## Conventions

- The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT** and **MAY** are used as defined in RFC 2119 / RFC 8174.
- All multi-byte integers are **unsigned little-endian** unless a field is explicitly marked otherwise.
- `a ‖ b` is byte concatenation. `[n]` is a fixed-length byte array of `n` bytes. `u8/u16/u32/u64` are unsigned integers of that width.
- Sizes are in bytes. `KiB` = 1,024 bytes. Bandwidth figures are in **bytes per second** (`KiB/s`), never bits.
- `KDF(ctx, x)` is BLAKE3 in key-derivation mode: `blake3::derive_key(ctx, x)`, 32-byte output. `KDF64` is the same with a 64-byte XOF output. All `ctx` strings are listed in [KDF Contexts](#kdf-contexts).
- Every reserved field and every reserved flag bit **MUST** be written as zero and **MUST** be checked to be zero by parsers. A non-zero reserved value means the object is malformed.
- Parsers **MUST** reject trailing bytes after a fixed-size object.

---

## Protocol Version

| Constant | Value | Description |
|---|---|---|
| `I2PFS_VERSION_MAJOR` | `1` | Breaking changes bump the major version |
| `I2PFS_VERSION_MINOR` | `1` | This document |
| `OBJECT_VERSION` | `0x01` | Version byte used by every v1 wire object (ACI, ReadCap, blocks, records, frames) |
| `SUITE_V1` | `0x01` | X25519 · Ed25519 · ChaCha20-Poly1305 · BLAKE3 |

---

## Epochs

Two time bases are used. Both are computed from the local UTC clock; I2P routers already keep clocks within about ±60 s of network time, which is far inside every tolerance below.

| Name | Length | Definition | Used for |
|---|---|---|---|
| `content_epoch` | 6 h | `floor(unix_seconds / 21600)` as `u32` | Content DHT keys, PROVIDER records, locators, AnonSwap PSK |
| `long_epoch` | 48 h | `floor(unix_seconds / 172800)` as `u32` | DHT identity rotation, Mutable Pointer key blinding |

```rust
pub const CONTENT_EPOCH_S: u64 = 21_600;
pub const LONG_EPOCH_S: u64 = 172_800;

pub fn content_epoch(unix_s: u64) -> u32 { (unix_s / CONTENT_EPOCH_S) as u32 }
pub fn long_epoch(unix_s: u64) -> u32 { (unix_s / LONG_EPOCH_S) as u32 }
```

---

## KDF Contexts

All key derivation uses BLAKE3 `derive_key` with one of these exact context strings. Inputs are concatenations of **fixed-length** fields, so no length prefixes are needed. HKDF is not used anywhere in v1.

| Context string | Input | Output | Purpose |
|---|---|---|---|
| `I2PFS v1 chunk key` | `content_root_key[32] ‖ u32 chunk_index` | 32 | Per-chunk AEAD key |
| `I2PFS v1 readcap wrap` | `x25519_shared[32] ‖ ek_pub[32] ‖ recipient_pub[32]` | 32 | ReadCap wrapping key |
| `I2PFS v1 dht key` | `aci[36] ‖ u32 content_epoch` | 32 | Content DHT key |
| `I2PFS v1 provider locator` | `aci[36] ‖ u32 content_epoch` | 32 | Locator encryption key |
| `I2PFS v1 provider record key` | `provider_secret[32] ‖ dht_key[32]` | 32 | Ed25519 seed for one PROVIDER record |
| `I2PFS v1 anonswap psk` | `aci[36] ‖ u32 content_epoch` | 32 | Noise PSK |
| `I2PFS v1 dht signing key` | `node_secret[32] ‖ u32 long_epoch` | 32 | Ed25519 seed for the DHT identity |
| `I2PFS v1 dht id` | `dht_pub[32] ‖ u32 long_epoch ‖ u64 pow_nonce` | 64 | `DHT_ID` (bytes 0..32) and PoW (bytes 32..64) |
| `I2PFS v1 provider secret` | `node_secret[32] ‖ u32 provider_period` | 32 | Root of one provider identity period |
| `I2PFS v1 provider noise static` | `node_secret[32] ‖ u32 provider_period` | 32 | Noise static private key of the provider |
| `I2PFS v1 storage key` | `node_secret[32]` | 32 | At-rest storage root key |
| `I2PFS v1 storage index` | `storage_key[32] ‖ aci[36]` | 32 | Database key of a stored block |
| `I2PFS v1 storage block` | `storage_key[32] ‖ aci[36]` | 32 | At-rest encryption key of a stored block |
| `I2PFS v1 storage state` | `storage_key[32]` | 32 | At-rest key of the state database (XChaCha20-Poly1305) |
| `I2PFS v1 mp blind` | `channel_pub[32] ‖ u32 long_epoch` | 64 | MP blinding scalar (reduced mod ℓ) |
| `I2PFS v1 mp prefix` | `hash_prefix[32] ‖ u32 long_epoch` | 32 | Nonce prefix of the blinded signing key |
| `I2PFS v1 mp dht key` | `blinded_pub[32] ‖ u32 long_epoch` | 32 | MP DHT key |
| `I2PFS v1 mp value` | `channel_pub[32] ‖ u32 long_epoch` | 32 | MP value encryption key |

```rust
pub fn kdf(context: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(context);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

pub fn kdf64(context: &str, parts: &[&[u8]]) -> [u8; 64] {
    let mut h = blake3::Hasher::new_derive_key(context);
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 64];
    h.finalize_xof().fill(&mut out);
    out
}
```

---

## ACI — Anonymous Content Identifier

**Fixed width: 36 bytes.** Identifies exactly one block by the BLAKE3 hash of its serialized bytes.

```
Offset  Size  Field         Description
──────────────────────────────────────────────────────────────────────
0       1     version       0x01
1       2     codec         u16, see Codec Registry
3       1     hash_algo     0x1E = BLAKE3-256
4       32    content_hash  BLAKE3(serialized block bytes)
```

### Codec Registry

| Value | Name | Block format | Description |
|---|---|---|---|
| `0x0000` | `RAW` | Leaf chunk | `ciphertext ‖ tag` of one encrypted chunk |
| `0x0001` | `ROOT` | `I2DG` | Root block: metadata, recipient entries, links or inline data |
| `0x0002` | `INDEX` | `I2IX` | Intermediate index block (files > 24 MiB) |
| `0x0003`–`0xFFFF` | — | — | Reserved |

### Hash Algorithm Registry

| Value | Algorithm |
|---|---|
| `0x1E` | BLAKE3, 256-bit output (multihash code point) |

### Text Encoding

```
i2pfs:<base32(aci)>                           ACI only (locate + verify)
i2pfs:<base32(aci)>#i2pfsrc:<base32(readcap)> ACI + ReadCap (full access link)
i2pfsrk:<base32(x25519_pub)>                  Recipient public key
i2pfsmp:<base32(ed25519_pub)>                 Mutable Pointer channel address
```

`base32` is RFC 4648 Base32 **without padding**, written in **lowercase**; decoders MUST accept either case.

---

## ReadCap — Read Capability

**Fixed width: 36 bytes. Secret. Never sent to the network in plaintext.**

```
Offset  Size  Field             Description
──────────────────────────────────────────────────────────────────────
0       1     version           0x01
1       1     suite             0x01
2       2     reserved          0x0000
4       32    content_root_key  CSPRNG output, unique per publication
```

---

## Root Block — `I2DG`

**Variable width, ≤ `MAX_BLOCK_SIZE` (40,960). Codec `ROOT`.**

```
Offset        Size                 Field         Description
───────────────────────────────────────────────────────────────────────────────
0             4                    magic         "I2DG" (0x49 0x32 0x44 0x47)
4             1                    version       0x01
5             1                    suite         0x01
6             1                    flags         bit 0 = INLINE; bits 1–7 reserved
7             1                    depth         Number of INDEX levels below root (0–2)
8             8                    total_size    u64, plaintext length in bytes
16            4                    chunk_count   u32, = max(1, ceil(total_size / 32768))
20            4                    chunk_size    u32, MUST be 32768 in v1
24            2                    recip_count   u16, ≤ 64 (includes dummy entries)
26            2                    reserved      0x0000
28            4                    body_len      u32, byte length of body
32            recip_count × 84     recipients    Recipient entries
32 + 84·RC    body_len             body          INLINE: ciphertext ‖ tag of chunk 0
                                                 else:   body_len / 36 child ACIs (1–768)
```

Validation rules (all MUST):

- `chunk_count == max(1, ceil(total_size / 32768))`.
- If `INLINE`: `chunk_count == 1`, `depth == 0`, `body_len == total_size + 16`.
- If not `INLINE`: `body_len` is a non-zero multiple of 36, and at most `768 × 36`. Children are `RAW` leaves when `depth == 0`, otherwise `INDEX` blocks of level `depth`.
- Total length `== 32 + 84 × recip_count + body_len`.

### Recipient Entry

**Fixed width: 84 bytes.**

```
Offset  Size  Field            Description
──────────────────────────────────────────────────────────────────────
0       32    ek_pub           Ephemeral X25519 public key
32      52    wrapped_readcap  ChaCha20-Poly1305(wrap_key, nonce = 0^12, aad = "", ReadCap[36])
                               = 36-byte ciphertext ‖ 16-byte tag
```

## Index Block — `I2IX`

**Variable width. Codec `INDEX`.**

```
Offset  Size              Field       Description
──────────────────────────────────────────────────────────────────────
0       4                 magic       "I2IX" (0x49 0x32 0x49 0x58)
4       1                 version     0x01
5       1                 level       1 = children are RAW leaves; 2 = children are level-1 INDEX
6       2                 link_count  u16, 1–768
8       link_count × 36   links       Child ACIs in chunk order
```

The tree is **left-full**: every index block except the last one at each level has exactly 768 links. A parser therefore knows the chunk index of every leaf without any per-leaf metadata.

## Leaf Chunk Block

**Variable width, 16 to 32,784 bytes. Codec `RAW`. No header.**

```
Offset  Size       Field       Description
──────────────────────────────────────────────────────────────────────
0       n          ciphertext  ChaCha20-Poly1305 ciphertext of chunk i (n ≤ 32768)
n       16         tag         Poly1305 tag
```

The chunk index is not stored; it is implied by the leaf's position in the DAG and is bound cryptographically through the per-index chunk key.

---

## DHT PROVIDER Record

**Fixed width: 238 bytes.**

```
Offset  Size  Field         Description
──────────────────────────────────────────────────────────────────────
0       1     record_type   0x01
1       1     version       0x01
2       4     epoch         u32 content_epoch the record belongs to
6       32    dht_key       KDF("I2PFS v1 dht key", root_aci ‖ epoch)
38      32    signer_pub    Ed25519 public key, unique per (provider, dht_key)
70      92    locator       Sealed provider contact (below)
162     8     timestamp     u64, unix milliseconds at signing
170     4     ttl           u32, seconds, ≤ 25,200
174     64    signature     Ed25519(signer, bytes 0..174)
```

### Locator

```
Offset  Size  Field        Description
──────────────────────────────────────────────────────────────────────
0       12    nonce        Random
12      80    sealed       ChaCha20-Poly1305(
                               key   = KDF("I2PFS v1 provider locator", root_aci ‖ epoch),
                               nonce = nonce,
                               aad   = dht_key,
                               pt    = contact[64])
```

`contact[64]` = `dest_signing_pub[32] ‖ noise_static_pub[32]` — the Ed25519 signing public key of the provider's I2P Destination (from which the consumer derives the blinded `b33` address) and the provider's Noise static public key.

---

## DHT MP_VALUE Record

**Fixed width: 218 bytes.**

```
Offset  Size  Field         Description
──────────────────────────────────────────────────────────────────────
0       1     record_type   0x03
1       1     version       0x01
2       4     epoch         u32 long_epoch
6       32    dht_key       KDF("I2PFS v1 mp dht key", blinded_pub ‖ epoch)
38      32    blinded_pub   Epoch-blinded Ed25519 public key
70      8     seq           u64, strictly increasing per channel
78      8     timestamp     u64, unix milliseconds
86      4     ttl           u32, seconds, ≤ 176,400
90      12    nonce         Random
102     52    sealed_value  ChaCha20-Poly1305(
                                key   = KDF("I2PFS v1 mp value", channel_pub ‖ epoch),
                                nonce = nonce, aad = dht_key, pt = root_aci[36])
154     64    signature     Ed25519(blinded key, bytes 0..154)
```

### DHT Record Type Registry

| Value | Name | Size |
|---|---|---|
| `0x01` | `PROVIDER` | 238 |
| `0x02` | — | Reserved (was the unauthenticated generic `VALUE` record in v1.0-draft) |
| `0x03` | `MP_VALUE` | 218 |

---

## DHT RPC Message

Carried in one **repliable SAM datagram**. Maximum size `DHT_MAX_MESSAGE_BYTES` (10,240).

```
Offset  Size  Field     Description
──────────────────────────────────────────────────────────────────────
0       1     version   0x01
1       1     msg_type  See DHT Message Registry
2       2     flags     bit 0 = HAS_CERT; bits 1–15 reserved
4       8     txid      Random u64 chosen by requester; echoed in the response
12      108   cert      Present iff HAS_CERT (DHT identity certificate)
…       var   body      Type-specific
```

### DHT Identity Certificate (108 bytes)

```
Offset  Size  Field      Description
──────────────────────────────────────────────────────────────────────
0       32    dht_pub    Ed25519 public key for this long_epoch
32      4     epoch      u32 long_epoch
36      8     pow_nonce  u64; KDF64("I2PFS v1 dht id", dht_pub ‖ epoch ‖ pow_nonce)
                         bytes 32..64 have ≥ DHT_POW_BITS leading zero bits
44      64    signature  Ed25519(dht_pub, "I2PFS v1 dht cert" ‖ sha256(sender_destination) ‖ bytes 0..44)
```

`DHT_ID = KDF64("I2PFS v1 dht id", dht_pub ‖ epoch ‖ pow_nonce)[0..32]`.

### DHT Message Registry

| Type | Name | Body | Cert |
|---|---|---|---|
| `0x01` | `PING` | empty | required |
| `0x02` | `PONG` | empty | required |
| `0x03` | `FIND_NODE` | `target[32]` | optional |
| `0x04` | `NODES` | `NodeList` | required |
| `0x05` | `GET_PROVIDERS` | `dht_key[32]` | forbidden from Client sessions |
| `0x06` | `PROVIDERS` | `u8 n ‖ n × PROVIDER[238] ‖ NodeList` (n ≤ 8) | required |
| `0x07` | `ADD_PROVIDER` | `PROVIDER[238]` | forbidden from Client sessions |
| `0x08` | `GET_MP` | `dht_key[32]` | forbidden from Client sessions |
| `0x09` | `MP` | `u8 has ‖ [MP_VALUE[218]] ‖ NodeList` | required |
| `0x0A` | `PUT_MP` | `MP_VALUE[218]` | forbidden from Client sessions |
| `0x0B` | `REPLICATE_OFFER` | `root_aci[36] ‖ u64 total_size ‖ contact[64]` | forbidden |
| `0x0C` | `RESULT` | `u8 status` | required |

`NodeList` = `u8 count ‖ count × (node_id[32] ‖ u16 dest_len ‖ destination[dest_len])`, count ≤ 16 in `PROVIDERS`/`MP`, ≤ 20 in `NODES`.

---

## AnonSwap

### HELLO (cleartext preamble, 40 bytes)

```
Offset  Size  Field     Description
──────────────────────────────────────────────────────────────────────
0       4     magic     "I2AS"
4       1     version   0x01
5       3     reserved  0x000000
8       32    dht_key   Content DHT key for the current or previous content_epoch
```

### Noise Parameters

| Constant | Value |
|---|---|
| `NOISE_PROTOCOL` | `Noise_NKpsk0_25519_ChaChaPoly_BLAKE2s` |
| `NOISE_PROLOGUE` | `"I2PFS-AnonSwap-v1" ‖ HELLO[40]` |
| Message 1 (initiator → responder) | 48 bytes + encrypted payload |
| Message 2 (responder → initiator) | 48 bytes + encrypted payload |
| Transport message | `u16 length ‖ ciphertext` (length ≤ 65,535) |

### Frame

Each decrypted Noise message contains one or more frames:

```
Offset  Size  Field     Description
──────────────────────────────────────────────────────────────────────
0       1     type      See Frame Registry
1       2     length    u16, payload length
3       var   payload
```

### Frame Registry

| Type | Name | Direction | Payload |
|---|---|---|---|
| `0x01` | `WANT` | C → P | `n × aci[36]`, 1 ≤ n ≤ 16 |
| `0x02` | `BLOCK` | P → C | `aci[36] ‖ block[1..40960]` |
| `0x03` | `DONT_HAVE` | P → C | `aci[36] ‖ u8 status` |
| `0x04` | `CANCEL` | C → P | `aci[36]` |
| `0x05` | `PADDING` | either | any bytes, ignored |
| `0x0F` | `CLOSE` | either | `u8 status` |
| `0x06`–`0x0E`, `0x10`–`0xFF` | — | — | Reserved; receipt is a `PROTOCOL_ERROR` |

---

## Status Codes

One registry is shared by `RESULT`, `DONT_HAVE` and `CLOSE`.

| Code | Name | Meaning |
|---|---|---|
| `0x00` | `OK` | Success / normal close |
| `0x01` | `PROTOCOL_ERROR` | Malformed or unexpected message |
| `0x02` | `NOT_FOUND` | Block or record not stored here |
| `0x03` | `BUSY` | Rate or concurrency limit hit; retry later with backoff |
| `0x04` | `STORE_FULL` | Storage quota exhausted |
| `0x05` | `INVALID_RECORD` | Bad signature, bad format or failed validation |
| `0x06` | `STALE` | Record is not newer than the stored one |
| `0x07` | `EPOCH_MISMATCH` | Record or HELLO epoch outside the accepted window |
| `0x08` | `REJECTED` | Declined by local policy (e.g. replication offer) |
| `0x09` | `TIMEOUT` | Session idle or lifetime limit reached |
| `0x0A` | `SHUTDOWN` | Node is shutting down |
| `0x0B` | `TOO_LARGE` | Object exceeds a size limit |

A failed Noise handshake is **never** signaled: the responder closes the stream without sending anything, so unauthenticated probers learn nothing.

---

## Protocol Constants

### Content

| Constant | Value | Description |
|---|---|---|
| `CHUNK_SIZE` | 32,768 | Plaintext bytes per chunk |
| `AEAD_TAG_BYTES` | 16 | Poly1305 tag |
| `MAX_LINKS` | 768 | Links per root or index block |
| `MAX_DEPTH` | 2 | Index levels below root (max content ≈ 13.5 TiB) |
| `MAX_RECIPIENTS` | 64 | Recipient entries per root block |
| `MAX_BLOCK_SIZE` | 40,960 | Any block, any codec |
| `ACI_BYTES` | 36 | |
| `READCAP_BYTES` | 36 | |
| `RECIPIENT_ENTRY_BYTES` | 84 | |
| `ROOT_HEADER_BYTES` | 32 | |
| `INDEX_HEADER_BYTES` | 8 | |

### DHT

| Constant | Value | Description |
|---|---|---|
| `DHT_K` | 20 | Bucket size |
| `DHT_ALPHA_INITIAL` | 1 | Lookup parallelism until the first reply |
| `DHT_ALPHA_MAX` | 3 | Lookup parallelism afterwards |
| `DHT_RPC_TIMEOUT_MIN_S` | 10 | Lower bound of the adaptive RPC timeout |
| `DHT_RPC_TIMEOUT_MAX_S` | 30 | Upper bound; also used for peers with < 3 RTT samples |
| `DHT_LOOKUP_TIMEOUT_S` | 120 | Whole-lookup deadline |
| `DHT_MIN_PROVIDERS` | 3 | Lookup stops early once this many valid records are found |
| `DHT_STORE_REDUNDANCY` | 8 | Closest nodes that receive each `ADD_PROVIDER` / `PUT_MP` |
| `DHT_MAX_RECORDS_PER_KEY` | 32 | PROVIDER records kept per `dht_key` |
| `DHT_REFRESH_INTERVAL_MIN` | 30 | Bucket refresh period |
| `DHT_FAIL_EVICT` | 3 | Consecutive failures before eviction |
| `DHT_POW_BITS` | 24 | Identity proof-of-work difficulty |
| `DHT_ID_OVERLAP_MIN` | 60 | Old DHT identity stays online after rotation |
| `DHT_MAX_MESSAGE_BYTES` | 10,240 | Datagram payload limit |
| `DHT_TIMESTAMP_PAST_S` | 1,800 | Max age of a record's `timestamp` at store time |
| `DHT_TIMESTAMP_FUTURE_S` | 300 | Max clock-skew allowance into the future |
| `PROVIDER_TTL_MAX_S` | 25,200 | 6 h epoch + 1 h overlap |
| `PROVIDER_PREANNOUNCE_MIN` | 30 | Window before an epoch boundary in which next-epoch records are published |
| `MP_TTL_MAX_S` | 176,400 | 48 h epoch + 1 h overlap |
| `MP_REPUBLISH_H` | 12 | Re-PUT period for MP records |

### Replication & Storage

| Constant | Value | Description |
|---|---|---|
| `REPLICATION_FACTOR` | 5 | Target provider count R |
| `REPLICATION_MIN` | 3 | Repair threshold |
| `REPLICATION_OFFER_EXTRA` | 2 | Offers sent beyond the missing count |
| `REPLICATION_SCORE_JITTER` | 0.15 | ±15 % random jitter in candidate scoring |
| `REPLICA_ANNOUNCE_DELAY_MAX_MIN` | 30 | Random delay before a new replica's first announcement |
| `REPAIR_BACKOFF_MAX_MIN` | 60 | Random delay before a repair attempt |
| `SEED_MAX_H` | 24 | Lifetime cap of a publication seed session |
| `TRANSFER_STALL_S` | 120 | No-progress limit for a block transfer |
| `PUBLISH_JITTER_MAX_S` | 300 | Random delay before first replication offers |
| `CACHE_GC_AFTER_DAYS` | 7 | Retention of unpinned cached content since last use |
| `REPLICA_GC_AFTER_DAYS` | 30 | Retention of offer-accepted content without any request or renewal |

### AnonSwap

| Constant | Value | Description |
|---|---|---|
| `ANONSWAP_HELLO_BYTES` | 40 | |
| `ANONSWAP_FRAME_HEADER_BYTES` | 3 | |
| `ANONSWAP_MAX_WANT_PER_FRAME` | 16 | |
| `ANONSWAP_MAX_OUTSTANDING` | 8 | Unanswered WANTs a provider accepts per session |
| `ANONSWAP_WINDOW_MIN` | 2 | Consumer pipeline window |
| `ANONSWAP_WINDOW_MAX` | 6 | |
| `ANONSWAP_DONT_HAVE_DEADLINE_S` | 5 | |
| `ANONSWAP_STAGE_TIMEOUT_S` | 30 | Escalation step of the timeout chain |
| `ANONSWAP_RETRIEVAL_DEADLINE_S` | 120 | Without progress, before a retrieval is suspended |
| `ANONSWAP_REKEY_INTERVAL` | 1,024 | Transport messages per direction between Noise `Rekey()` |
| `ANONSWAP_SESSION_MAX_S` | 600 | Session lifetime cap (one tunnel lifetime) |
| `ANONSWAP_IDLE_TIMEOUT_S` | 120 | |
| `ANONSWAP_MAX_INBOUND_SESSIONS` | 32 | Per provider identity |
| `ANONSWAP_MAX_OUTBOUND_SESSIONS` | 8 | Per node |
| `LOOKUP_TO_FETCH_JITTER_MAX_MS` | 2,000 | Random delay between lookup completion and first WANT |

### SAM / Tunnels

| Constant | Value | Description |
|---|---|---|
| `SAM_VERSION_MIN` | `3.3` | Required for PRIMARY sessions |
| `TUNNELS_DHT` | 3 in / 3 out | `inbound.quantity` / `outbound.quantity` |
| `TUNNELS_PROVIDER` | 3 in / 2 out | |
| `TUNNELS_CLIENT` | 2 in / 2 out | |
| `CLIENT_SPARE_SESSIONS` | 2 | Pre-built idle Client sessions |
| `PROVIDER_PERIOD_EPOCHS` | 4 | Provider identity lifetime in content epochs (24 h) |

### Bandwidth Defaults

| Constant | Value |
|---|---|
| `BW_UPLOAD_KIB_S` | 16 |
| `BW_DOWNLOAD_KIB_S` | 24 |
| `BW_REPLICATION_KIB_S` | 6 |
| `BW_DHT_KIB_S` | 2 |
| `COALESCE_WINDOW_MS` | 50 |
| `COALESCE_MAX_BYTES` | 49,152 |

### Cryptography

| Constant | Value |
|---|---|
| `ARGON2ID_M_KIB` | 65,536 (minimum) |
| `ARGON2ID_T` | 3 (minimum) |
| `ARGON2ID_P` | 4 |
| `SESSION_PSK_BYTES` | 32 |
| `NODE_SECRET_BYTES` | 32 |

---

## Wire Size Summary

| Object | Size |
|---|---|
| ACI | 36 |
| ReadCap | 36 |
| Recipient entry | 84 |
| Root block, 1 MiB file, 1 recipient | 32 + 84 + 32 × 36 = **1,268** |
| Root block, inline 4 KiB file, 1 recipient | 32 + 84 + 4,096 + 16 = **4,228** |
| Root block, maximum | 32 + 64 × 84 + 768 × 36 = **33,056** |
| Leaf block, full chunk | **32,784** |
| PROVIDER record | 238 |
| MP_VALUE record | 218 |
| DHT identity certificate | 108 |
| DHT RPC header | 12 (+108 with cert) |
| AnonSwap HELLO | 40 |
| Noise handshake messages | 48 + payload each |
| AnonSwap frame header | 3 |
| `WANT` (1 ACI) on the wire | 3 + 36 = 39 (+16 AEAD tag + 2 length per Noise message) |
| `BLOCK` (full leaf) | 3 + 36 + 32,784 = 32,823 |

---

## Glossary

| Term | Definition |
|---|---|
| **ACI** | Anonymous Content Identifier — 36-byte self-certifying address of one block; reveals nothing secret |
| **AnonSwap** | Block exchange protocol: Noise_NKpsk0 over I2P streaming, pull-only |
| **b33 address** | I2P address of a destination that publishes an encrypted (blinded) LeaseSet; derived from the destination's signing public key |
| **Channel address** | Long-term Ed25519 public key of a Mutable Pointer |
| **Content epoch / long epoch** | 6-hour / 48-hour UTC time slots used for key rotation |
| **content_root_key** | 32-byte secret in the ReadCap from which every chunk key is derived |
| **DHT key** | Epoch-rotated 32-byte key under which records for one root ACI are stored |
| **Locator** | Encrypted provider contact inside a PROVIDER record; decryptable only with the root ACI |
| **NetDB** | I2P's distributed database of RouterInfos and LeaseSets, served by floodfill routers |
| **Provider** | Node that holds a complete DAG and serves it over AnonSwap |
| **ReadCap** | Secret 36-byte capability holding `content_root_key` |
| **Recipient key** | Long-term X25519 key of a user who can receive wrapped ReadCaps |
| **SAM** | Simple Anonymous Messaging, the I2P router's application bridge (v3.3 required) |
| **Seed session** | Short-lived provider identity a publisher uses only to hand content to its first replicas |
| **Tunnel** | Unidirectional encrypted I2P path through (by default) three routers, rebuilt every 10 minutes |
