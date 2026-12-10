# ACI & Capability Model

---

## Two-Object Access Model

Retrieving content takes **two objects**. Each one alone is useless to an adversary:

| Object | Size | Secrecy | Grants |
|---|---|---|---|
| **ACI** (Anonymous Content Identifier) | 36 bytes | Shareable | Finding providers, fetching ciphertext, verifying every block |
| **ReadCap** (Read Capability) | 36 bytes | Secret | Decrypting chunks |

- **ACI only:** the holder can locate and download the ciphertext but not read it.
- **ReadCap only:** the holder has the key but cannot find the data. DHT keys, locators and the AnonSwap PSK all derive from the ACI.
- **Recipients** don't need the ReadCap passed to them separately: it sits in the root block, wrapped to their X25519 recipient keys. For them, the ACI plus their own recipient secret key is enough.

---

## ACI Structure

```
Byte:   0        1        3        4                                   36
        ├────────┼────────┼────────┼───────────────────────────────────┤
        │version │ codec  │ hash   │          content_hash             │
        │  0x01  │ u16 LE │  0x1E  │   BLAKE3(serialized block)        │
        └────────┴────────┴────────┴───────────────────────────────────┘
```

| Field | Offset | Size | Values |
|---|---|---|---|
| `version` | 0 | 1 | `0x01` |
| `codec` | 1 | 2 | `0x0000` RAW leaf · `0x0001` ROOT · `0x0002` INDEX |
| `hash_algo` | 3 | 1 | `0x1E` BLAKE3-256 |
| `content_hash` | 4 | 32 | `BLAKE3(block bytes)`, over the entire serialized block |

!!! important "One rule for every block"
    `content_hash` is always the hash of the **complete serialized block** exactly as it travels on the wire and as it is stored. That holds for root, index and leaf blocks alike. It has three consequences:

    - Any node can verify any block against its ACI without a key, so providers and replicas reject corrupt data before storing or forwarding it.
    - The root ACI covers everything in the root block, including the recipient entries and the list of children. Through the children's ACIs it covers every byte of the DAG.
    - An ACI never commits to plaintext. Plaintext integrity comes from AEAD tags, checked with the ReadCap.

```rust
pub const ACI_LEN: usize = 36;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Aci([u8; ACI_LEN]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Codec { Raw = 0x0000, Root = 0x0001, Index = 0x0002 }

impl Aci {
    pub const VERSION: u8 = 0x01;
    pub const HASH_BLAKE3: u8 = 0x1E;

    pub fn for_block(codec: Codec, block: &[u8]) -> Self {
        let mut b = [0u8; ACI_LEN];
        b[0] = Self::VERSION;
        b[1..3].copy_from_slice(&(codec as u16).to_le_bytes());
        b[3] = Self::HASH_BLAKE3;
        b[4..].copy_from_slice(blake3::hash(block).as_bytes());
        Aci(b)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, AciError> {
        let b: [u8; ACI_LEN] = b.try_into().map_err(|_| AciError::Length)?;
        if b[0] != Self::VERSION { return Err(AciError::Version); }
        if u16::from_le_bytes([b[1], b[2]]) > 2 { return Err(AciError::Codec); }
        if b[3] != Self::HASH_BLAKE3 { return Err(AciError::HashAlgo); }
        Ok(Aci(b))
    }

    pub fn content_hash(&self) -> &[u8; 32] { self.0[4..].try_into().unwrap() }
    pub fn as_bytes(&self) -> &[u8; ACI_LEN] { &self.0 }

    /// ACIs are public, so ordinary comparison is fine here.
    pub fn verify(&self, block: &[u8]) -> bool {
        blake3::hash(block).as_bytes() == self.content_hash()
    }
}
```

---

## ReadCap Structure

```
Byte:   0        1        2                4                                  36
        ├────────┼────────┼────────────────┼──────────────────────────────────┤
        │version │ suite  │   reserved     │        content_root_key          │
        │  0x01  │  0x01  │    0x0000      │           32 bytes               │
        └────────┴────────┴────────────────┴──────────────────────────────────┘
```

```rust
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ReadCap {
    pub content_root_key: [u8; 32],
}

impl ReadCap {
    pub fn generate() -> Self {
        let mut k = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut k);
        ReadCap { content_root_key: k }
    }

    pub fn to_bytes(&self) -> [u8; 36] {
        let mut b = [0u8; 36];
        b[0] = 0x01; // version
        b[1] = 0x01; // suite
        b[4..].copy_from_slice(&self.content_root_key);
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != 36 || b[0] != 0x01 || b[1] != 0x01 || b[2..4] != [0, 0] {
            return None;
        }
        Some(ReadCap { content_root_key: b[4..].try_into().unwrap() })
    }
}
```

!!! danger "ReadCap handling"
    - A ReadCap is never sent to the network in plaintext. It travels either wrapped inside a recipient entry or out of band, as the fragment of an `i2pfs:` link.
    - Implementations MUST zeroize ReadCaps after use and MUST NOT log them.
    - A ReadCap must never be reused for a second publication. Reusing it would make chunk keys repeat across two different plaintexts.

---

## Keys Derived from the Root ACI

Everything a node does on the network for a piece of content is keyed by functions of the **root** ACI and the current `content_epoch`:

```rust
pub fn dht_key(aci: &Aci, epoch: u32) -> [u8; 32] {
    kdf("I2PFS v1 dht key", &[aci.as_bytes(), &epoch.to_le_bytes()])
}
pub fn locator_key(aci: &Aci, epoch: u32) -> [u8; 32] {
    kdf("I2PFS v1 provider locator", &[aci.as_bytes(), &epoch.to_le_bytes()])
}
pub fn session_psk(aci: &Aci, epoch: u32) -> [u8; 32] {
    kdf("I2PFS v1 anonswap psk", &[aci.as_bytes(), &epoch.to_le_bytes()])
}
```

This yields three levels of knowledge:

| Party | Knows | Can |
|---|---|---|
| DHT router storing records | `dht_key` | Store and return opaque records; it **cannot** read locators or contact providers for that content |
| ACI holder | ACI, therefore `dht_key`, `locator_key` and `psk` | Find providers, open AnonSwap sessions, download ciphertext |
| ACI + ReadCap holder | Everything | Read the content |

### Why epoch rotation?

With a static ACI→DHT-key mapping, an observer could build a permanent map of which DHT keys are popular and who stores them. Because DHT keys change every 6 hours and are one-way functions of the ACI, observations from one epoch are useless in the next unless the observer already knows the ACI. Leaf and index blocks are never announced on their own: only the root's DHT key exists in the DHT. That keeps announcement traffic independent of file size and leaks nothing about how large a file is.

Providers announce under the next epoch's key during the last 30 minutes of the current one (see [Replication](replication.md#announcement-schedule)), so records are always in place when consumers switch epochs.

---

## Text Encoding

```
ACI:          i2pfs:<base32(aci)>
ReadCap:      i2pfsrc:<base32(readcap)>
Access link:  i2pfs:<base32(aci)>#i2pfsrc:<base32(readcap)>
```

Example access link (an ACI and a ReadCap, each 36 bytes, so 58 Base32 characters each):

```
i2pfs:aeaqahupnvcwzfrkobdakj2gca6rn3wgynawue2q5qcrwbqxxew6dojlli#i2pfsrc:aeaqaaalvjsbfx3gfjeabka3cra7uozmoouhq665a2jqwznbirtfc532hi
```

The `#` separator follows the URL-fragment convention: software that handles links MUST treat everything after `#` as local-only and MUST NOT log it, send it to servers or include it in access logs. Base32 (RFC 4648, no padding, lowercase) is case-insensitive and safe in file names and QR codes.

```rust
pub fn encode_link(aci: &Aci, cap: Option<&ReadCap>) -> String {
    let enc = &data_encoding::BASE32_NOPAD;
    let mut s = format!("i2pfs:{}", enc.encode(aci.as_bytes()).to_lowercase());
    if let Some(cap) = cap {
        s.push_str("#i2pfsrc:");
        s.push_str(&enc.encode(&cap.to_bytes()).to_lowercase());
    }
    s
}

pub fn decode_link(s: &str) -> Option<(Aci, Option<ReadCap>)> {
    let enc = &data_encoding::BASE32_NOPAD;
    let (aci_part, cap_part) = match s.split_once('#') {
        Some((a, c)) => (a, Some(c)),
        None => (s, None),
    };
    let aci_b32 = aci_part.strip_prefix("i2pfs:")?.to_ascii_uppercase();
    let aci = Aci::from_bytes(&enc.decode(aci_b32.as_bytes()).ok()?).ok()?;
    let cap = match cap_part {
        Some(c) => {
            let b32 = c.strip_prefix("i2pfsrc:")?.to_ascii_uppercase();
            Some(ReadCap::from_bytes(&enc.decode(b32.as_bytes()).ok()?)?)
        }
        None => None,
    };
    Some((aci, cap))
}
```

---

## Verification Pipeline

Every received block passes through the same checks, in this order, before it touches storage or the decryptor:

| Step | Check | Needs key? | On failure |
|---|---|---|---|
| 1 | `len ≤ MAX_BLOCK_SIZE` | no | Drop; close session `TOO_LARGE` |
| 2 | `BLAKE3(block) == aci.content_hash` | no | Drop; mark provider bad for this retrieval |
| 3 | Codec-specific structure (`I2DG` / `I2IX` rules) | no | Drop; `PROTOCOL_ERROR` |
| 4 | AEAD open of the chunk | ReadCap | Treat as malicious root (see below) |

A block that passes step 2 cannot be wrong for that ACI. If step 4 fails anyway, the *root* was built maliciously, for example by a publisher who wrapped a ReadCap that does not match the chunks. Re-fetching cannot fix this, so the retrieval fails with `DECRYPTION_FAILED`.
