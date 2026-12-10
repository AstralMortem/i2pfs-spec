# Data Model & Chunking

---

## Chunking

Content is split into fixed **32,768-byte (32 KiB) chunks**. The last chunk may be shorter, and a zero-length file has one empty chunk.

| Rationale | Detail |
|---|---|
| Bounded retry cost | A lost or corrupt transfer wastes at most 32 KiB, which is 1–4 s at typical I2P rates |
| Fits one Noise message | A `BLOCK` frame of 32,823 bytes fits a single Noise transport message (≤ 65,535) with room to spare |
| Pipelining granularity | With a window of 2–6 blocks, 64–192 KiB is in flight, enough to fill an 8–32 KiB/s path at 0.5–2 s RTT |
| Fragment economics | ≈ 34 tunnel messages per block. Smaller chunks would add per-block overhead (36-byte ACI, 3-byte frame, 16-byte tag); larger ones would amplify the cost of losing one fragment |

Chunk boundaries are fixed offsets, not content-defined. Content-defined chunking exists to deduplicate across versions, and I2PFS deliberately prevents cross-publication deduplication (see [Deduplication](#deduplication)), so it would buy nothing.

---

## Merkle DAG

Every publication forms a tree of at most four levels:

```
                          Root block (I2DG, codec ROOT)
                          ├─ header: sizes, depth, flags
                          ├─ recipient entries (0–64 × 84 B)
                          └─ body: inline data  OR  1–768 child ACIs
                                         │
               ┌─────────────────────────┼─────────────────────────┐
               ▼                         ▼                         ▼
      Index block (I2IX)        Index block (I2IX)  …      (only if > 768 chunks)
      level = 1, ≤ 768 links    level = 1
               │
     ┌─────────┼─────────┐
     ▼         ▼         ▼
   Leaf      Leaf      Leaf  …                (codec RAW: ciphertext ‖ tag)
```

| Depth | Structure | Max chunks | Max content |
|---|---|---|---|
| inline | Root only, chunk 0 inside the root body | 1 | 32 KiB |
| 0 | Root → leaves | 768 | 24 MiB |
| 1 | Root → index → leaves | 589,824 | 18 GiB |
| 2 | Root → index → index → leaves | 452,984,832 | ≈ 13.5 TiB |

The tree is **left-full**: every index block except the rightmost one at each level holds exactly 768 links. The chunk index of any leaf can therefore be computed from its path (`i = Σ position_at_level × 768^level`) and needs no per-leaf metadata.

!!! note "v1.0 draft erratum"
    The v1.0 draft stored every leaf ACI in a single root table. A 1 GiB file would have produced a 1.2 MB root block, far larger than any frame I2PFS can carry. The bounded-fanout index level fixes this.

### Inline content

If the whole plaintext fits in one chunk (≤ 32,768 bytes), the encrypted chunk is placed directly in the root body and the `INLINE` flag is set. A small file is then retrieved with **one** block transfer. Because the root block rides in the Noise handshake reply (see [AnonSwap](anonswap.md#0-rtt-requests)), that is one round trip after the connection opens.

---

## Root Block Format (I2DG)

```
Offset        Size               Field         Notes
──────────────────────────────────────────────────────────────────────────────
0             4                  magic         "I2DG"
4             1                  version       0x01
5             1                  suite         0x01
6             1                  flags         bit 0 INLINE
7             1                  depth         0–2
8             8                  total_size    plaintext bytes
16            4                  chunk_count   max(1, ceil(total_size / 32768))
20            4                  chunk_size    32768
24            2                  recip_count   ≤ 64
26            2                  reserved      0
28            4                  body_len
32            84 × recip_count   recipients    see End-to-End Encryption
32 + 84·RC    body_len           body          INLINE: ciphertext ‖ tag; else child ACIs
```

**Size examples**

| Content | Recipients | Root size |
|---|---|---|
| 4 KiB file | 1 | 32 + 84 + 4,112 = 4,228 B (inline) |
| 1 MiB file (32 chunks) | 1 | 32 + 84 + 1,152 = 1,268 B |
| 24 MiB file (768 chunks) | 8 | 32 + 672 + 27,648 = 28,352 B |
| 1 GiB file (32,768 chunks → 43 index blocks) | 1 | 32 + 84 + 1,548 = 1,664 B |
| Upper bound | 64 | 32 + 5,376 + 27,648 = 33,056 B |

### Encoding

```rust
pub const FLAG_INLINE: u8 = 0x01;

pub fn encode_root(
    flags: u8,
    depth: u8,
    total_size: u64,
    chunk_count: u32,
    recipients: &[[u8; RECIPIENT_ENTRY_LEN]],
    body: &[u8],
) -> Vec<u8> {
    let mut b = Vec::with_capacity(32 + recipients.len() * RECIPIENT_ENTRY_LEN + body.len());
    b.extend_from_slice(b"I2DG");
    b.extend_from_slice(&[0x01, 0x01, flags, depth]); // version, suite, flags, depth
    b.extend_from_slice(&total_size.to_le_bytes());
    b.extend_from_slice(&chunk_count.to_le_bytes());
    b.extend_from_slice(&(CHUNK_SIZE as u32).to_le_bytes());
    b.extend_from_slice(&(recipients.len() as u16).to_le_bytes());
    b.extend_from_slice(&[0, 0]); // reserved
    b.extend_from_slice(&(body.len() as u32).to_le_bytes());
    for r in recipients {
        b.extend_from_slice(r);
    }
    b.extend_from_slice(body);
    b
}
```

### Parsing

```rust
pub struct RootView<'a> {
    pub flags: u8,
    pub depth: u8,
    pub total_size: u64,
    pub chunk_count: u32,
    pub recipients: &'a [u8],
    pub body: &'a [u8],
}

pub fn parse_root(b: &[u8]) -> Result<RootView<'_>, BlockError> {
    use BlockError::*;
    if b.len() > MAX_BLOCK_SIZE {
        return Err(TooLarge);
    }
    if b.len() < 32 || &b[0..4] != b"I2DG" || b[4] != 0x01 || b[5] != 0x01 {
        return Err(Malformed);
    }
    let (flags, depth) = (b[6], b[7]);
    let total_size = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let chunk_count = u32::from_le_bytes(b[16..20].try_into().unwrap());
    let chunk_size = u32::from_le_bytes(b[20..24].try_into().unwrap());
    let recip_count = u16::from_le_bytes(b[24..26].try_into().unwrap()) as usize;
    let body_len = u32::from_le_bytes(b[28..32].try_into().unwrap()) as usize;
    let recip_len = recip_count * RECIPIENT_ENTRY_LEN;
    let expected_chunks = total_size.div_ceil(CHUNK_SIZE as u64).max(1);
    if flags & !FLAG_INLINE != 0
        || b[26..28] != [0, 0]
        || chunk_size as usize != CHUNK_SIZE
        || recip_count > MAX_RECIPIENTS
        || depth > 2
        || chunk_count as u64 != expected_chunks
        || b.len() != 32 + recip_len + body_len
    {
        return Err(Malformed);
    }
    let inline = flags & FLAG_INLINE != 0;
    if inline && (chunk_count != 1 || depth != 0 || body_len != total_size as usize + TAG_LEN) {
        return Err(Malformed);
    }
    if !inline && (body_len == 0 || body_len % ACI_LEN != 0 || body_len / ACI_LEN > MAX_LINKS) {
        return Err(Malformed);
    }
    Ok(RootView {
        flags, depth, total_size, chunk_count,
        recipients: &b[32..32 + recip_len],
        body: &b[32 + recip_len..],
    })
}
```

After parsing, a consumer MUST also check that the number of leaves reachable from the root equals `chunk_count`, and that every child ACI has the codec its level requires (`INDEX` above leaves, `RAW` for leaves).

---

## Index Block Format (I2IX)

```
Offset  Size              Field       Notes
──────────────────────────────────────────────────────────────────────
0       4                 magic       "I2IX"
4       1                 version     0x01
5       1                 level       1 or 2 (height above leaves)
6       2                 link_count  1–768
8       36 × link_count   links       child ACIs in chunk order
```

```rust
pub fn encode_index(level: u8, links: &[Aci]) -> Vec<u8> {
    let mut b = Vec::with_capacity(8 + links.len() * ACI_LEN);
    b.extend_from_slice(b"I2IX");
    b.extend_from_slice(&[0x01, level]);
    b.extend_from_slice(&(links.len() as u16).to_le_bytes());
    for l in links {
        b.extend_from_slice(l.as_bytes());
    }
    b
}
```

Index blocks are **not encrypted**. They contain only ACIs of ciphertext, which reveal nothing beyond what the root's `chunk_count` already discloses. Keeping them in the clear lets providers verify and replicate a complete DAG without a ReadCap. Repair depends on this.

---

## Leaf Block Format

A leaf block is exactly `ciphertext ‖ tag` for one chunk, with **no header**. Its ACI uses codec `RAW`. The chunk index is not stored: the leaf's position in the DAG determines it, and the AEAD binds it, because each index has its own key (see [End-to-End Encryption](encryption.md#chunk-encryption)). A leaf placed at the wrong position fails authentication.

Full-size leaf: 32,768 + 16 = **32,784 bytes**.

---

## Deduplication

Blocks are stored by ACI, so two copies of the *same block* (for example, the same DAG offered by two different replicas) are stored once.

There is **no** deduplication across publications. Each publication uses a fresh `content_root_key`, so the same plaintext encrypts to unrelated ciphertext and gets unrelated ACIs. This is intentional: cross-publication deduplication would let any observer test whether two publishers, or a publisher and a known file, share content. Within one publication, identical plaintext chunks at different positions also encrypt differently, because each index has its own key.

---

## Download Resume Checkpoints

A consumer records progress so that an interrupted retrieval re-fetches only what it is missing. The checkpoint lives in the encrypted `state/` database and is never sent over the network.

```rust
#[derive(serde::Serialize, serde::Deserialize, zeroize::ZeroizeOnDrop)]
pub struct Checkpoint {
    #[zeroize(skip)]
    pub root_aci: [u8; 36],
    pub readcap: [u8; 36],             // encrypted with the rest of the state DB
    #[zeroize(skip)]
    pub chunk_count: u32,
    #[zeroize(skip)]
    pub have: Vec<u8>,                 // bitmap, ceil(chunk_count / 8) bytes; bit i = chunk i stored
    #[zeroize(skip)]
    pub index_blocks: Vec<[u8; 36]>,   // verified index ACIs already fetched
    #[zeroize(skip)]
    pub providers: Vec<CachedProvider>,
    #[zeroize(skip)]
    pub epoch: u32,                    // content_epoch the provider list belongs to
}
```

Rules:

- Bit *i* is set only after chunk *i* has been verified against its ACI, decrypted successfully and the plaintext has been durably written to the output. The checkpoint is updated **after** that write, so a crash loses at most the chunks in flight.
- Implementations SHOULD flush the checkpoint at most once per second or once per 16 chunks, whichever comes first, to keep write amplification low.
- On resume, the cached provider list is reused only if `epoch` is the current or previous content epoch. Otherwise a new lookup runs.
- When the retrieval completes, the checkpoint is deleted and the ReadCap inside it is zeroized.
