# End-to-End Encryption Protocol

---

## Architecture

Content is protected by **one AEAD layer per chunk**, applied on the publishing node before anything is stored or sent. The transport layers (Noise inside AnonSwap, and I2P's own garlic encryption underneath) hide *which* blocks are exchanged. They are never relied on for content confidentiality.

```
plaintext ──► split into 32 KiB chunks
                   │
                   ▼   for each chunk i (independent, parallelizable)
        key_i = KDF("I2PFS v1 chunk key", content_root_key ‖ u32 i)
        leaf_i = ChaCha20-Poly1305-Seal(key_i, nonce = 0, aad = "", chunk_i)
        aci_i  = ACI(RAW, BLAKE3(leaf_i))
                   │
                   ▼
        index blocks (if > 768 chunks) ──► root block (+ wrapped ReadCaps)
                   │
                   ▼
        root ACI = ACI(ROOT, BLAKE3(root block))
```

There are no circular dependencies: chunk encryption depends only on the ReadCap and the chunk index. The ACIs are computed bottom-up from finished bytes.

!!! warning "v1.0 draft erratum"
    The v1.0 draft used `root_aci ‖ chunk_index` as chunk AAD while also defining the root ACI as a hash over the leaf ACIs, which were themselves hashes of the AAD-bound ciphertext. Neither value could be computed first. In v1.1 the chunk key is derived per index, which binds the chunk to both the file (`content_root_key`) and the position (`i`) without any AAD.

---

## Chunk Encryption

```rust
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroize;

fn chunk_cipher(cap: &ReadCap, index: u32) -> ChaCha20Poly1305 {
    let mut key = kdf("I2PFS v1 chunk key", &[&cap.content_root_key, &index.to_le_bytes()]);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    key.zeroize();
    cipher
}

/// Each chunk key encrypts exactly one message, so the all-zero nonce is safe.
pub fn seal_chunk(cap: &ReadCap, index: u32, plaintext: &[u8]) -> Vec<u8> {
    chunk_cipher(cap, index)
        .encrypt(&Nonce::default(), plaintext)
        .expect("chunk fits in memory")
}

pub fn open_chunk(cap: &ReadCap, index: u32, leaf: &[u8]) -> Option<Vec<u8>> {
    chunk_cipher(cap, index).decrypt(&Nonce::default(), leaf).ok()
}
```

What this binding prevents:

| Attack | Why it fails |
|---|---|
| Swapping two leaves of the same file | Leaf *j* placed at position *i* is opened with `key_i` and the tag fails |
| Splicing a leaf from another publication | Different `content_root_key`, so the tag fails |
| Modifying ciphertext | The BLAKE3 check against the ACI fails first; the tag would fail anyway |
| Truncating or extending the file | `chunk_count` and the link list are covered by the root ACI |

---

## Building a Publication

```rust
pub struct Published {
    pub root_aci: Aci,
    pub readcap: ReadCap,
    pub blocks: Vec<(Aci, Vec<u8>)>, // every block, root last
}

pub fn build_dag(plaintext: &[u8], recipients: &[x25519_dalek::PublicKey]) -> Published {
    assert!(recipients.len() <= MAX_RECIPIENTS);
    let cap = ReadCap::generate();
    let entries: Vec<_> = recipients.iter().map(|r| wrap_readcap(&cap, r)).collect();
    let total_size = plaintext.len() as u64;
    let mut blocks = Vec::new();

    // Inline: the whole content fits in one chunk.
    if plaintext.len() <= CHUNK_SIZE {
        let body = seal_chunk(&cap, 0, plaintext);
        let root = encode_root(FLAG_INLINE, 0, total_size, 1, &entries, &body);
        let root_aci = Aci::for_block(Codec::Root, &root);
        blocks.push((root_aci, root));
        return Published { root_aci, readcap: cap, blocks };
    }

    // Leaves.
    let mut level: Vec<Aci> = plaintext
        .chunks(CHUNK_SIZE)
        .enumerate()
        .map(|(i, chunk)| {
            let leaf = seal_chunk(&cap, i as u32, chunk);
            let aci = Aci::for_block(Codec::Raw, &leaf);
            blocks.push((aci, leaf));
            aci
        })
        .collect();
    let chunk_count = level.len() as u32;

    // Index levels until the root can hold all links.
    let mut depth = 0u8;
    while level.len() > MAX_LINKS {
        depth += 1;
        level = level
            .chunks(MAX_LINKS)
            .map(|links| {
                let ix = encode_index(depth, links);
                let aci = Aci::for_block(Codec::Index, &ix);
                blocks.push((aci, ix));
                aci
            })
            .collect();
    }
    assert!(depth <= MAX_DEPTH, "content exceeds 13.5 TiB");

    let body: Vec<u8> = level.iter().flat_map(|a| *a.as_bytes()).collect();
    let root = encode_root(0, depth, total_size, chunk_count, &entries, &body);
    let root_aci = Aci::for_block(Codec::Root, &root);
    blocks.push((root_aci, root));
    Published { root_aci, readcap: cap, blocks }
}
```

`encode_root` and `encode_index` write the layouts defined in [Data Model](data-model.md). A streaming implementation processes chunks as they are read from disk. It needs only the current level's ACIs in memory (36 bytes per chunk), never the whole file.

`put()` returns **both** the root ACI and the ReadCap. The caller decides how to distribute the ReadCap: wrapped to recipients (as above), out of band in an access link, or both. A publication with zero recipients is valid; its ReadCap then exists only where the caller puts it.

---

## Recipient Wrapping

A recipient is identified by a long-term **X25519 recipient key** (`i2pfsrk:…`). It is a user key, not a node key, and it never appears on the wire. Each recipient entry is an ECIES-style single-shot encryption of the ReadCap:

```
ek            ← fresh X25519 key pair
shared        = X25519(ek.secret, recipient_pub)          (reject if all-zero)
wrap_key      = KDF("I2PFS v1 readcap wrap", shared ‖ ek_pub ‖ recipient_pub)
entry         = ek_pub ‖ ChaCha20-Poly1305(wrap_key, nonce = 0, aad = "", ReadCap)
              = 32 + 36 + 16 = 84 bytes
```

```rust
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

pub const RECIPIENT_ENTRY_LEN: usize = 84;

fn wrap_cipher(shared: &[u8; 32], ek_pub: &PublicKey, recipient: &PublicKey) -> ChaCha20Poly1305 {
    let key = kdf("I2PFS v1 readcap wrap", &[shared, ek_pub.as_bytes(), recipient.as_bytes()]);
    ChaCha20Poly1305::new(Key::from_slice(&key))
}

pub fn wrap_readcap(cap: &ReadCap, recipient: &PublicKey) -> [u8; RECIPIENT_ENTRY_LEN] {
    let ek = EphemeralSecret::random_from_rng(rand_core::OsRng);
    let ek_pub = PublicKey::from(&ek);
    let shared = ek.diffie_hellman(recipient);
    let ct = wrap_cipher(shared.as_bytes(), &ek_pub, recipient)
        .encrypt(&Nonce::default(), cap.to_bytes().as_slice())
        .unwrap();
    let mut entry = [0u8; RECIPIENT_ENTRY_LEN];
    entry[..32].copy_from_slice(ek_pub.as_bytes());
    entry[32..].copy_from_slice(&ct);
    entry
}

pub fn unwrap_readcap(entry: &[u8], sk: &StaticSecret) -> Option<ReadCap> {
    let ek_pub = PublicKey::from(<[u8; 32]>::try_from(&entry[..32]).ok()?);
    let shared = sk.diffie_hellman(&ek_pub);
    if !shared.was_contributory() {
        return None; // small-order ephemeral key
    }
    let pt = wrap_cipher(shared.as_bytes(), &ek_pub, &PublicKey::from(sk))
        .decrypt(&Nonce::default(), &entry[32..])
        .ok()?;
    ReadCap::from_bytes(&pt)
}
```

Putting `recipient_pub` into the KDF binds each entry to its intended recipient, following the usual ECIES/HPKE practice. Wrapping uses no AAD, because the root ACI already covers the entries. Transplanting an entry into a different root block produces a different root ACI.

### Recipient privacy

- Entries carry no recipient identifier. A recipient finds its entry by trial decryption, which costs one X25519 operation per entry (≤ 64 per root, well under 10 ms).
- `recip_count` is visible to anyone holding the root block. Publishers SHOULD pad the entry count up to the next value in **{1, 2, 4, 8, 16, 32, 64}**, using dummy entries.
- A dummy entry MUST be a genuine wrap (fresh ephemeral key, real AEAD output) of a random 36-byte value to a random throwaway X25519 key. Random bytes alone are not enough: real X25519 public keys are distinguishable from uniform 32-byte strings.
- Entry order MUST be shuffled, so that position reveals nothing about the order in which recipients were added.

---

## Retrieval and Decryption

```rust
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("block does not match its ACI")]
    AciMismatch,
    #[error("chunk failed authentication")]
    DecryptionFailed,
}

pub fn find_readcap(root: &RootView<'_>, sk: &StaticSecret) -> Option<ReadCap> {
    // Try every entry, even after a match, so timing does not reveal our position.
    let mut found = None;
    for entry in root.recipients.chunks(RECIPIENT_ENTRY_LEN) {
        if let Some(cap) = unwrap_readcap(entry, sk) {
            found.get_or_insert(cap);
        }
    }
    found
}

pub fn decrypt_leaf(cap: &ReadCap, index: u32, leaf: &[u8], aci: &Aci) -> Result<Vec<u8>, FetchError> {
    if !aci.verify(leaf) {
        return Err(FetchError::AciMismatch); // bad provider: retry elsewhere
    }
    open_chunk(cap, index, leaf).ok_or(FetchError::DecryptionFailed) // bad root: fatal
}
```

Consumer procedure:

1. Fetch the root block and verify it against the root ACI.
2. Obtain the ReadCap: either from the link fragment, or with `find_readcap` and the user's recipient key. If neither works, fail with `NOT_A_RECIPIENT`.
3. If `INLINE`, decrypt the body as chunk 0 and finish.
4. Otherwise walk the index levels, verifying each index block, until the list of leaf ACIs is complete.
5. Fetch leaves in a pipeline (see [AnonSwap](anonswap.md)), verifying and decrypting each one, and write chunk *i* at offset `i × 32768`.
6. Check that the output length equals `total_size`.

Leaves decrypt independently and may complete in any order. Implementations SHOULD write each chunk to its final file offset (`pwrite`) and should not buffer the whole file in memory.

---

## Size Disclosure

The root block shows `total_size` to everyone holding the root ACI, including every provider. Publishers that need to hide exact sizes MAY pad the plaintext before encryption, using any self-delimiting container format, to the next multiple of a coarse bucket such as 1 MiB. I2PFS does not define a padding format; padding is an application-level choice.
