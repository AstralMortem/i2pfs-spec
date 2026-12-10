# Publish & Retrieve Flows

This page traces the main I2PFS operations end to end, from local key generation through every network message to plaintext delivery. Each step links to the page that defines it normatively.

---

## What Moves and Who Sees What

| Object | Who holds it | Enables |
|---|---|---|
| Root `ACI` (36 B) | Anyone it is shared with | Finding providers, fetching and verifying ciphertext |
| `ReadCap` (36 B) | Recipients (wrapped in the root) or link holders | Decrypting the content |
| `dht_key` | DHT routers near it | Storing and returning opaque records, nothing more |
| Recipient secret key | One user | Unwrapping their ReadCap from any root that lists them |

| Party | Learns |
|---|---|
| DHT router | That some anonymous Client looked up or announced some `dht_key` |
| Provider | That one anonymous Client fetched blocks of one root it serves |
| Replica | The root ACI it was offered, and the seed's one-time Destination |
| Global passive observer | Encrypted I2P traffic between tunnel endpoints |

---

## Publish Flow

### Phase 1 — Local preparation (no network, ~10 ms per MiB)

```
1. Read the input; total_size = len.
2. cap = ReadCap::generate()                       # fresh content_root_key
3. For each chunk i:  leaf_i = seal_chunk(cap, i, chunk_i);  aci_i = ACI(RAW, BLAKE3(leaf_i))
4. If > 768 chunks: build I2IX index levels (≤ 2) bottom-up
5. entries = wrap_readcap(cap, r) for each recipient r, plus dummies up to the next power of two; shuffle
6. root = I2DG(header, entries, body);  root_aci = ACI(ROOT, BLAKE3(root))
7. Store all blocks in the Block Store as PINNED
8. Return (root_aci, cap) to the caller          ← put() completes here
```

```rust
// Illustrative public API.
let published = node.put(&data, &[alice_recipient_key, bob_recipient_key]).await?;
println!("{}", encode_link(&published.root_aci, Some(&published.readcap)));
```

From here on, everything runs in the background and the caller can track progress with `node.publication_status(root_aci)`.

### Phase 2 — Seeding preparation

```
1. Create a Seed session (STREAM, encrypted LeaseSet, fresh transient Destination)
   with a fresh Noise static key; seed_contact = (seed_signing_pub, seed_noise_pub)
2. Register root_aci with the Seed's AnonSwap acceptor (HELLO table entry for dht_key)
3. Wait a uniformly random 0–300 s       # decorrelates "user saved a file" from network activity
```

### Phase 3 — Replication offers

```
1. candidates = select_candidates(routing_table, R + 2 = 7)
2. Take a Client session from the pool
3. For each candidate (in parallel, from that Client session):
     REPLICATE_OFFER(root_aci, total_size, seed_contact) → candidate's DHT Destination
     RESULT(OK) → accepted;  RESULT(STORE_FULL | BUSY | REJECTED) or timeout → pick a replacement
   Continue until R offers have been accepted, or the pool of candidates is exhausted
```

### Phase 4 — Replicas pull (runs on each accepting node)

```
1. Look up existing providers of root_aci (Client session); add the seed contact to the list
2. Run a normal retrieval (see the Retrieve Flow) without a ReadCap:
   fetch root → walk index blocks → fetch all leaves, verifying every block against its ACI
3. Mark the DAG REPLICA in the Block Store
4. Wait a random 0–30 min, then ADD_PROVIDER for the current epoch (from a Client session)
   — the locator points at this node's Provider session, never at the Client session it fetched with
```

### Phase 5 — Seed shutdown

```
Seed counts sessions that received every block of the DAG.
When count ≥ R or 24 h have passed: stop accepting, finish in-flight transfers, SESSION close.
The publisher's node now holds the content only as PINNED local data; it does not announce it.
```

### Publication timeline (1 MiB file, typical)

| Phase | Duration | Cumulative |
|---|---|---|
| Local preparation | < 0.1 s | `put()` returns |
| Jitter | 0–300 s | ~2.5 min on average |
| Offers + replies | 5–30 s | |
| First replica lookup + fetch | 30–90 s | first copy ≈ 3–6 min |
| Announcement delay | 0–30 min | discoverable ≈ 5–35 min |
| R = 5 complete | 5–20 min | seed closes |

!!! note "Discoverability vs. anonymity"
    New content becomes findable in the DHT only after the first replica's random announcement delay. A publisher who needs content findable sooner can share access links that point at a known provider, or accept a shorter delay. Shortening the delay strengthens the timing link between the publication and the first announcement.

---

## Retrieve Flow

### Phase 1 — Provider discovery (15–60 s)

```
1. e = content_epoch(now);  key = dht_key(root_aci, e)
2. client = client_pool.take()                          # fresh, pre-built Client Destination
3. records = GET_PROVIDERS lookup for key (α = 1 → 3, stops at ≥ 3 valid records)
   – during the first 30 min of an epoch, if < 3 found: also query dht_key(root_aci, e − 1)
4. For each record: verify signature, epoch, expiry; open locator with root_aci → contact
   Discard records that fail any check. Deduplicate by noise_static.
5. Wait random 0–2 s
```

### Phase 2 — Root fetch (1–3 RTT after the first connect)

```
1. Resolve the b33 address of the best provider (lowest known RTT; otherwise random)
2. STREAM CONNECT from the Client session
3. Send HELLO(dht_key) ‖ Noise msg1 carrying WANT(root_aci)          # 0-RTT
4. Receive Noise msg2 carrying BLOCK(root_aci, root)
5. Verify: BLAKE3(root) == root_aci.content_hash; parse_root() succeeds
```

### Phase 3 — Capability (local, < 10 ms)

```
If the link had a ReadCap fragment: use it.
Else: find_readcap(root, recipient_secret) — trial-decrypt every entry.
None → NOT_A_RECIPIENT (the ciphertext can still be pinned, e.g. to act as a provider)
INLINE root → decrypt body as chunk 0 → done.
```

### Phase 4 — DAG walk and leaf transfer

```
1. If depth > 0: request index blocks (they are small; one WANT frame for up to 16)
   Verify each; collect leaf ACIs in order; check total == chunk_count
2. Load the checkpoint, if any; skip chunks whose bit is set
3. Open sessions to up to 3 providers; distribute the leaf queue across them
4. Per session, keep `window` WANTs outstanding; on each BLOCK:
      verify ACI  →  open_chunk(cap, i)  →  pwrite(i × 32768)  →  set bit i  →  refill window
5. On DONT_HAVE / stage timeout / bad block: escalate per the timeout chain
6. At 600 s session age: reconnect (new HELLO/handshake) and continue
```

### Phase 5 — Completion

```
1. Check written length == total_size
2. fsync output; delete checkpoint; zeroize ReadCap
3. Send CLOSE(OK) on all sessions; return the Client session (it is closed, never reused)
4. Keep blocks as CACHED (never announced), or PINNED if the user asks
```

### Retrieval timeline

| Phase | Typical | Worst case |
|---|---|---|
| Provider lookup | 15–60 s | 120 s |
| b33 resolution + connect + root | 5–25 s | 60 s |
| ReadCap unwrap + verify | < 10 ms | < 10 ms |
| 1 MiB of leaves (3 providers, window 2–3) | 15–30 s | 60 s |
| **Total, 1 MiB** | **35–90 s** | **~150 s** |

---

## Resume After Interruption

```
1. Load the checkpoint: root_aci, ReadCap, have-bitmap, index ACIs, providers, epoch
2. If epoch is current or previous: reuse providers; else: Phase 1 again
3. Take a fresh Client session (a resumed retrieval is a new session as far as providers can tell)
4. WANT only chunks whose bit is 0; continue from Phase 4 step 3
```

No verified chunk is downloaded twice. The resumed retrieval runs under a different Client Destination, so providers cannot link it to the interrupted one.

---

## Mutable Pointer Update and Resolve

```
Publisher                                         Subscriber
  put(new_version) → new_root_aci                   knows channel address A
  seq = max(last + 1, now_ms)                       E = long_epoch(now)
  rec = build_mp_record(a, E, seq, new_root_aci)    key = mp_dht_key(blind_public(A, E), E)
  PUT_MP(rec) to 8 closest (Client session)  ───►   GET_MP lookup (Client session)
                                                    open_mp_record(A, rec) → (seq, root_aci)
                                                    keep highest seq ≥ last seen
                                                    → Retrieve Flow for root_aci
```

---

## Repair (provider side)

```
At each next-epoch announcement for root R:
  lookup returns current records → count distinct providers (decrypted locators)
  if < 3: wait random 0–60 min, recount; if still < 3:
     verify own DAG; send REPLICATE_OFFER to (5 − count) + 2 candidates,
     with this node's Provider contact as the source
```

---

## Security Properties per Step

| Step | Property |
|---|---|
| Per-index chunk keys | Position and file binding without AAD; no circular dependencies |
| ACI = hash of the full block | Anyone can verify any block; the root covers recipients, structure and all children |
| One-way `dht_key` | DHT routers cannot tell which content a key belongs to |
| Encrypted locator | Only ACI holders learn provider contacts; junk records are inert |
| Per-record signer key | Records from one provider are unlinkable |
| PSK from the ACI | Providers serve only peers that know the ACI; DHT observers cannot probe providers |
| `NK` handshake | Consumers have no static identity; providers are authenticated |
| Fresh Client per operation, unpublished LeaseSet | Retrievals unlinkable to each other and to the node's DHT/Provider identity |
| Single-use Seed | Publications unlinkable to the publisher's long-lived identities |
| Random delays (0–300 s, 0–30 min, 0–2 s) | Timing correlation between user action and network events is weakened |
