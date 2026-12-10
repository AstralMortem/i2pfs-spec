# Distributed Hash Table — I2PFS-DHT

---

## Design Principles

I2PFS-DHT is Kademlia re-tuned for I2P. Standard Kademlia parameters assume 50–200 ms round trips and cheap, stable node identities. On I2P, round trips are ten times longer, tunnels change every 10 minutes, and identities cost nothing unless the protocol makes them cost something.

| Parameter | Standard Kademlia | I2PFS-DHT | Rationale |
|---|---|---|---|
| Bucket size k | 20 | 20 | High churn needs large buckets |
| Lookup parallelism α | 3 | 1 → 3 | Start with one RPC to probe tunnel health; widen after the first reply |
| RPC timeout | 1–5 s | 10–30 s adaptive | `srtt + 4·rttvar`, clamped; 30 s for unknown peers |
| Lookup deadline | ~10 s | 120 s | Allows several slow hops |
| Store redundancy | k | 8 | Each STORE costs ~1 KiB of tunnel traffic; 8 replicas balance DHT load and availability |
| Record lifetime | 24 h | ≤ 7 h (PROVIDER), ≤ 49 h (MP) | Records are tied to rotating epoch keys |
| Node identity | free | PoW-bound, rotates every 48 h | Sybil and placement resistance |
| Transport | UDP | Repliable I2P datagrams, ≤ 10 KiB | Authenticated sender Destination; fragmentation limit |

---

## Keyspace and Distance

The DHT uses a 256-bit XOR metric. Node IDs and record keys are both 32-byte values.

```rust
pub fn xor_distance(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// Bucket index = number of leading zero bits of the distance (0..=255);
/// None for our own ID. Bucket 0 holds the farthest half of the keyspace.
pub fn bucket_index(own: &[u8; 32], other: &[u8; 32]) -> Option<usize> {
    let d = xor_distance(own, other);
    let hi = u128::from_be_bytes(d[..16].try_into().unwrap());
    let lo = u128::from_be_bytes(d[16..].try_into().unwrap());
    let lz = if hi != 0 { hi.leading_zeros() } else { 128 + lo.leading_zeros() };
    (lz < 256).then_some(lz as usize)
}
```

Distances compare as big-endian 256-bit integers. Since `[u8; 32]` orders lexicographically, a `BTreeMap<[u8; 32], _>` keyed by distance is a ready-made "closest first" structure.

---

## Routing Table

256 buckets of up to k = 20 entries each. An entry is:

```rust
pub struct RoutingEntry {
    pub id: [u8; 32],              // DHT_ID, verified via certificate
    pub dht_pub: [u8; 32],
    pub destination: Vec<u8>,      // full I2P Destination (≈ 391 B), so no NetDB lookup is needed to contact it
    pub dest_hash: [u8; 32],       // SHA-256(destination), the I2P "b32" hash
    pub first_seen: u64,           // unix s
    pub last_seen: u64,            // unix s
    pub rtt: RttEstimator,
    pub fail_count: u8,            // consecutive failures; evict at 3
}
```

### Admission and eviction

These rules are what make the table resistant to Sybil and eclipse attacks. All of them are MUST:

1. **Verified admission only.** A peer is added only after it has answered a direct `PING` with a `PONG` whose certificate verifies: valid signature, PoW meeting `DHT_POW_BITS`, `epoch ∈ {current, previous}` and destination hash matching the datagram sender. Peers learned from `NodeList`s are *candidates*, not members, until they are pinged.
2. **Old peers win.** When a bucket is full, the least-recently-seen entry is pinged. If it answers, it stays and the newcomer is dropped (classic Kademlia LRU). Long-lived honest peers therefore cannot be displaced by a flood of new identities.
3. **Failure eviction.** An entry is evicted after `DHT_FAIL_EVICT` (3) consecutive RPC failures, or immediately if it returns an invalid record or malformed message.
4. **Anonymous requests never populate the table.** Requests without a certificate (those coming from Client sessions) are answered but never cause an insertion.
5. **Epoch rollover.** Entries whose certificate epoch is older than `current − 1` are dropped.

Buckets that have not been looked up for `DHT_REFRESH_INTERVAL_MIN` (30 min) are refreshed with a `FIND_NODE` for a random ID in the bucket's range.

### Bootstrap

A node with an empty table needs at least one DHT Destination. I2PFS has no built-in bootstrap servers. Nodes read a bootstrap list (`bootstrap.txt`, one Base64 Destination per line) that is distributed out of band, for example on eepSites or bundled with releases. After the first successful `FIND_NODE` for its own ID, the node no longer depends on the list.

---

## Record Types

### PROVIDER (238 bytes)

A PROVIDER record says that *some* provider holds the complete DAG for the root ACI behind `dht_key`. It reveals nothing else to anyone who does not know the ACI.

```
record_type 0x01 │ version │ epoch u32 │ dht_key[32] │ signer_pub[32]
locator[92] │ timestamp u64 │ ttl u32 │ signature[64]
```

The **locator** is the provider's contact information, encrypted under a key that only ACI holders can derive:

```rust
pub struct ProviderContact {
    pub signing_pub: [u8; 32],   // Ed25519 signing key of the Provider Destination → b33 address
    pub noise_static: [u8; 32],  // Noise static public key for AnonSwap
}

pub fn seal_locator(aci: &Aci, epoch: u32, c: &ProviderContact) -> [u8; 92] {
    let key = kdf("I2PFS v1 provider locator", &[aci.as_bytes(), &epoch.to_le_bytes()]);
    let dk = dht_key(aci, epoch);
    let mut nonce = [0u8; 12];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let mut pt = [0u8; 64];
    pt[..32].copy_from_slice(&c.signing_pub);
    pt[32..].copy_from_slice(&c.noise_static);
    let ct = ChaCha20Poly1305::new(Key::from_slice(&key))
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &pt, aad: &dk })
        .unwrap();
    let mut out = [0u8; 92];
    out[..12].copy_from_slice(&nonce);
    out[12..].copy_from_slice(&ct);
    out
}
```

This construction gives four properties:

- **DHT routers cannot map content to providers.** They know `dht_key` but not the ACI, so they cannot open locators.
- **Poisoning requires the ACI.** Junk records from someone who doesn't know the ACI fail AEAD and are discarded by consumers at no network cost.
- **Records from one provider are unlinkable.** `signer_pub` is derived from `provider_secret ‖ dht_key`, so it is different for every content and epoch.
- **Records have an owner.** Only the holder of `signer_pub`'s secret key can replace or refresh a given record.

!!! warning "v1.0 draft errata"
    The v1.0 PROVIDER record had a 32-byte Ed25519 signature (Ed25519 signatures are 64 bytes), no public key to verify it with, a hash-derived "token" from which the provider could not be recovered, and no way for a consumer to learn the provider's Noise static key, which an IK handshake requires. All four are fixed by the locator design above.

### MP_VALUE (218 bytes)

Defined in [Mutable Content](mutable-content.md#mp_value-record). Routers verify it without knowing the channel address.

### Storage rules

A router accepting `ADD_PROVIDER` MUST check:

| Check | Failure status |
|---|---|
| Length 238, type `0x01`, version `0x01` | `INVALID_RECORD` |
| `verify_strict(signer_pub, bytes[0..174], signature)` | `INVALID_RECORD` |
| `epoch ∈ {current, current + 1}` | `EPOCH_MISMATCH` |
| `now − 30 min ≤ timestamp ≤ now + 5 min` | `INVALID_RECORD` |
| `ttl ≤ 25,200` | `INVALID_RECORD` |
| A record with the same `(dht_key, signer_pub)` and a `timestamp` ≥ this one is already stored | `STALE` |
| The router is among the 20 closest nodes it knows of to `dht_key` | `REJECTED` |

```rust
impl ProviderRecord {
    pub fn verify(raw: &[u8], now_ms: u64, current_epoch: u32) -> Option<Self> {
        if raw.len() != 238 || raw[0] != 0x01 || raw[1] != 0x01 {
            return None;
        }
        let signer = VerifyingKey::from_bytes(raw[38..70].try_into().ok()?).ok()?;
        let sig = Signature::from_bytes(raw[174..].try_into().ok()?);
        signer.verify_strict(&raw[..174], &sig).ok()?;
        let rec = ProviderRecord {
            epoch: u32::from_le_bytes(raw[2..6].try_into().ok()?),
            dht_key: raw[6..38].try_into().ok()?,
            signer,
            locator: raw[70..162].try_into().ok()?,
            timestamp_ms: u64::from_le_bytes(raw[162..170].try_into().ok()?),
            ttl_s: u32::from_le_bytes(raw[170..174].try_into().ok()?),
        };
        let skew_ok = rec.timestamp_ms <= now_ms + 300_000 && now_ms <= rec.timestamp_ms + 1_800_000;
        let epoch_ok = rec.epoch == current_epoch || rec.epoch == current_epoch + 1;
        (skew_ok && epoch_ok && rec.ttl_s <= 25_200).then_some(rec)
    }
}
```

The timestamp window applies **at store time** only. After that, a record expires at `timestamp + ttl`. A router keeps at most `DHT_MAX_RECORDS_PER_KEY` (32) PROVIDER records per key. When full, it evicts the record with the oldest `timestamp`, and it limits each requesting Destination to 16 `ADD_PROVIDER` calls per minute.

---

## RPC Messages

Every message is one repliable datagram (≤ 10,240 bytes) with a 12-byte header, an optional 108-byte identity certificate and a body. Layouts are in [Types](types-constants.md#dht-rpc-message).

| Request | Response | Sent from | Purpose |
|---|---|---|---|
| `PING` | `PONG` | DHT | Liveness, certificate exchange, table admission |
| `FIND_NODE(target)` | `NODES` | DHT or Client | Closest known nodes to `target` |
| `GET_PROVIDERS(dht_key)` | `PROVIDERS` | **Client only** | Up to 8 records + up to 16 closer nodes |
| `ADD_PROVIDER(record)` | `RESULT` | **Client only** | Store a PROVIDER record |
| `GET_MP(dht_key)` | `MP` | **Client only** | Newest MP_VALUE + closer nodes |
| `PUT_MP(record)` | `RESULT` | **Client only** | Store an MP_VALUE record |
| `REPLICATE_OFFER(...)` | `RESULT` | **Client only** | Ask a node to become a replica (see [Replication](replication.md)) |

"Client only" is enforced by routers: a content-specific request that carries a certificate (`HAS_CERT` set) MUST be answered with `RESULT(PROTOCOL_ERROR)` and not processed. That makes it impossible for a careless implementation to leak its DHT identity together with content interest. Responses always carry the responder's certificate, so a requester can verify that it is talking to the node it selected.

A response is accepted only if its `txid` matches an outstanding request **and** it arrives from the Destination the request was sent to.

---

## Lookup

`GET_PROVIDERS`, `GET_MP` and `FIND_NODE` share one iterative algorithm:

```
1. candidates ← the k closest entries in the local table (sorted by distance to key)
2. α ← 1
3. loop:
     send the request to the α closest unqueried candidates within the k closest
     wait for any reply (or the lookup deadline)
     on reply:   α ← 3; collect valid records; merge returned nodes into candidates
     on failure: remove the peer from candidates; fail_count++ in the routing table
     stop when: enough results (≥ 3 PROVIDER records, or an MP record whose seq has
                been confirmed by 2 nodes), or all k closest have been queried,
                or 120 s have elapsed
```

```rust
pub async fn find_providers<R: DhtRpc>(rpc: &R, key: NodeId, seeds: Vec<Contact>, p: &LookupParams) -> Vec<Vec<u8>> {
    let dist = |id: &NodeId| xor_distance(id, &key);
    let mut candidates: BTreeMap<NodeId, Contact> = seeds.into_iter().map(|c| (dist(&c.id), c)).collect();
    let mut queried: HashSet<NodeId> = HashSet::new();
    let mut results = Vec::new();
    let mut in_flight = FuturesUnordered::new();
    let mut alpha = 1;
    let started = Instant::now();

    loop {
        // Fill the window with the closest unqueried candidates among the k closest.
        for c in candidates.values().take(p.k) {
            if in_flight.len() >= alpha {
                break;
            }
            if queried.insert(c.id) {
                let c = c.clone();
                in_flight.push(async move { (c.id, rpc.get_providers(&c, &key).await) });
            }
        }
        if in_flight.is_empty() {
            return results; // exhausted the k closest
        }
        let remaining = p.deadline.saturating_sub(started.elapsed());
        let Ok(Some((from, reply))) = timeout(remaining, in_flight.next()).await else {
            return results; // lookup deadline
        };
        match reply {
            LookupReply::Providers { records, closer } => {
                alpha = p.alpha_max; // first success: the tunnel pool is healthy
                results.extend(records);
                for c in closer {
                    candidates.entry(dist(&c.id)).or_insert(c);
                }
                if results.len() >= p.min_providers {
                    return results;
                }
            }
            LookupReply::Failed => {
                candidates.remove(&dist(&from));
            }
        }
    }
}
```

!!! note "Why α starts at 1"
    When a lookup starts, nobody knows whether the Client session's tunnels are healthy. Three parallel RPCs on a broken pool produce three 30-second timeouts and three false failure marks against good peers. One RPC that succeeds proves the path works, and after that α = 3 is safe.

Records returned by a lookup are filtered by the **consumer**: it verifies each signature, checks epoch and expiry, and opens the locator with the ACI. Anything that fails is dropped silently. The remaining contacts are deduplicated by `noise_static`.

**Epoch boundary.** During the first 30 minutes of a content epoch, a lookup that finds fewer than 3 providers under the current `dht_key` SHOULD also query the previous epoch's key.

---

## RTT Estimation and Adaptive Timeouts

Each routing entry keeps a Jacobson/Karels estimator (RFC 6298):

```rust
pub struct RttEstimator {
    pub srtt_ms: f64,
    pub rttvar_ms: f64,
    pub samples: u32,
}

impl RttEstimator {
    pub fn observe(&mut self, sample_ms: f64) {
        if self.samples == 0 {
            self.srtt_ms = sample_ms;
            self.rttvar_ms = sample_ms / 2.0;
        } else {
            let err = sample_ms - self.srtt_ms;
            self.srtt_ms += 0.125 * err;
            self.rttvar_ms += 0.25 * (err.abs() - self.rttvar_ms);
        }
        self.samples += 1;
    }

    pub fn rpc_timeout_ms(&self) -> u64 {
        if self.samples < 3 {
            return 30_000; // unknown peer: assume the worst
        }
        ((self.srtt_ms + 4.0 * self.rttvar_ms) as u64).clamp(10_000, 30_000)
    }
}
```

Samples come only from successful request/response pairs; retransmitted requests are not sampled (Karn's algorithm). With a 10 s floor instead of a fixed 30 s, a dead peer costs a lookup a third as much time when the path is known to be fast.

These estimates also drive peer choice: among candidates at similar distance, prefer peers with lower `srtt`. Peers with `srtt > 3,000 ms` are used for lookups only when nothing closer is available.

---

## Sybil and Eclipse Resistance

| Measure | Effect |
|---|---|
| PoW-bound `DHT_ID` (24 bits, per 48 h) | Each identity costs ~2 s of CPU; placing one near a chosen key costs ~2³³ hashes |
| 6-hour content key rotation | Placement must be redone 4 times a day per target |
| Verified admission + LRU preference | A flood of new identities cannot evict long-lived peers |
| Store redundancy 8 + lookups that stop at 3 valid records | An attacker must win most of the 8 closest positions to hide content |
| Encrypted locators | Fake records require knowing the ACI; without it they are inert |
| Self-verifying content | A malicious provider can only refuse service, never serve bad data |

The DHT stays usable with up to about 10 % Sybil nodes. An adversary that controls most of the 8 closest positions to a specific key for a whole epoch can suppress that content's discovery for that epoch. That is a denial of service, not a confidentiality or integrity break, and repair announcements during the next epoch land on a different set of nodes.
