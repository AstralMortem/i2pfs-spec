# Replication & Fault Tolerance

---

## Replication Model

I2PFS uses **proactive, pull-on-offer replication**. When content is published, the publisher asks a handful of nodes to become providers. Each node that accepts downloads the DAG itself, with an ordinary AnonSwap retrieval, and then announces it. This happens before any consumer has asked for the content, because on I2P:

- At any given moment only 60–70 % of nodes are reachable.
- Publishers often go offline right after publishing.
- Passive "cache what you fetched" replication, as in IPFS, leaves new content with a single copy, on the node whose anonymity matters most.

Replicas **pull**; the publisher never pushes. This has four consequences:

- **No unsolicited storage.** A node stores only what it chose to accept, within its own quota.
- **One transfer path.** Replication reuses the retrieval path with its verification, windowing and resumption. There is no second transfer protocol to implement.
- **Separated identities.** The replica fetches from a Client session and serves from its Provider session, so the identity separation stays intact.
- **Shared upload load.** Later replicas can fetch from earlier ones, so the publisher does not upload the full content R times.

### Target replication factor R = 5

| Per-node availability | P(≥ 1 of 5 reachable) | P(≥ 1 of 3 reachable) |
|---|---|---|
| 65 % | 99.47 % | 95.71 % |
| 50 % | 96.88 % | 87.50 % |
| 40 % | 92.22 % | 78.40 % |

`REPLICATION_FACTOR` R = 5 is the target. `REPLICATION_MIN` = 3 is the repair threshold. Repair starts when fewer than 3 providers are found and aims to restore R. The gap between 3 and 5 keeps repair from flapping on routine churn.

---

## Publication Sequence

```
Publisher                               Candidate replica X
   │                                          │
   │ 1. build DAG locally (no network)        │
   │ 2. create Seed session (encrypted LS)    │
   │ 3. wait random 0–300 s                   │
   │                                          │
   │── REPLICATE_OFFER(root_aci, size, seed_contact) ──► (sent from a Client session
   │                                          │           to X's DHT Destination)
   │◄─────────────────────── RESULT(OK) ──────│  X checks quota, rate limits
   │                                          │
   │                                          │ 4. X opens AnonSwap from its own
   │◄════ AnonSwap: HELLO, WANT root, … ══════│    Client session to the Seed
   │═════ BLOCKs ════════════════════════════►│    and verifies the complete DAG
   │                                          │
   │                                          │ 5. after random 0–30 min:
   │                                          │    ADD_PROVIDER from a Client session
   │                                          │    (locator → X's Provider session)
   │ 6. seed counts complete downloads;       │
   │    after ≥ R complete, or 24 h, the      │
   │    Seed session is destroyed             │
```

Rules:

1. Offers go to `missing + REPLICATION_OFFER_EXTRA` candidates, i.e. 7 for a new publication. Some will refuse or fail. Over-replication by up to 2 is harmless.
2. A replica that accepted an offer MUST also query the DHT for existing providers of the root, and MAY fetch from any of them as well as from the seed. Later replicas then download mostly from earlier ones.
3. The seed counts a replica as complete when one session has received every block of the DAG. After `R` completions it stops accepting new sessions, finishes running transfers, and closes. It also closes after `SEED_MAX_H` (24 h) whatever the count, and logs the shortfall.
4. A transfer that makes no progress for `TRANSFER_STALL_S` (120 s) is abandoned, and the replica resumes it later from its checkpoint. A whole-publication deadline does not exist, because a 1 GiB file at 16 KiB/s legitimately takes about 18 hours.
5. The publisher SHOULD NOT serve the content from its long-lived Provider session until at least one full content epoch after the seed closed, and only if it wants to act as an ordinary replica. That way the publisher's Provider identity is never the first or only provider.

!!! note "Why a separate Seed session"
    The first provider of new content is, almost by definition, its publisher. If seeding ran on the publisher's Provider Destination, anyone with the ACI could link every publication to the same long-lived provider. A single-use Seed Destination, contacted only by the replicas it invited and never announced in the DHT, breaks that link.

### Handling an offer

```rust
pub enum OfferDecision { Accept, Reject(Status) }

pub fn decide_offer(store: &BlockStore, limits: &Limits, offer: &ReplicateOffer) -> OfferDecision {
    if limits.offers_this_hour() >= limits.max_offers_per_hour {
        return OfferDecision::Reject(Status::Busy);
    }
    // Rough size of the whole DAG: ciphertext plus the index overhead.
    let dag_bytes = offer.total_size + offer.total_size / 32_768 * 52 + 40_960;
    if store.free_bytes() < dag_bytes || dag_bytes > limits.max_replica_bytes {
        return OfferDecision::Reject(Status::StoreFull);
    }
    if store.has_root(&offer.root_aci) {
        return OfferDecision::Reject(Status::Rejected); // already a provider
    }
    OfferDecision::Accept
}
```

A node SHOULD accept at most 20 offers per hour and SHOULD cap the total size of offer-accepted content at a configurable share of its quota (default 50 %). It accepts or refuses an offer based only on its own resources. The content is ciphertext the node cannot read, so there is nothing to judge.

---

## Candidate Selection

Candidates are drawn from the publisher's routing table, **not** from the nodes closest to the content's DHT key. That key changes every 6 h and has nothing to do with where content is stored. Choosing candidates near it would also let an attacker who knows the ACI pre-position Sybils.

```rust
pub fn select_candidates(table: &RoutingTable, n: usize, exclude: &HashSet<[u8; 32]>) -> Vec<RoutingEntry> {
    let mut rng = rand::rngs::OsRng;
    let now = unix_now();
    // One candidate per bucket at most: spreads choices across the keyspace.
    let mut pool: Vec<_> = table
        .buckets()
        .filter_map(|b| {
            b.iter()
                .filter(|e| !exclude.contains(&e.id) && e.fail_count == 0)
                .min_by_key(|e| e.first_seen) // oldest = most stable
        })
        .cloned()
        .collect();

    let score = |e: &RoutingEntry| {
        let age_h = (now - e.first_seen) as f64 / 3600.0;
        let uptime = (age_h / 48.0).min(1.0);                  // saturates after one long epoch
        let speed = 1.0 - (e.rtt.srtt_ms / 5_000.0).min(1.0);  // prefer responsive peers
        let base = 0.6 * uptime + 0.4 * speed;
        let jitter = rng.gen_range(-0.15..=0.15);              // REPLICATION_SCORE_JITTER
        base * (1.0 + jitter)
    };
    let mut scored: Vec<_> = pool.drain(..).map(|e| (score(&e), e)).collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    scored.into_iter().take(n).map(|(_, e)| e).collect()
}
```

The ±15 % jitter means an observer who knows the scoring function and the publisher's routing table still cannot predict exactly which candidates will be chosen. Without it, the set of replicas would fingerprint the publisher.

---

## Announcement Schedule

Each provider keeps its PROVIDER records alive as long as it holds the content:

| When | Action |
|---|---|
| After a DAG becomes complete (new replica) | Wait a random 0–30 min, then `ADD_PROVIDER` for the current epoch |
| In the last 30 min of every content epoch, at a uniformly random moment | `ADD_PROVIDER` for the **next** epoch's `dht_key`, with `epoch = current + 1` |
| At a provider-identity rotation (every 4th epoch boundary) | The next-epoch announcements already carry the new identity's locator and signer |

Each announcement is a full lookup towards `dht_key`, followed by `ADD_PROVIDER` to the 8 closest nodes found. The lookup also returns the existing PROVIDER records, which is the input to the health check below.

Announcement cost per root per epoch: about 4 lookup hops × ≤ 3 RPCs plus 8 stores, roughly 20 datagrams or ~20 KiB. A node providing 1,000 roots spends about 80 MiB per day (~1 KiB/s) on announcements, within the default 2 KiB/s DHT budget. This is why only **root** ACIs are announced.

---

## Repair

```
at each announcement for root R:
    providers ← distinct valid locators found by the lookup (decrypted with R's ACI)
    if providers < REPLICATION_MIN:
        wait random 0–60 min                       ← many providers notice at once;
        providers ← fresh GET_PROVIDERS(R)             the backoff stops them all repairing
        if providers < REPLICATION_MIN:
            missing ← REPLICATION_FACTOR − providers
            verify the local DAG (hash every block); delete and re-fetch corrupt blocks
            send REPLICATE_OFFER to missing + 2 candidates, with this node's
                 Provider contact as the source
```

A provider counts **distinct Noise static keys** in decrypted locators. It cannot tell whether two keys belong to the same physical node under different provider periods. That is a deliberate consequence of unlinkability, and it errs towards slight over-replication.

Repair runs at priority P4 and pauses during congestion (see [Bandwidth & QoS](bandwidth-qos.md#congestion-detection)).

---

## Retention Classes

| Class | How content gets it | Kept until |
|---|---|---|
| `PINNED` | The local user pinned the root (including their own publications) | Unpinned |
| `REPLICA` | Accepted a `REPLICATE_OFFER` | 30 days with no `WANT` for any of its blocks and no new offer for the same root |
| `CACHED` | Retrieved locally and not pinned | 7 days since last local access, or earlier under quota pressure (LRU) |

Pins always apply to a whole DAG: the root and everything reachable from it. Because only roots are announced, partially stored DAGs are never announced and are worthless to others. Retention is therefore per root, and a block shared by several roots is deleted only when its last root goes.

Only `PINNED` and `REPLICA` content is announced. Announcing `CACHED` content would turn every download into a public "this node fetched X" signal, so a node MUST NOT announce `CACHED` content.

---

## Garbage Collection

```rust
pub fn gc_cycle(store: &mut BlockStore, now: u64) {
    for root in store.roots() {
        let expired = match root.class {
            Retention::Pinned => false,
            Retention::Replica => now - root.last_requested.max(root.last_offered) > 30 * 86_400,
            Retention::Cached => now - root.last_accessed > 7 * 86_400,
        };
        if expired {
            store.release_root(&root.aci); // decrements block refcounts; deletes blocks at zero
            store.stop_announcing(&root.aci); // records expire on their own TTL (≤ 7 h)
        }
    }
    while store.used_bytes() > store.quota_bytes() {
        let Some(victim) = store.least_recently_accessed(Retention::Cached) else { break };
        store.release_root(&victim);
    }
}
```

GC runs hourly at P4 priority and is skipped while the node is congested. No explicit retraction message exists: a provider simply stops announcing, and its last record expires within one epoch plus one hour.
