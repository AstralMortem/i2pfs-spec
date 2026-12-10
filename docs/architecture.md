# System Architecture

---

## Node Model

All I2PFS nodes are **symmetric**: each one implements every role. Specializing a node, for example running it with no storage quota, is a local policy decision and never a protocol requirement. A node with a few gigabytes of disk and an ordinary I2P router can fill every role.

| Role | Function | SAM session used |
|---|---|---|
| **Router** | Maintains a routing table and answers `PING`, `FIND_NODE`, `GET_PROVIDERS`, `GET_MP`; stores PROVIDER and MP_VALUE records it is responsible for | DHT |
| **Provider** | Stores complete DAGs, serves blocks over AnonSwap, announces PROVIDER records, runs repair | Provider (serving), Client (announcing, fetching for replication) |
| **Consumer** | Looks up providers, fetches and verifies blocks, decrypts content | Client |
| **Publisher** | Encrypts content, builds the DAG, seeds it to the first replicas | Seed (serving), Client (offers, announcements) |

I2PFS-DHT uses **iterative** Kademlia: routers answer queries but never forward them on another node's behalf. A router therefore cannot be used to relay or amplify traffic.

---

## Internal Node Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│                               I2PFS Node                                 │
│                                                                          │
│  ┌──────────────┐   ┌──────────────┐   ┌───────────────┐  ┌───────────┐  │
│  │ Block Store  │   │ Record Store │   │ Routing Table │  │ Key Store │  │
│  │ (encrypted   │   │ (PROVIDER,   │   │ (k-buckets,   │  │ (node.key,│  │
│  │  at rest)    │   │  MP_VALUE)   │   │  RTT stats)   │  │  derived) │  │
│  └──────┬───────┘   └──────┬───────┘   └───────┬───────┘  └─────┬─────┘  │
│         │                  │                   │                │        │
│  ┌──────▼──────────────────▼───────────────────▼────────────────▼─────┐  │
│  │                         Protocol Engine                            │  │
│  │  ┌───────────┐ ┌───────────┐ ┌────────────┐ ┌──────────┐ ┌──────┐  │  │
│  │  │ Content   │ │ DHT       │ │ AnonSwap   │ │ Replica- │ │ MP   │  │  │
│  │  │ (DAG,     │ │ (lookups, │ │ (sessions, │ │ tor      │ │      │  │  │
│  │  │  crypto)  │ │  records) │ │  frames)   │ │ (repair) │ │      │  │  │
│  │  └───────────┘ └───────────┘ └────────────┘ └──────────┘ └──────┘  │  │
│  │  ┌──────────────────────────────────────────────────────────────┐  │  │
│  │  │ Scheduler: token buckets · priority queues · congestion      │  │  │
│  │  └──────────────────────────────────────────────────────────────┘  │  │
│  └────────────────────────────────┬───────────────────────────────────┘  │
│                                   │                                      │
│  ┌────────────────────────────────▼───────────────────────────────────┐  │
│  │                       SAM v3.3 bridge client                       │  │
│  │   DHT session │ Provider session │ Client sessions │ Seed sessions │  │
│  └────────────────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## SAM Session Separation

!!! danger "Mandatory"
    Each I2PFS node runs **separate SAM sessions with separate I2P Destinations** for routing, serving and fetching. If two of these functions share a Destination, an observer can link the node's routing identity, the content it serves and the content it downloads. That breaks the anonymity model entirely.

| Session | Style | LeaseSet | Lifetime | Carries |
|---|---|---|---|---|
| **DHT** | `DATAGRAM` | Published LS2 | One `long_epoch` (48 h) + 60 min overlap | Routing-table maintenance (`PING`, `FIND_NODE`) and **answering** all DHT RPCs |
| **Provider** | `STREAM` | Encrypted (blinded) LS, type 5 | 4 content epochs (24 h), aligned to an epoch boundary | Inbound AnonSwap sessions for stored content |
| **Client** | `PRIMARY` + `STREAM` + `DATAGRAM` | Not published | One operation: one retrieval, one publication's announcements, one MP update | Outbound content-specific DHT RPCs and outbound AnonSwap sessions |
| **Seed** | `STREAM` | Encrypted LS, type 5 | One publication, ≤ 24 h | Serving a new DAG to its first replicas |

The rule behind this table is simple: **a node's long-lived DHT identity never sends or receives anything that names specific content.** Every content-specific request (`GET_PROVIDERS`, `ADD_PROVIDER`, `GET_MP`, `PUT_MP`, `REPLICATE_OFFER`) is sent from a Client session, and DHT routers MUST reject such requests if they carry a DHT identity certificate (see [DHT](dht.md#rpc-messages)).

What a compromise of each session reveals:

- **DHT:** the node's routing position for at most 48 h. It reveals nothing about stored, served or fetched content.
- **Provider:** the set of root ACIs served during one 24 h period. It reveals nothing about the node's DHT identity or downloads.
- **Client:** one operation in progress. It reveals nothing persistent.
- **Seed:** that this Destination seeded one DAG. It is never reused.

### Session creation

```rust
// Illustrative: one control socket per session; each socket must stay open.
let mut dht = SamControl::connect(&cfg.sam_addr).await?;
let dht_dest = dht
    .create_session("DATAGRAM", &format!("i2pfs-dht-{}", rand_id()),
        "PORT=7666 HOST=127.0.0.1 inbound.quantity=3 outbound.quantity=3 i2cp.reduceOnIdle=false")
    .await?;

let mut provider = SamControl::connect(&cfg.sam_addr).await?;
let provider_dest = provider
    .create_session("STREAM", &format!("i2pfs-prov-{}", rand_id()),
        "inbound.quantity=3 outbound.quantity=2 i2cp.leaseSetType=5 i2cp.reduceOnIdle=false")
    .await?;

// Client sessions come from a pool of pre-built spares; see Latency Optimization.
let client = client_pool.take().await?;
```

The `SamControl` type is defined in the [Implementation Guide](implementation.md#sam-client).

---

## Startup Sequence

```
1.  Unlock node.key with Argon2id(passphrase) → node_secret.
2.  Derive storage_key; open Block Store and Record Store.
3.  Compute long_epoch; derive the DHT signing key; mine (or load the cached) DHT_ID proof-of-work.
4.  Create DHT session; load routing table; PING the 20 most recently seen peers
    (or the bootstrap list if the table is empty).
5.  Create Provider session for the current provider period; persist its Destination
    so a restart within the period keeps the same identity.
6.  Build CLIENT_SPARE_SESSIONS Client sessions in the background.
7.  Start the AnonSwap accept loop on the Provider session.
8.  Schedule: bucket refresh (30 min), epoch announcements, repair checks, GC.
9.  Resume suspended retrievals and unfinished publications.
10. Ready.
```

A node becomes useful at step 7. Steps 8 and 9 run in the background.

---

## Storage Layout

```
{data_dir}/
├── node.key            "I2NK" ‖ salt ‖ sealed node_secret (Argon2id + ChaCha20-Poly1305)
├── blocks/             RocksDB — encrypted blocks, keyed by KDF(storage_key, aci)
├── state/              RocksDB — record store, routing table, pins, checkpoints,
│                       sealed provider Destination; all values encrypted
└── config.toml
```

- Block data and node state **MUST** live in separate databases. They are compacted differently, they are backed up differently (state is small and valuable; blocks can be re-fetched), and an operator must be able to wipe the block store without losing the node's identity.
- **No file name, database key or log line may contain an ACI, a DHT key or a Destination in clear.** An adversary who seizes the disk can compute the ACI of any content they are interested in, so a plain lookup by ACI would show whether this node ever stored it. See [At-Rest Encryption](implementation.md#at-rest-encryption).
