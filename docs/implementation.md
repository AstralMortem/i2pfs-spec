# Implementation Guide

This page describes how to build a conforming implementation in Rust. Code marked **normative** produces bytes that must match the spec exactly. Everything else is a recommended structure.

---

## Language and Runtime

| Language | Assessment | Notes |
|---|---|---|
| **Rust** | Recommended | Memory safety without GC pauses; mature async runtime (`tokio`); audited crypto crates; the reference implementation |
| Go | Acceptable | Good concurrency; adequate crypto libraries. Ed25519 key blinding needs `filippo.io/edwards25519` |
| Java / Kotlin | Possible | Can embed the Java I2P router directly instead of using SAM. GC pauses add timing noise |
| Python | Prototyping only | Too slow for chunk crypto at scale; GIL limits concurrency |

---

## Dependencies

```toml
[dependencies]
tokio            = { version = "1", features = ["full"] }
futures          = "0.3"
snow             = "0.9"                                   # Noise NKpsk0
blake3           = "1"                                     # hash, KDF, XOF
chacha20poly1305 = "0.10"
x25519-dalek     = { version = "2", features = ["static_secrets"] }
ed25519-dalek    = { version = "2", features = ["hazmat", "rand_core"] }  # hazmat: blinded signing
curve25519-dalek = "4"                                     # scalar · point for key blinding
sha2             = "0.10"                                  # Ed25519 internals, SHA-256 of Destinations
argon2           = "0.5"
rand_core        = { version = "0.6", features = ["getrandom"] }
data-encoding    = "2"                                     # Base32 / Base64 (I2P alphabet)
zeroize          = { version = "1", features = ["derive"] }
subtle           = "2"
rocksdb          = "0.22"
thiserror        = "2"
tracing          = "0.1"
```

Every **normative** snippet in this specification compiles against these versions and is exercised by the reference test suite. Illustrative snippets refer to application types (`Node`, `Config`, …) that are not defined here.

---

## Module Layout

```
i2pfs/
├── kdf.rs          kdf / kdf64 and the context constants
├── aci.rs          Aci, ReadCap, links                         (normative)
├── dag.rs          root/index encoding, parse_root, build_dag  (normative)
├── crypto.rs       seal_chunk/open_chunk, wrap/unwrap          (normative)
├── records.rs      PROVIDER, MP_VALUE, locator, blinding       (normative)
├── dht/
│   ├── wire.rs     RPC header, cert, NodeList                  (normative)
│   ├── table.rs    buckets, admission, refresh
│   └── lookup.rs   iterative lookup
├── anonswap/
│   ├── wire.rs     HELLO, frames                               (normative)
│   ├── session.rs  handshake, transport, rekey
│   ├── provider.rs accept loop, per-session queue
│   └── fetch.rs    windowing, escalation, multi-provider
├── sam.rs          SAM v3.3 client
├── store.rs        RocksDB block + state stores, at-rest crypto
├── replicate.rs    offers, seeding, repair, GC
└── node.rs         startup, shutdown, schedulers, public API
```

---

## SAM Client

SAM is a line-based text protocol. A minimal async client fits in a few dozen lines; ready-made crates exist too, but they must support v3.3 PRIMARY sessions and `b33` lookups.

```rust
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

pub struct SamControl {
    stream: BufReader<TcpStream>,
}

#[derive(Debug, thiserror::Error)]
pub enum SamError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("SAM replied: {0}")]
    Reply(String),
}

impl SamControl {
    pub async fn connect(addr: &str) -> Result<Self, SamError> {
        let mut c = SamControl { stream: BufReader::new(TcpStream::connect(addr).await?) };
        c.command("HELLO VERSION MIN=3.3 MAX=3.3").await?;
        Ok(c)
    }

    /// Sends one line and returns the reply; errors unless RESULT=OK.
    pub async fn command(&mut self, line: &str) -> Result<String, SamError> {
        self.stream.get_mut().write_all(format!("{line}\n").as_bytes()).await?;
        let mut reply = String::new();
        self.stream.read_line(&mut reply).await?;
        if reply.contains("RESULT=OK") {
            Ok(reply)
        } else {
            Err(SamError::Reply(reply.trim_end().to_owned()))
        }
    }

    /// Creates a session; this control socket must stay open for the session's lifetime.
    /// Returns the Base64 private Destination (persist it for the Provider session).
    pub async fn create_session(&mut self, style: &str, id: &str, options: &str) -> Result<String, SamError> {
        let reply = self
            .command(&format!(
                "SESSION CREATE STYLE={style} ID={id} DESTINATION=TRANSIENT \
                 SIGNATURE_TYPE=7 i2cp.leaseSetEncType=4 {options}"
            ))
            .await?;
        reply
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix("DESTINATION="))
            .map(str::to_owned)
            .ok_or_else(|| SamError::Reply(reply.clone()))
    }
}
```

To restart the Provider session for the same period, pass the saved private Destination instead of `TRANSIENT`. A Client session is a PRIMARY session with two subsessions:

```
SESSION CREATE STYLE=PRIMARY ID=i2pfs-c-<rand> DESTINATION=TRANSIENT SIGNATURE_TYPE=7
        i2cp.leaseSetEncType=4 i2cp.dontPublishLeaseSet=true inbound.quantity=2 outbound.quantity=2
SESSION ADD STYLE=STREAM   ID=i2pfs-c-<rand>-s
SESSION ADD STYLE=DATAGRAM ID=i2pfs-c-<rand>-d PORT=<local udp port> HOST=127.0.0.1
```

Inbound repliable datagrams are forwarded by the bridge to the `HOST:PORT` given at session creation; outbound datagrams are sent to the bridge's UDP port (7655 by default) with a `3.3 <session id> <destination>` header line. Each one arrives prefixed with the sender's Base64 Destination, which I2P has authenticated.

---

## Storage

| Backend | Recommendation | Notes |
|---|---|---|
| **RocksDB** | Recommended | LSM tree handles write-heavy block churn; separate DBs for `blocks/` and `state/` |
| SQLite (WAL) | Small nodes (< 10 GB) | Simpler deployment |
| Flat files | Prototypes only | File names MUST be keyed hashes, never ACIs |

### At-Rest Encryption

Both the database keys and the values are protected. A raw ACI lookup must not be possible on a seized disk.

```rust
pub struct BlockStore {
    db: rocksdb::DB,
    storage_key: zeroize::Zeroizing<[u8; 32]>,
}

impl BlockStore {
    fn db_key(&self, aci: &Aci) -> [u8; 32] {
        kdf("I2PFS v1 storage index", &[&*self.storage_key, aci.as_bytes()])
    }

    fn cipher(&self, aci: &Aci) -> ChaCha20Poly1305 {
        let k = zeroize::Zeroizing::new(kdf("I2PFS v1 storage block", &[&*self.storage_key, aci.as_bytes()]));
        ChaCha20Poly1305::new(Key::from_slice(&*k))
    }

    pub fn put(&self, aci: &Aci, block: &[u8]) -> Result<(), StoreError> {
        if !aci.verify(block) {
            return Err(StoreError::AciMismatch); // never store unverified data
        }
        // Content-addressed: the same ACI always maps to the same plaintext, so a fixed nonce is safe.
        let sealed = self.cipher(aci).encrypt(&Nonce::default(), block).map_err(|_| StoreError::Crypto)?;
        self.db.put(self.db_key(aci), sealed)?;
        Ok(())
    }

    pub fn get(&self, aci: &Aci) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(sealed) = self.db.get(self.db_key(aci))? else { return Ok(None) };
        let block = self.cipher(aci).decrypt(&Nonce::default(), sealed.as_slice()).map_err(|_| StoreError::Crypto)?;
        // Defence in depth against disk corruption or tampering.
        Ok(aci.verify(&block).then_some(block))
    }
}
```

The `state/` database encrypts each value with XChaCha20-Poly1305 under `KDF("I2PFS v1 storage state", storage_key)` with a random 24-byte nonce per write. Unlike blocks, state values (checkpoints, routing table, pins) change in place, so a fixed nonce would be unsafe. State keys are keyed hashes as well.

### Key File

```rust
/// node.key = "I2NK" ‖ salt[16] ‖ ChaCha20-Poly1305(argon2id(pass, salt), 0^12, aad="I2NK", node_secret)
pub fn seal_node_secret(secret: &[u8; 32], passphrase: &[u8]) -> [u8; 68] {
    let mut salt = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut salt);
    let key = zeroize::Zeroizing::new(passphrase_key(passphrase, &salt));
    let ct = ChaCha20Poly1305::new(Key::from_slice(&*key))
        .encrypt(&Nonce::default(), Payload { msg: secret, aad: b"I2NK" })
        .unwrap();
    let mut out = [0u8; 68];
    out[..4].copy_from_slice(b"I2NK");
    out[4..20].copy_from_slice(&salt);
    out[20..].copy_from_slice(&ct);
    out
}

fn passphrase_key(passphrase: &[u8], salt: &[u8; 16]) -> [u8; 32] {
    let params = argon2::Params::new(65_536, 3, 4, Some(32)).unwrap();
    let mut key = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut key)
        .unwrap();
    key
}
```

A fresh salt is generated on every write, so the fixed nonce never repeats under the same key. Unattended nodes MAY keep the passphrase in the OS keyring. They MUST NOT store `node_secret` unencrypted.

---

## Concurrency Model

```
tokio runtime
├── sam::Supervisor          one task per SAM control socket; restarts sessions on bridge loss
├── dht::Server              DHT session datagrams → handlers (PING, FIND_NODE, GET_*, ADD/PUT)
├── dht::Maintenance         bucket refresh (30 min), certificate rotation (48 h)
├── anonswap::Acceptor       Provider + Seed sessions → one task per inbound session (≤ 32)
├── fetch::Manager           one task per retrieval → one task per provider session (≤ 3)
├── ClientPool               keeps 2 spare Client sessions built
├── replicate::Announcer     next-epoch announcements at random times in the last 30 min
├── replicate::Repair        triggered by Announcer results; P4
├── replicate::OfferHandler  REPLICATE_OFFER decisions → fetch::Manager (P4)
├── gc::Collector            hourly; P4
└── sched::Egress            token buckets + priority queues in front of every socket write
```

All cross-task communication goes through bounded channels. A full channel means *backpressure*, never an unbounded queue. Limits: 8 outbound AnonSwap sessions, 32 inbound per provider identity. These limits exist for **bandwidth** reasons: streams multiplex over a session's shared tunnel pool, so a session does not consume tunnels of its own.

---

## Startup

```rust
// Illustrative orchestration.
pub async fn start(cfg: Config, passphrase: SecretString) -> Result<Node, StartError> {
    let node_secret = open_node_secret(&std::fs::read(cfg.data_dir.join("node.key"))?, passphrase.expose())
        .ok_or(StartError::BadPassphrase)?;
    let storage_key = zeroize::Zeroizing::new(kdf("I2PFS v1 storage key", &[&*node_secret]));
    let blocks = BlockStore::open(cfg.data_dir.join("blocks"), storage_key.clone())?;
    let state = StateStore::open(cfg.data_dir.join("state"), storage_key)?;

    let now = unix_now();
    let identity = DhtIdentity::load_or_mine(&state, &node_secret, long_epoch(now), DHT_POW_BITS).await?;
    let dht = Dht::start(&cfg.sam, identity, state.routing_table()?, cfg.bootstrap()?).await?;

    let period = content_epoch(now) / PROVIDER_PERIOD_EPOCHS;
    let provider = ProviderIdentity::load_or_create(&cfg.sam, &state, &node_secret, period).await?;
    provider.verify_b33_resolvable(&cfg.sam).await?; // refuse to run without b33 support

    let clients = ClientPool::start(cfg.sam.clone(), CLIENT_SPARE_SESSIONS);
    let acceptor = anonswap::Acceptor::start(provider, blocks.clone());

    let node = Node::new(cfg, node_secret, dht, blocks, state, clients, acceptor);
    node.spawn_schedulers();      // announcer, repair, GC, refresh
    node.resume_unfinished().await; // checkpoints, seeds, pending offers
    Ok(node)
}
```

## Shutdown

```rust
pub async fn shutdown(self) {
    self.acceptor.stop_accepting();                               // 1. no new inbound sessions
    self.sessions.close_all(Status::Shutdown, Duration::from_secs(30)).await; // 2. CLOSE(SHUTDOWN), 30 s grace
    self.fetches.suspend_all().await;                             // 3. flush checkpoints
    self.state.flush()?;                                          // 4. routing table, pins
    self.blocks.flush()?;
    self.sam.close_all().await;                                   // 5. close control sockets → sessions end
    drop(self.node_secret);                                       // 6. Zeroizing<> wipes on drop
}
```

PROVIDER records are **not** retracted on shutdown. They expire on their own within one epoch, and a burst of retractions at shutdown would itself signal "this provider just went offline".

---

## Configuration Reference

```toml
[node]
data_dir                   = "~/.local/share/i2pfs"
bootstrap_file             = "bootstrap.txt"

[sam]
address                    = "127.0.0.1:7656"
datagram_port              = 7666          # local UDP port SAM forwards inbound datagrams to
                                           # (outbound datagrams go to the bridge's UDP port 7655)

[dht]
k                          = 20
alpha_max                  = 3
rpc_timeout_min_s          = 10
rpc_timeout_max_s          = 30
lookup_timeout_s           = 120
store_redundancy           = 8
refresh_interval_min       = 30
pow_bits                   = 24

[storage]
quota_gib                  = 20
replica_share              = 0.5           # max fraction of quota for offer-accepted content
max_offers_per_hour        = 20
cache_gc_days              = 7
replica_gc_days            = 30

[replication]
factor                     = 5
min                        = 3
publish_jitter_max_s       = 300
announce_delay_max_min     = 30
repair_backoff_max_min     = 60
seed_max_hours             = 24

[anonswap]
window_max                 = 6
max_inbound_sessions       = 32
max_outbound_sessions      = 8
session_max_s              = 600
idle_timeout_s             = 120
providers_per_retrieval    = 3

[tunnels]
dht                        = { inbound = 3, outbound = 3 }
provider                   = { inbound = 3, outbound = 2 }
client                     = { inbound = 2, outbound = 2 }
client_spares              = 2

[bandwidth]
download_kib_s             = 24
upload_kib_s               = 16
replication_kib_s          = 6
dht_kib_s                  = 2
coalesce_window_ms         = 50
coalesce_max_bytes         = 49152

[crypto]
argon2id_m_kib             = 65536
argon2id_t                 = 3
argon2id_p                 = 4
```

Protocol constants not listed here (chunk size, record sizes, epochs, KDF contexts) are **not configurable**: changing them breaks interoperability.

---

## Compliance Checklist

**Formats & crypto**

- [ ] All test vectors in `I2PFS-testvectors-v1.1.json` pass
- [ ] Every parser rejects reserved bits, trailing bytes and oversize objects; all parsers fuzzed
- [ ] ACI verified before any block is stored, forwarded or decrypted
- [ ] Ed25519 verification is strict; X25519 rejects non-contributory secrets
- [ ] Secrets zeroized after use; no secrets in logs, file names or DB keys

**Identity separation**

- [ ] Separate DHT, Provider, Client and Seed Destinations
- [ ] Content-specific DHT RPCs only from Client sessions, without certificates; routers reject certified ones
- [ ] New Client session per operation, taken from a pre-built pool; Client LeaseSets unpublished
- [ ] Provider and Seed sessions use encrypted LeaseSets; `b33` resolution verified at startup
- [ ] Per-(period, dht_key) PROVIDER signer keys

**Behaviour**

- [ ] Only root ACIs announced; next-epoch pre-announcement in the last 30 min
- [ ] Only PINNED and REPLICA content announced, never CACHED
- [ ] Pull-on-offer replication with random announcement delay; Seed lifecycle
- [ ] Timeout escalation, multi-provider fetch, resumable checkpoints
- [ ] Noise Rekey every 1,024 messages; sessions ≤ 600 s
- [ ] Token buckets, priority classes, congestion responses
