# Node Identity & Anonymity

---

## Identity Layers

I2PFS separates identity into three layers. An external observer must not be able to derive or link any layer from another.

```
Layer 1 — I2P transport identities (Destinations)
  ├── DHT Destination        published LS2, rotates every long_epoch (48 h)
  ├── Provider Destination   encrypted LS, rotates every provider period (24 h)
  ├── Client Destinations    unpublished LS, one per operation
  └── Seed Destinations      encrypted LS, one per publication
  Used only by the I2P router for routing. Never written inside I2PFS payloads,
  except in DHT NodeLists (DHT Destinations only) and in encrypted locators/offers.

Layer 2 — DHT routing identity
  ├── dht_pub / DHT_ID       derived from node_secret and long_epoch, bound by PoW
  └── certificate binds DHT_ID to the DHT Destination only
  Used only for routing-table membership.

Layer 3 — Content identities
  ├── content_root_key       random per publication
  ├── PROVIDER signer keys   one per (provider period, content, epoch)
  ├── MP channel keys        per channel; blinded per long_epoch
  └── Recipient keys         per user; never appear on the wire
```

**Invariant:** compromising or observing one layer gives no information about the others.

---

## Key Hierarchy

A node has one long-term secret, the 32-byte `node_secret`. It is stored only in `node.key`, sealed with Argon2id(passphrase), and **never appears on the wire in any form**. Every node-level key is derived from it with a one-way KDF and a distinct context, so learning a derived key reveals neither `node_secret` nor any sibling key.

```
node_secret  (32 bytes, CSPRNG at first start, sealed in node.key)
│
├── storage_key                 KDF("I2PFS v1 storage key", node_secret)
│     └── per-block keys        KDF("I2PFS v1 storage block", storage_key ‖ aci)
│
├── dht signing key [E]         KDF("I2PFS v1 dht signing key", node_secret ‖ long_epoch E)
│     └── DHT_ID [E]            PoW-bound, see below
│
└── provider period P = floor(content_epoch / 4)
      ├── provider_secret [P]   KDF("I2PFS v1 provider secret", node_secret ‖ P)
      │     └── record signer   KDF("I2PFS v1 provider record key", provider_secret ‖ dht_key)
      └── noise static [P]      KDF("I2PFS v1 provider noise static", node_secret ‖ P)

Independent of node_secret (random, held by the user):
  content_root_key   per publication, travels only inside ReadCaps
  recipient keys     X25519, the user's "inbox" for wrapped ReadCaps
  MP channel keys    Ed25519, one per mutable pointer channel
```

Deriving per-period keys deterministically means a restarted node re-creates the same provider keys for the current period without storing them. Only the Provider *Destination* is persisted, because SAM-generated Destination private keys cannot be derived.

!!! danger "Why the per-record signer key"
    A single node-wide signing key on PROVIDER records would let any DHT observer group every record a provider has ever published. I2PFS therefore uses a fresh Ed25519 key for each `(provider period, dht_key)` pair. Records from the same provider are unlinkable unless the observer already knows every ACI involved.

---

## DHT Identity

DHT identities are generated **independently** of every I2P Destination and must cost real work, so that an attacker cannot cheaply place nodes next to a chosen key.

```rust
/// One attempt: returns (DHT_ID, leading zero bits of the PoW half).
pub fn dht_id_attempt(dht_pub: &[u8; 32], epoch: u32, nonce: u64) -> ([u8; 32], u32) {
    let h = kdf64("I2PFS v1 dht id", &[dht_pub, &epoch.to_le_bytes(), &nonce.to_le_bytes()]);
    let id: [u8; 32] = h[..32].try_into().unwrap();
    let work = u128::from_be_bytes(h[32..48].try_into().unwrap()).leading_zeros();
    (id, work)
}

pub fn mine_dht_id(dht_pub: &[u8; 32], epoch: u32, bits: u32) -> ([u8; 32], u64) {
    (0u64..)
        .find_map(|n| {
            let (id, work) = dht_id_attempt(dht_pub, epoch, n);
            (work >= bits).then_some((id, n))
        })
        .unwrap()
}
```

The ID and the proof come from the same hash, so steering the ID into a target region of the keyspace multiplies the PoW cost. At `DHT_POW_BITS = 24`, an honest node spends about 2²⁴ BLAKE3 calls (≈ 2 s on one core) every 48 h. An attacker who wants one Sybil among the 20 closest nodes to a key in a 10,000-node network needs about 500 × 2²⁴ ≈ 2³³ hashes **per Sybil per epoch**. Content DHT keys also rotate every 6 h. Because the PoW alone is weak against a well-funded attacker, the DHT adds routing-table rules on top (see [Eclipse resistance](dht.md#sybil-and-eclipse-resistance)).

The identity certificate (108 bytes, defined in [Types](types-constants.md#dht-identity-certificate-108-bytes)) binds `dht_pub` and `DHT_ID` to the SHA-256 hash of the sender's DHT Destination. A peer therefore cannot replay another node's certificate from its own Destination.

**Rotation.** At a `long_epoch` boundary the node creates a new DHT session (new Destination) and a new certificate, and joins the network with its new ID. The old session keeps answering for `DHT_ID_OVERLAP_MIN` (60 min) and is then closed. The node migrates the records it stores to the new ID's neighbourhood by republishing them under normal rules.

---

## LeaseSet Policy

The LeaseSets that a node's sessions publish to the I2P NetDB are visible to floodfill routers. I2PFS limits what they expose:

| Session | LeaseSet | Why |
|---|---|---|
| DHT | Published, standard LS2 | Other routers must reach it from the Destination in a `NodeList`. The Destination is public by design and carries no content information. |
| Provider | **Encrypted LeaseSet (type 5)** | The LeaseSet is stored under a blinded key that changes daily. Only a party that knows the Destination's signing public key (the `b33` address) can find and decrypt it. That key travels only inside locators, which only ACI holders can open. Floodfills cannot enumerate providers. |
| Seed | Encrypted LeaseSet (type 5) | Same as Provider. The `b33` information is sent only inside `REPLICATE_OFFER`. |
| Client | **Not published** (`i2cp.dontPublishLeaseSet=true`) | Peers learn the LeaseSet from the garlic clove bundled with the first message. The Destination never appears in the NetDB. |

Destinations MUST use signature type 7 (EdDSA-SHA512-Ed25519), which I2P blinds to type 11 (RedDSA) for encrypted LeaseSets, and encryption type 4 (ECIES-X25519-AEAD-Ratchet).

---

## Threat Mitigation Summary

| Attack | Mitigation | Residual risk |
|---|---|---|
| Linking DHT identity to content | Content-specific RPCs only from Client sessions; DHT routers reject certified content RPCs | A router that stores a record learns that *someone* is interested in that DHT key |
| Linking records from the same provider | Per-record signer keys; locators encrypted under ACI-derived keys | An adversary that already knows a set of ACIs can decrypt their locators and see which share a provider Destination |
| Provider enumeration via NetDB | Encrypted LeaseSets; `b33` only inside locators | Floodfills observe that encrypted LeaseSets exist |
| Consumer tracking across retrievals | New Client Destination per operation; unpublished LeaseSet | Within one retrieval, a provider sees one anonymous Client |
| Publisher identification via seeding | Single-use Seed Destination; publisher's own Provider joins only after ≥ 1 content epoch | Timing correlation by a global passive adversary |
| Publisher identification via insert timing | 0–300 s jitter before offers; pre-built sessions | Statistical correlation across many publications |
| Sybil placement near a key | PoW-bound IDs; 6 h key rotation; routing-table admission rules | Well-resourced attacker controlling > 10 % of nodes degrades lookups |
| Eclipse of a victim's routing table | Long-lived peers preferred; certified admission only via direct `PING`; bucket refresh | Sustained attack from many Sybils over several epochs |
