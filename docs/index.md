# I2PFS — Anonymous Distributed File System

**Technical Specification v1.1 · December 2026**

---

!!! abstract "Status"
    This document is the normative specification of the I2PFS protocol, version 1.1. It is intended for implementors, security reviewers and contributors. Version 1.1 replaces the v1.0 draft (March 2026); every change and the reason for it is listed in the [Revision History](changelog.md).

    **Network target:** I2P (Invisible Internet Project), accessed exclusively through SAM v3.3  
    **Design principle:** anonymity and I2P's operating envelope are invariants, not tuning parameters.

---

## Abstract

**I2PFS** is a decentralized, content-addressed file system that runs exclusively inside the I2P anonymous overlay network. Files are split into 32 KiB chunks, each encrypted with its own key before it leaves the publishing node, and arranged into a Merkle DAG whose blocks are addressed by the hash of their ciphertext. A node that stores or serves a block never needs, and never learns, the key that decrypts it.

Content is located through I2PFS-DHT, a Kademlia variant re-tuned for 0.5–2 s round trips, and transferred with AnonSwap, a pull-based block exchange protocol running Noise_NKpsk0 over I2P streaming connections. Every node runs separate I2P Destinations for routing, serving and fetching, so its routing identity, the content it serves and the content it downloads cannot be linked through the protocol.

Every design decision is checked against I2P's real behaviour: 500–2,000 ms round trips, tunnels that are rebuilt every 10 minutes, 8–32 KiB/s of usable bandwidth per tunnel pair, and slow NetDB lookups. It is also checked against one rule: no protocol message may reveal who published or who retrieves a piece of content, including to other I2PFS nodes.

---

## Core Guarantees

| Guarantee | What it means | Mechanism |
|---|---|---|
| **Publisher and consumer anonymity** | No observer and no I2PFS node can tie a publication or retrieval to a node's routing or serving identity | Four separated I2P identities; transient Client and Seed Destinations; encrypted locators |
| **Capability-based access** | Locating content needs the ACI; reading it needs the ReadCap | ACI = hash of ciphertext; ReadCap holds the content key |
| **Opaque storage** | Providers and DHT nodes store only ciphertext and cannot tell which content a DHT key refers to | Per-chunk encryption; DHT keys are one-way functions of the ACI |
| **Self-certifying data** | Every block is checked against its ACI before it is accepted, stored or forwarded | BLAKE3 over the full serialized block |
| **Decentralization** | No servers, directories, bootstrap hosts or trust anchors | DHT-only discovery inside I2P |
| **Fault tolerance** | Content survives churn when ≥ 1 of 5 replicas is reachable | Pull-on-offer replication with repair |
| **High-latency operation** | All operations complete under 2 s RTT and 10-minute tunnel lifetimes | Idempotent requests, pipelining, timeout escalation, resumable downloads |
| **Transport forward secrecy** | Recorded AnonSwap traffic stays confidential if long-term keys later leak | Ephemeral Noise DH; Noise `Rekey()` every 1,024 messages; sessions ≤ 10 min |

!!! note "What forward secrecy does *not* cover"
    Content keys are not forward-secret: anyone who obtains a ReadCap at any time can decrypt that content, as long as its ciphertext is still available. Revoking access means publishing a new version under a new ReadCap.

---

## Non-Goals

- Real-time or interactive media streaming.
- Sub-10-second retrieval. Expect 35–120 s for a cold fetch of a 1 MiB file.
- Access from the clearnet, or through outproxies.
- Wire compatibility with IPFS or BitTorrent.
- Payment, credit or reputation systems; participation is voluntary.
- Hiding the *size* of content from the providers that store it (sizes are padded to chunk granularity only).

---

## Protocol Stack

```
┌───────────────────────────────────────────────────────────────────────┐
│ L6  Content API                                                       │
│     put(data, recipients) → (root ACI, ReadCap)                       │
│     get(ACI, ReadCap | recipient key) → data                          │
│     pin / unpin / publish_pointer / resolve_pointer                   │
├───────────────────────────────────────────────────────────────────────┤
│ L5  Content Model                                                     │
│     32 KiB chunking · Merkle DAG (root / index / leaf)                │
│     per-chunk ChaCha20-Poly1305 · ReadCap · recipient wrapping        │
├───────────────────────────────────────────────────────────────────────┤
│ L4  Mutable Pointers                                                  │
│     epoch-blinded Ed25519 channel keys · encrypted pointer values     │
├──────────────────────────────────┬────────────────────────────────────┤
│ L3a AnonSwap (block exchange)    │ L3b I2PFS-DHT (content routing)    │
│     Noise_NKpsk0 over streams    │     Kademlia k=20 over datagrams   │
│     pull-only, pipelined         │     PROVIDER + MP_VALUE records    │
├──────────────────────────────────┴────────────────────────────────────┤
│ L2  SAM v3.3 sessions                                                 │
│     DHT (datagram) · Provider (stream) · Client (primary) · Seed      │
├───────────────────────────────────────────────────────────────────────┤
│ L1  I2P router — garlic routing, tunnels, NetDB  [out of scope]       │
└───────────────────────────────────────────────────────────────────────┘
```

---

## How to Read This Specification

Read these first:

1. [I2P Network Constraints](network-constraints.md): the operating envelope behind every parameter.
2. [System Architecture](architecture.md): the node model and the four SAM sessions.
3. [ACI & Capability Model](aci-capability.md): the two-object access model.
4. [Publish & Retrieve Flows](flows.md): end-to-end walk-throughs.

Implementors additionally need:

- [Cryptographic Foundations](cryptography.md) and [End-to-End Encryption](encryption.md) for the crypto layer.
- [Distributed Hash Table](dht.md) and [AnonSwap Protocol](anonswap.md) for the network protocols.
- [Types, Constants & Wire Formats](types-constants.md), the single normative source for every byte layout, constant and code.
- [Implementation Guide](implementation.md) for Rust reference code and the compliance checklist.

Code in this specification is Rust. Snippets that define a computation (key derivation, encodings, record layouts) are **normative**: an implementation must produce identical bytes. Snippets that show orchestration (task layout, retry loops) are **illustrative**.

---

## Reference Implementation

```
I2P eepSite:    http://i2pfs.i2p/
I2P Git:        http://git.idk.i2p/i2pfs/i2pfs-core.git
```

Written in Rust and licensed under MIT. Core dependencies: `tokio`, `snow` (Noise), `blake3`, `chacha20poly1305`, `x25519-dalek`, `ed25519-dalek`, `curve25519-dalek`, `argon2`, `rocksdb`, `zeroize`.
