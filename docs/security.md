# Security Threat Model

---

## Assets

| Asset | Protected property |
|---|---|
| Content plaintext | Confidentiality, integrity |
| Who published a given content | Anonymity |
| Who retrieved a given content | Anonymity |
| Which content a given node serves | Unlinkability to the node's other identities |
| Mutable Pointer targets and history | Confidentiality against non-subscribers; rollback resistance |
| Node long-term secret | Confidentiality, including against seizure of a powered-off device |

---

## Adversary Model

| Adversary | Capabilities | Limits |
|---|---|---|
| **Global passive adversary (GPA)** | Observes timing and volume of all I2P traffic between routers | Cannot break I2P garlic encryption or the primitives used here |
| **Active network adversary** | Delays, drops, replays or injects I2P messages; runs I2P routers, including floodfills | Same cryptographic limits |
| **Sybil adversary** | Operates up to ~10 % of DHT nodes; pays the PoW cost per identity | Cannot forge certificates or records of other nodes |
| **Malicious DHT router** | Drops, withholds or returns stale records; logs requests | Cannot open locators or MP values without the ACI / channel address |
| **Malicious provider** | Serves wrong data, withholds data, logs sessions, times responses | Cannot forge blocks for an ACI; sees no consumer identity |
| **Malicious consumer** | Knows ACIs; probes providers; tries to identify publishers | Cannot learn anything beyond what any ACI holder learns |
| **Colluding coalition** | Any combination of the above, up to ~20 % of the network | |

## Out of Scope

- Compromise of the user's own machine (OS, hardware, the I2P router itself).
- Long-term intersection attacks: a GPA that correlates a user's online periods with content availability over weeks or months.
- Forensic analysis of a **running** node's memory. Keys are zeroized after use and the data at rest is encrypted, but a live system cannot be fully protected.
- Quantum adversaries (see the [post-quantum migration path](cryptography.md#post-quantum-migration-path)).
- Content-level metadata inside files (EXIF, document authors). Users must strip it themselves.

---

## Content Integrity

| Attack | Mitigation | Residual risk |
|---|---|---|
| Provider serves a different block | Every block is checked against `BLAKE3(block) == aci.content_hash` before use | None |
| Swap or splice leaves | Per-index chunk keys from a per-publication root key; AEAD fails | None |
| Tamper with the root (recipients, links, size) | The root ACI covers all root bytes | None |
| Truncate or extend content | `chunk_count` and `total_size` in the root; consumer checks the leaf count and the final length | None |
| Malicious publisher wraps the wrong ReadCap | AEAD fails on the first chunk → `DECRYPTION_FAILED` | The content is unusable; attributable only to the root's publisher |
| Fake PROVIDER records | Without the ACI: locator AEAD fails and the record is dropped. With the ACI: the fake provider can only fail to serve | DoS if attackers occupy most of the 8 closest DHT positions for an epoch |
| MP overwrite by a non-owner | `dht_key` bound to the blinded key that must sign the record | None |
| MP rollback (replay of an old record) | Routers keep the highest `seq`; subscribers never accept a lower `seq` than one already seen | A partitioned router may serve an old record to a new subscriber; lookups require agreement from 2 routers |
| Decompression or parser bombs | No compression; fixed formats; hard size limits checked before parsing | None |

---

## Publisher Anonymity

| Attack | Mitigation | Residual risk |
|---|---|---|
| Find the first provider of new content | Seeding runs from a single-use Seed Destination that is never announced; the publisher's Provider does not serve the content for ≥ 1 epoch | A malicious replica learns the Seed Destination, which is single-use |
| Correlate "user saved" with "offers sent" | 0–300 s jitter; offers from a pre-built Client session | A GPA watching both ends over many publications |
| Correlate offers with first announcement | Replicas wait 0–30 min before announcing | Same |
| Link a publisher's DHT identity to publications | Offers and announcements are sent only from Client sessions; routers reject certified content RPCs | None at the protocol level |
| Fingerprint by candidate choice | ±15 % scoring jitter; one candidate per bucket at most | A long-term observer of many publications from one node may infer its routing table |
| Plaintext preimage (guess the file, compute its ACI) | Fresh `content_root_key` per publication makes ACIs unpredictable | None |

## Consumer Anonymity

| Attack | Mitigation | Residual risk |
|---|---|---|
| Provider links two retrievals | New Client Destination per operation; no static Noise key; no session IDs carried across sessions | Fetch-pattern fingerprinting (same file, same time of day) |
| DHT router links a lookup to a node | Lookups from Client sessions without certificates; no routing-table insertion | A router learns that an anonymous party looked up a `dht_key` |
| NetDB reveals Client Destinations | Client LeaseSets are never published | None |
| Timing link between lookup and fetch | 0–2 s jitter; fetch spread across up to 3 providers | Reduced, not eliminated, against a GPA |
| Provider probing ("does node X hold Y?") | PSK from the ACI; the provider answers only for roots it announces; unknown keys get silence | An ACI holder can confirm that an announced provider holds that content, which is the purpose of announcing |
| Cross-content probing in one session | Sessions are restricted to the DAG named in HELLO | None |

## Provider and Node Unlinkability

| Attack | Mitigation | Residual risk |
|---|---|---|
| Group all records from one provider | Per-(period, content) signer keys; encrypted locators | An adversary that already knows many ACIs can group them by provider within one 24 h period |
| Link Provider and DHT identities | Different Destinations; replicas fetch through Client sessions; offers accepted by the DHT identity never name the Provider Destination | Timing: an offer accepted at the DHT Destination and an announcement 0–30 min later. Mitigated by the random delay; a publisher who sends offers can try this |
| Enumerate providers through floodfills | Encrypted LeaseSets | None |

---

## Denial of Service

| Attack | Mitigation |
|---|---|
| Handshake flood against a provider | Silent close on unknown `dht_key` (a table lookup, no crypto); only peers with the ACI reach the DH; max 32 sessions |
| WANT flood | Max 8 outstanding per session; `BUSY` beyond that; upload quota |
| DHT record flood | Max 32 records per key, oldest evicted first; 16 `ADD_PROVIDER` per minute per Destination; records must have current timestamps |
| Offer flood | ≤ 20 accepted offers per hour; quota share for offer-accepted content; offers need only a single reply |
| Storage exhaustion by replicas | Pull-only: a node fetches only what it accepted, within quota |
| Sybil eclipse of a key | PoW IDs, 6 h key rotation, 8-way storage, verified routing admission |

---

## Cryptographic Agility and Upgrades

Every wire object begins with a version byte, and blocks and ReadCaps also carry a `suite` byte.

1. **Proposal.** New suites and record versions are specified and published with test vectors. They need at least 6 months of public review before activation.
2. **Dual support.** A minor version that adds suite `0x02` MUST still read and serve suite `0x01` objects. Publishers choose the suite. Providers store and serve blocks regardless of suite, because the ACI hash algorithm is independent of the content suite.
3. **Deprecation.** Support for an old suite may be dropped by a major version, after at least 12 months, and only when less than 5 % of observed PROVIDER records still use it.

Nodes MUST support every minor version within their major version. Different major versions do not interoperate; they MUST use different Noise prologues (`"I2PFS-AnonSwap-v2"`) and different KDF contexts (`"I2PFS v2 …"`), so cross-version confusion fails closed.

---

## Security Audit Requirements

Before production deployment, an implementation MUST undergo:

**Cryptographic review**

- Noise `NKpsk0` integration: prologue binding of HELLO, PSK derivation, Rekey synchronization.
- Per-index chunk keys with fixed nonces: uniqueness argument, ReadCap single-use enforcement.
- ReadCap wrapping (ECIES construction, small-order checks).
- Ed25519 key blinding: scalar handling, nonce-prefix derivation, strict verification.
- Constant-time behaviour of all secret-dependent code.

**Protocol review**

- The separation rules: which session sends which message, and routers rejecting certified content RPCs.
- Unlinkability of PROVIDER records and MP records across epochs.
- Seed lifecycle and the timing of replica announcements.

**Implementation review**

- Fuzzing of every parser: I2DG, I2IX, records, DHT messages, HELLO, frames, links, `node.key`.
- Memory safety and zeroization of secrets (`node_secret`, ReadCaps, Noise states, period keys).
- CSPRNG use; no secrets in logs, file names or database keys.

---

## Mandatory Test Vectors

Implementations MUST reproduce, byte for byte, the vectors in `I2PFS-testvectors-v1.1.json` (published on the I2P eepSite) for:

1. `kdf` / `kdf64` for every context in the [KDF table](types-constants.md#kdf-contexts).
2. ACI of a given block (RAW, ROOT, INDEX).
3. `seal_chunk` for given `content_root_key`, index and plaintext, including the empty chunk.
4. `wrap_readcap` with a fixed ephemeral key, and its unwrap; rejection of a small-order `ek_pub`.
5. `build_dag` for sizes 0, 1, 32,768, 32,769, and 768 × 32,768 + 1 bytes (first depth-1 case), with a fixed ReadCap and no recipients.
6. `dht_key`, locator sealing with a fixed nonce, PROVIDER record signing with a fixed seed.
7. DHT ID derivation and PoW check for a given `dht_pub`, epoch and nonce.
8. MP key blinding (`A_E`, `a_E`, `prefix_E`), a full MP_VALUE record with a fixed nonce, and its verification.
9. Noise `NKpsk0` handshake with fixed ephemeral keys, a HELLO, a PSK and a 0-RTT payload; then transport messages across a Rekey boundary.
10. Frame encoding and decoding, including every malformed case listed in [Types](types-constants.md#frame-registry).
11. Checkpoint resume: given a bitmap, the exact set of chunk indices that must be requested.
