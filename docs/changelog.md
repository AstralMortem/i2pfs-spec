# Revision History

## v1.1 — December 2026

v1.1 is a corrective revision of the v1.0 draft (March 2026). Several v1.0 constructions could not be implemented as written, and others undermined the anonymity goals they were meant to serve. v1.1 fixes them, simplifies the protocol where that was possible without loss, and replaces all pseudocode with Rust. Every normative snippet is compiled and tested.

v1.0 and v1.1 do **not** interoperate. Since v1.0 was never deployed, the major version stays at 1.

### Errors that made v1.0 unimplementable

| # | v1.0 | Problem | v1.1 |
|---|---|---|---|
| 1 | ACI = 38 bytes | Its fields sum to 1 + 2 + 1 + 32 = **36** | ACI is 36 bytes everywhere |
| 2 | Chunk AAD = `root_aci ‖ i`; root ACI = hash of leaf ACIs | Circular: each needs the other first | Per-index chunk keys; no AAD; ACIs computed bottom-up |
| 3 | Root ACI defined two ways (hash of payload vs. commitment with `blind_factor`) | Providers could not verify roots without the ReadCap; recipient header uncovered | ACI = BLAKE3 of the full serialized block, for every codec |
| 4 | ReadCap tag `"I2PFSReadCap1"` in a 12-byte field | The string is 13 bytes | ReadCap = version ‖ suite ‖ reserved ‖ key (36 B) |
| 5 | PROVIDER record "142 bytes" with a 32-byte Ed25519 signature | Ed25519 signatures are 64 bytes; no public key to verify with | 238-byte record with `signer_pub` and a 64-byte signature |
| 6 | Provider token = truncated hash of the provider key | The provider cannot be recovered from a hash; "NetDB address = hash of token" does not exist in I2P | Encrypted **locator** carrying the provider's b33 key and Noise static key |
| 7 | IK handshake with no way to learn the responder's static key | IK requires it in advance | Static key delivered in the locator |
| 8 | MP_VALUE layout "183 bytes" ending in an unresolved "Wait:" note | Fields did not fit; text contradicted itself | 218-byte record, fully specified |
| 9 | Single chunk table in the root | A 1 GiB file needs a 1.2 MB root, beyond any frame | Bounded-fanout index blocks (768 links, depth ≤ 2) |
| 10 | Window formula `(32768·8)/(kbps·1000)` used as ms | Gives seconds in kilobits | Bytes per second throughout; `ceil(srtt/transfer)+1` |
| 11 | `PUBLICATION_TIMEOUT` 300 s for any size | 1 GiB at 16 KiB/s takes ~18 h | Stall-based timeouts; seed lifetime cap |
| 12 | "Type 3 encrypted LeaseSet"; `BLINDING GENERATE`, `SESSION SET DESTINATION=TRANSIENT` | No such LeaseSet type or SAM commands | Encrypted LeaseSet type 5 via `i2cp.leaseSetType=5`; real SAM v3.3 commands |
| 13 | Lease Set "rotation every 5 minutes" | Not an application-controllable parameter | Removed; unpublished LeaseSets for Clients instead |
| 14 | Application-level garlic clove bundling across sessions | The router, not the app, bundles cloves; frames for different Destinations cannot share a message | Frame coalescing per stream |
| 15 | MP epoch "48 h" but repair at "6-hour epoch boundary"; "during the 48-hour epoch change" | Epoch definitions conflicted | Two named epochs: `content_epoch` (6 h), `long_epoch` (48 h) |

### Security and anonymity fixes

| # | v1.0 | Problem | v1.1 |
|---|---|---|---|
| 16 | Content lookups sent from the DHT session | Linked the node's routing identity to every content it fetched or published | All content-specific RPCs come from Client sessions; routers reject certified ones |
| 17 | One DHT signing key on all PROVIDER records | Any observer could group every record of a provider | Per-(period, dht_key) signer keys |
| 18 | PSK derived from the public `dht_key` | Every DHT observer could pass the "capability check" | PSK derived from the ACI |
| 19 | Initiator static key in the AnonSwap handshake | Either links retrievals or authenticates nothing | `Noise_NKpsk0`: anonymous initiator |
| 20 | "Symmetric ratchet" sending the new key inside the channel | An attacker holding the keys reads the ratchet frame; no recovery at all | Noise `Rekey()` + 10-minute sessions; claim corrected |
| 21 | MP binding proof checkable only with the master key | Any node could overwrite a channel's DHT record | Ed25519 key blinding; routers verify ownership |
| 22 | MP root ACI stored in clear | Routers learned every channel's current target | Target encrypted under a key derived from the channel address |
| 23 | Publisher pushed to replicas from its own identity | Publisher = first provider; push allowed unsolicited storage | Pull-on-offer from a single-use Seed session |
| 24 | "PoW at the I2P NetDB level" for Destinations | Does not exist; DHT IDs were free and freely placeable | PoW-bound DHT IDs with certificates |
| 25 | Eclipse defence via "address prefix" and "router family from destination hash" | Destination hashes are random and reveal no router | Verified admission, LRU preference, store redundancy, key rotation |
| 26 | Checkpoint files named `{aci_hex}.chk`; blocks keyed by ACI | A seized disk revealed exactly which content the node held | Keyed-hash database keys; values encrypted |
| 27 | Cached (fetched) content announced | Every download became a public signal | Only PINNED and REPLICA content is announced |
| 28 | Lookups for every leaf ACI | ~10⁷ DHT stores/day for one large file; leaked file size to the DHT | Only roots are announced and looked up |

### Simplifications

- HKDF-SHA256 replaced by BLAKE3 `derive_key` everywhere; one KDF table.
- AnonSwap frame header reduced from 29 to 3 bytes (session ID and sequence were redundant inside Noise).
- `HAVE_BLOCK`, `ACK`, `RESUME_REQ/ACK` and `RATCHET` frames removed. In a pull protocol, resumption needs no protocol support.
- Unauthenticated generic `VALUE` record removed (type `0x02` reserved).
- `blind_factor` removed from the ReadCap (it protected nothing that the random content key doesn't).
- Leaf blocks have no header; inline content extended to any single-chunk file and delivered inside the handshake (1 RTT).
- Per-chunk random nonces replaced by per-chunk keys with fixed nonces.
- One status-code registry for DHT results, `DONT_HAVE` and `CLOSE`.
- Tunnel rebuild timing delegated to the I2P router, which already does it; I2PFS sets only pool sizes.
- `DIRECT`/`INDIRECT` pin types replaced by whole-DAG retention classes.

## v1.0 — March 2026

Initial draft.
