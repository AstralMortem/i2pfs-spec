# I2P Network Constraints

Every I2PFS design decision follows from how I2P actually behaves. Implementors **MUST** understand these parameters before building any subsystem. The most common failure in I2P protocol design is assuming clearnet conditions: short timeouts, bidirectional connections, cheap address lookups and burst bandwidth.

---

## Network Parameters

| Parameter | Typical | Worst case | Design implication |
|---|---|---|---|
| Round-trip time (end-to-end, 3+3 hops) | 500–800 ms | 2,000+ ms | All I/O is asynchronous. RPC timeouts adapt between 10 s and 30 s. |
| Tunnel lifetime | 10 min | 10 min (hard) | No protocol state may depend on one tunnel. Requests are idempotent; sessions are capped at 10 min. |
| Tunnel build time | 5–30 s | 60 s+ | Sessions and their tunnel pools are created ahead of need; tunnel builds never sit on an operation's critical path. |
| Tunnel message size | 1,024 B fixed | — | A 32 KiB block crosses a tunnel as roughly 34 tunnel messages. Loss of any one fragment delays the whole I2NP message. |
| Streaming packet (MTU) | ~1,730 B | — | Streams are byte streams: application frames may be larger than the MTU, and the streaming library splits them. |
| Datagram size | ≤ 10 KiB recommended | 31,744 B hard limit | DHT RPCs are capped at 10,240 B, because large datagrams fragment and are lost more often. |
| Usable bandwidth per tunnel pair | 8–32 KiB/s | 2 KiB/s | Conservative flow control, pipeline window ≤ 6 blocks, no burst assumptions. |
| Peer reachability at a random moment | 60–70 % | ~40 % | Replication factor 5; proactive replication rather than passive caching. |
| NetDB LeaseSet lookup | 5–20 s | 45 s | Destinations and LeaseSets are cached; the first message to a peer carries the sender's LeaseSet. |

---

## Unidirectional Tunnels

I2P tunnels carry traffic in **one direction only**. A logical exchange between two nodes uses four tunnels: the sender's outbound tunnel, the receiver's inbound tunnel, and, for the reply, the receiver's outbound tunnel and the sender's inbound tunnel.

```
 Node A                                                           Node B
 ┌──────┐   A.outbound    ┌─────────┐   B.inbound    ┌──────┐
 │      │ ──────────────► │ garlic  │ ─────────────► │      │
 │      │                 │ routing │                │      │
 │      │ ◄────────────── │         │ ◄───────────── │      │
 └──────┘   A.inbound     └─────────┘   B.outbound   └──────┘
```

So a request can arrive while its reply is lost on a different path. I2PFS handles this with three rules:

1. **Idempotent requests.** Repeating any request (`WANT`, `GET_PROVIDERS`, `ADD_PROVIDER`, `PUT_MP`) has the same effect as sending it once. Retransmission is always safe.
2. **No delivery inference.** A successful send never means the request was received. Only a valid reply counts as progress.
3. **Retry elsewhere, not harder.** A missing reply means "try another peer or provider". Repeated retries to the same peer after a timeout are limited to one.

---

## Garlic Routing and What the Application Controls

I2P bundles several encrypted *cloves* into one *garlic message*. The I2P router, not the application, decides how cloves are bundled. Through SAM, an application controls only:

- **How much it writes and when.** I2PFS coalesces frames bound for the same stream that become ready within `COALESCE_WINDOW_MS` (50 ms) into one Noise transport message, up to `COALESCE_MAX_BYTES` (48 KiB). For example, several `WANT`s go out as one message instead of several.
- **Which Destination it sends from.** This is the basis of the identity separation in [Node Identity & Anonymity](identity-anonymity.md).
- **Session options passed to I2CP**, such as tunnel quantities, LeaseSet type and whether to publish the LeaseSet.

With ECIES-X25519-AEAD-Ratchet destinations, the router automatically bundles the sender's LeaseSet with the first messages to a new peer. The peer can therefore reply without a NetDB lookup, which is why Client sessions can leave their LeaseSet unpublished.

---

## SAM Bridge Requirements

I2PFS talks to the router **only** through SAM v3.3 or later.

| SAM feature | Used for |
|---|---|
| `HELLO VERSION MIN=3.3` | Version negotiation |
| `SESSION CREATE STYLE=DATAGRAM` | DHT session (repliable, signed datagrams) |
| `SESSION CREATE STYLE=STREAM` | Provider and Seed sessions |
| `SESSION CREATE STYLE=PRIMARY` + `SESSION ADD` | Client session with STREAM and DATAGRAM subsessions sharing one transient Destination |
| `STREAM CONNECT` / `STREAM ACCEPT` | AnonSwap connections |
| `NAMING LOOKUP NAME=<b32 or b33>` | Resolving destinations, including blinded `b33` addresses |
| `DESTINATION=TRANSIENT` | Router-generated throwaway Destinations |
| `SIGNATURE_TYPE=7` | EdDSA-SHA512-Ed25519 destinations (required for LeaseSet blinding) |

I2CP options set by I2PFS:

| Option | Value | Session |
|---|---|---|
| `i2cp.leaseSetEncType` | `4` (ECIES-X25519) | all |
| `i2cp.leaseSetType` | `5` (encrypted LeaseSet) | Provider, Seed |
| `i2cp.dontPublishLeaseSet` | `true` | Client |
| `inbound.quantity` / `outbound.quantity` | see [Latency](latency.md#tunnel-pools) | all |
| `inbound.length` / `outbound.length` | `3` (MUST NOT be lower than 2) | all |
| `i2cp.reduceOnIdle` | `false` | DHT, Provider, spare Client sessions |

!!! warning "SAM bridge limits"
    - All streams of a session share one TCP connection to the bridge, and one control socket per session must stay open. A slow reader on any stream stalls the others, so I2PFS reads every socket continuously.
    - Creating a session takes 2–10 s, plus tunnel builds. Sessions are created before they are needed. See [Latency Optimization](latency.md#client-session-pool).
    - The bridge MUST support `b33` lookups. Implementations MUST check this at startup by resolving their own Provider `b33` address, and refuse to run without it.

---

## How the Constraints Drive the Design

| Constraint | Protocol consequence |
|---|---|
| 0.5–2 s RTT | Adaptive 10–30 s RPC timeouts; α starts at 1; pipelined fetches; 0-RTT `WANT` inside the Noise handshake |
| 10-min tunnel lifetime | Sessions ≤ 600 s; stateless idempotent requests; resumable downloads |
| 8–32 KiB/s | 32 KiB chunks; window 2–6; one root lookup per file (leaves come from the root's providers) |
| 60–70 % reachability | R = 5, repair below 3 |
| Slow NetDB | Full Destinations carried in DHT `NodeList`s; LeaseSet bundling on first contact |
| Datagram fragmentation | DHT messages ≤ 10 KiB; ≤ 16–20 node entries per reply |
| No clearnet, no central servers | Discovery only through the DHT; bootstrap from a user-supplied list of DHT destinations |
