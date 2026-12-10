# AnonSwap Block Exchange Protocol

---

## Overview

AnonSwap moves blocks from a provider to a consumer over one I2P streaming connection. Four principles shape it:

1. **Pull only.** A provider never sends a block nobody asked for. The consumer controls pacing, so flow control needs no ACKs, and a node cannot be flooded with unsolicited data.
2. **Fixed, minimal framing.** Every frame is `type ‖ length ‖ payload`, with fixed-size fields inside. No CBOR, JSON or schema-implicit encodings, so there is little parser attack surface.
3. **No peer memory.** A provider keeps no state about a consumer beyond the live session: no credit, no history, no want-lists.
4. **Short sessions.** One session serves one root ACI for at most 600 s, the lifetime of one tunnel generation, and then closes.

The same protocol serves consumers, new replicas fetching from a seed, and repair transfers between providers.

---

## Connection Setup

The consumer opens a stream from its **Client** session to the provider's Destination. It resolves that Destination from the `b33` address built from the locator's `signing_pub`, caching the result for the epoch. It then sends:

```
Consumer → Provider:  HELLO[40] ‖ u16 len ‖ Noise message 1
Provider → Consumer:  u16 len ‖ Noise message 2
Both directions:      (u16 len ‖ Noise transport message)*
```

### HELLO

```
"I2AS" │ version 0x01 │ reserved[3] │ dht_key[32]
```

The HELLO tells the provider which content the session is for, without naming the ACI. The provider keeps a table `dht_key → root ACI` for every root it serves, covering the previous, current and next content epochs. If the `dht_key` is unknown, the provider **closes the stream without replying**. An unknown key and a failed handshake look identical, so a prober learns nothing.

HELLO is sent in clear *within* the stream, which is itself end-to-end encrypted by I2P to the provider's Destination. Only the provider sees it, and it is bound into the Noise prologue, so tampering with it breaks the handshake.

---

## Handshake — Noise_NKpsk0

```
Protocol:  Noise_NKpsk0_25519_ChaChaPoly_BLAKE2s
Prologue:  "I2PFS-AnonSwap-v1" ‖ HELLO
PSK:       KDF("I2PFS v1 anonswap psk", root_aci ‖ u32 content_epoch)

  NKpsk0:
    <- s                    (responder static known from the locator)
    ...
    -> psk, e, es           message 1: 48 bytes + encrypted payload
    <- e, ee                message 2: 48 bytes + encrypted payload
```

| Property | How it is achieved |
|---|---|
| **Consumer anonymity** | The initiator has no static key; it sends only a fresh ephemeral key. Two sessions from the same consumer share nothing. |
| **Provider authentication** | Only the holder of the Noise static key from the locator can complete `es`. |
| **Access check** | The PSK is derived from the root ACI. A peer that knows only `dht_key` (for example a DHT router) cannot produce a valid message 1, and the provider rejects it before doing any further work. |
| **Forward secrecy** | `ee` mixes fresh ephemeral keys on both sides. Transport keys do not depend on long-term secrets alone. |
| **1 RTT** | Application data travels in both handshake messages (see below). |

The provider derives the PSK for the epoch that matches the `dht_key` in HELLO, which may be the previous, current or next epoch.

!!! note "Why not IKpsk2 (v1.0 draft)"
    `IK` requires the initiator to have a static key and send it encrypted in message 1. For an anonymous consumer that key is either long-lived, which makes every retrieval linkable, or freshly generated, which means it authenticates nothing and costs 48 extra bytes. The v1.0 draft also put `psk` in message 1, which is the `psk0`/`psk1` position, not `psk2`. And it derived the PSK from the public `dht_key`, so any DHT observer could pass the check. `NKpsk0` keyed by the ACI fixes all three.

```rust
pub const NOISE_PARAMS: &str = "Noise_NKpsk0_25519_ChaChaPoly_BLAKE2s";

pub fn hello(dht_key: &[u8; 32]) -> [u8; 40] {
    let mut h = [0u8; 40];
    h[..4].copy_from_slice(b"I2AS");
    h[4] = 0x01;
    h[8..].copy_from_slice(dht_key);
    h
}

pub fn initiator(aci: &Aci, epoch: u32, provider_static: &[u8; 32])
    -> Result<([u8; 40], snow::HandshakeState), snow::Error>
{
    let h = hello(&dht_key(aci, epoch));
    let prologue = [b"I2PFS-AnonSwap-v1".as_slice(), &h].concat();
    let psk = session_psk(aci, epoch);
    let hs = snow::Builder::new(NOISE_PARAMS.parse()?)
        .remote_public_key(provider_static)
        .psk(0, &psk)
        .prologue(&prologue)
        .build_initiator()?;
    Ok((h, hs))
}

pub fn responder(hello: &[u8; 40], aci: &Aci, epoch: u32, static_priv: &[u8; 32])
    -> Result<snow::HandshakeState, snow::Error>
{
    let prologue = [b"I2PFS-AnonSwap-v1".as_slice(), hello].concat();
    let psk = session_psk(aci, epoch);
    snow::Builder::new(NOISE_PARAMS.parse()?)
        .local_private_key(static_priv)
        .psk(0, &psk)
        .prologue(&prologue)
        .build_responder()
}
```

### 0-RTT requests

Message 1 carries an encrypted payload, and the consumer SHOULD put its first `WANT` frame in it: usually the root ACI, or the first window of leaves when resuming. Message 2 carries the provider's reply. The root block (≤ 40,960 bytes) fits inside message 2, so **an inline file arrives in a single round trip** after the stream opens.

The message-1 payload is protected by `es` and the PSK but not by `ee`. If the provider's static key were later compromised *and* the attacker knew the ACI, it could read which blocks were requested in message 1. Because the requested blocks are public ciphertext identified by public ACIs, this is accepted.

---

## Transport

After the handshake, each direction carries `u16 length ‖ Noise transport message`, with a 65,535-byte maximum. Each decrypted message holds one or more frames:

```
type (1) │ length u16 (2) │ payload (length)
```

| Type | Frame | Direction | Payload |
|---|---|---|---|
| `0x01` | `WANT` | C → P | 1–16 ACIs (36 B each) |
| `0x02` | `BLOCK` | P → C | `aci[36] ‖ block` |
| `0x03` | `DONT_HAVE` | P → C | `aci[36] ‖ status` |
| `0x04` | `CANCEL` | C → P | `aci[36]` |
| `0x05` | `PADDING` | either | ignored bytes |
| `0x0F` | `CLOSE` | either | `status` |

Receiving a reserved frame type, a malformed frame, or a `BLOCK` that was not requested is a `PROTOCOL_ERROR`: the receiver sends `CLOSE(0x01)` and drops the session.

```rust
#[derive(Debug, PartialEq)]
pub enum Frame<'a> {
    Want(Vec<Aci>),
    Block { aci: Aci, data: &'a [u8] },
    DontHave { aci: Aci, reason: u8 },
    Cancel(Aci),
    Padding(usize),
    Close(u8),
}

/// Parses every frame in one decrypted Noise message.
pub fn decode_frames(mut buf: &[u8]) -> Result<Vec<Frame<'_>>, u8> {
    const PROTOCOL_ERROR: u8 = 0x01;
    let mut frames = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 3 {
            return Err(PROTOCOL_ERROR);
        }
        let ty = buf[0];
        let len = u16::from_le_bytes([buf[1], buf[2]]) as usize;
        let p = buf.get(3..3 + len).ok_or(PROTOCOL_ERROR)?;
        let aci = || Aci::from_bytes(&p[..ACI_LEN]).map_err(|_| PROTOCOL_ERROR);
        frames.push(match (ty, len) {
            (0x01, n) if n > 0 && n % ACI_LEN == 0 && n / ACI_LEN <= 16 => Frame::Want(
                p.chunks(ACI_LEN).map(Aci::from_bytes).collect::<Result<_, _>>().map_err(|_| PROTOCOL_ERROR)?,
            ),
            (0x02, n) if n > ACI_LEN && n <= ACI_LEN + MAX_BLOCK_SIZE => {
                Frame::Block { aci: aci()?, data: &p[ACI_LEN..] }
            }
            (0x03, n) if n == ACI_LEN + 1 => Frame::DontHave { aci: aci()?, reason: p[ACI_LEN] },
            (0x04, n) if n == ACI_LEN => Frame::Cancel(aci()?),
            (0x05, n) => Frame::Padding(n),
            (0x0F, 1) => Frame::Close(p[0]),
            _ => return Err(PROTOCOL_ERROR),
        });
        buf = &buf[3 + len..];
    }
    Ok(frames)
}
```

### Rekeying

Each side counts the transport messages it sends and receives. After every `ANONSWAP_REKEY_INTERVAL` (1,024) messages in one direction, the sender calls `rekey_outgoing()` and the receiver calls `rekey_incoming()` at the same message boundary. No frame is needed, because both sides count the same messages. In `snow` this is `TransportState::rekey_outgoing` / `rekey_incoming`, which implement Noise `Rekey()`.

---

## Provider Behaviour

- **Root restriction.** A session may request only blocks that belong to the DAG of the root named in HELLO: the root itself, its index blocks and its leaves. The provider checks membership with a local index and answers `DONT_HAVE(NOT_FOUND)` for anything else. A consumer therefore cannot use a session for one file to probe whether the provider holds another.
- **Answer every WANT.** Each requested ACI gets exactly one `BLOCK` or `DONT_HAVE`. A `DONT_HAVE` MUST be sent within `ANONSWAP_DONT_HAVE_DEADLINE_S` (5 s); silence is never an answer.
- **FIFO with a cap.** WANTs are served in arrival order. More than `ANONSWAP_MAX_OUTSTANDING` (8) unanswered WANTs in one session are answered `DONT_HAVE(BUSY)`.
- **CANCEL.** If a cancelled block is not yet being sent, it is dropped from the queue without a reply. If it is already being sent, it completes.
- **Limits.** A provider accepts at most 32 concurrent inbound sessions per provider identity. Beyond that, it sends `CLOSE(BUSY)` right after the handshake.
- **Lifetime.** Sessions close with `CLOSE(TIMEOUT)` after 120 s idle or 600 s total.

## Consumer Behaviour

```
                       ┌─────────────────────────────────────────────┐
  wanted queue ───────►│ in flight ≤ window (2–6)                    │──► WANT frames (coalesced, ≤ 16 per frame)
                       │                                             │
  BLOCK received ─────►│ verify ACI → store → free slot → refill     │
  DONT_HAVE received ─►│ free slot → requeue on another provider     │
  stage timeout ──────►│ escalate (race another provider)            │
                       └─────────────────────────────────────────────┘
```

- **Window.** `window = clamp(ceil(srtt / transfer_time) + 1, 2, 6)`, with `transfer_time = 32 KiB / measured throughput`. See [Latency](latency.md#request-pipelining).
- **Several providers.** A consumer SHOULD fetch from up to 3 providers at once, each in its own session with its own window, and spread the leaf queue across them. That speeds up downloads and limits how much of one retrieval any single provider sees.
- **Bad data.** A `BLOCK` that fails ACI verification ends the session with `CLOSE(PROTOCOL_ERROR)`, and that provider is excluded for the rest of the retrieval.
- **Racing.** When the timeout chain races a block on a second provider and one copy arrives, the consumer sends `CANCEL` to the other.
- **Jitter.** The consumer SHOULD wait a random 0–2 s between finishing a DHT lookup and sending the first `HELLO`. This weakens timing correlation between the lookup and the fetch.

---

## Session Lifecycle

```
Consumer (Client session)                       Provider (Provider session)
   │                                                  │
   │  STREAM CONNECT <provider b33 destination>       │
   │─── HELLO(dht_key) ‖ msg1 [WANT(root)] ──────────►│ lookup dht_key → ACI; derive PSK
   │                                                  │ read msg1 (fails → silent close)
   │◄── msg2 [BLOCK(root)] ───────────────────────────│
   │  verify root, unwrap ReadCap, list leaves        │
   │─── WANT(leaf0, leaf1, leaf2) ───────────────────►│
   │◄── BLOCK(leaf0) ─────────────────────────────────│
   │─── WANT(leaf3) ─────────────────────────────────►│  (slot freed → refill)
   │◄── BLOCK(leaf1) ─────────────────────────────────│
   │◄── DONT_HAVE(leaf2, NOT_FOUND) ──────────────────│  → requeue leaf2 elsewhere
   │                    …                             │
   │─── CLOSE(OK) ───────────────────────────────────►│
```

If a session hits its 600 s cap partway through a retrieval, the consumer opens a new session to the same provider. If the current Client session is older than its own operation budget, it uses a fresh Client session from the pool.

---

## Traffic Shaping

`BLOCK` sizes reveal little, because almost every leaf is exactly 32,784 bytes. Root blocks and the final partial leaf have distinctive sizes. Providers MAY append a `PADDING` frame so that root and last-leaf messages are rounded up to the next 4 KiB, which hides small-file sizes from on-path observers of message lengths. Padding is optional because I2P already obscures message boundaries considerably through tunnel fragmentation.
