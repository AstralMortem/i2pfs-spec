# Latency Optimization

---

## Overview

On I2P, latency comes mostly from **waiting**, not from moving bytes: tunnel builds (5–30 s), NetDB lookups (5–20 s), DHT hops (~1 s each, 30 s when a peer is dead) and round trips (0.5–2 s). The latency layer has one job: none of those waits should land on an operation's critical path more often than strictly necessary.

| Source of delay | Typical cost | Mitigation |
|---|---|---|
| Tunnel build | 5–30 s | Sessions and tunnel pools created ahead of time; spare Client sessions |
| LeaseSet lookup | 5–20 s | Destinations carried in `NodeList`s; LeaseSet bundled with first message; b33 lookups cached per epoch |
| Dead DHT peer | 10–30 s | Adaptive RPC timeouts; α widens after the first reply |
| Per-leaf lookups | N × 60 s | Only roots are looked up; leaves come from the root's providers |
| Request/response round trips | 0.5–2 s each | 0-RTT `WANT` in the handshake; pipelining; frame coalescing |
| Slow or silent provider | up to ∞ | Timeout escalation and racing across providers |

---

## Tunnel Pools

The I2P router builds and replaces tunnels by itself; it starts building replacements well before the 10-minute expiry. I2PFS controls tunnel pools only through I2CP session options, and its responsibility is to **keep sessions alive and sized correctly**:

| Session | `inbound.quantity` | `outbound.quantity` | `*.backupQuantity` | Notes |
|---|---|---|---|---|
| DHT | 3 | 3 | 1 | Many small datagrams to many peers |
| Provider | 3 | 2 | 1 | Inbound-heavy: receives WANTs, sends blocks |
| Client (each) | 2 | 2 | 0 | Short-lived; two of each so one failed tunnel does not stall a retrieval |
| Seed | 2 | 2 | 0 | |

`inbound.length` and `outbound.length` stay at the router default of 3 hops and MUST NOT be set below 2. Long-lived sessions set `i2cp.reduceOnIdle=false`, so the router does not shrink their pools during quiet periods and then rebuild them just when a request arrives.

## Client Session Pool

Every retrieval, publication and pointer update uses a **new** Client Destination (see [Identity](identity-anonymity.md)). Creating one costs 2–10 s for the SAM session plus 5–30 s for tunnels, so doing it on demand would add up to 40 s to every operation. Instead, the node keeps `CLIENT_SPARE_SESSIONS` (2) fully built Client sessions on standby:

```rust
pub struct ClientPool {
    ready: tokio::sync::mpsc::Receiver<ClientSession>,
}

impl ClientPool {
    pub fn start(sam: SamConfig, spares: usize) -> Self {
        let (tx, ready) = tokio::sync::mpsc::channel(spares);
        tokio::spawn(async move {
            loop {
                // Blocks while `spares` sessions are already waiting.
                let permit = match tx.reserve().await {
                    Ok(p) => p,
                    Err(_) => return, // pool dropped
                };
                match ClientSession::create(&sam).await {
                    Ok(s) => {
                        s.wait_tunnels_ready().await; // first lease published locally
                        permit.send(s);
                    }
                    Err(e) => {
                        tracing::warn!(%e, "client session build failed; retrying");
                        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    }
                }
            }
        });
        ClientPool { ready }
    }

    /// Takes a pre-built session; the background task immediately starts building its replacement.
    pub async fn take(&mut self) -> Option<ClientSession> {
        self.ready.recv().await
    }
}
```

A spare that has waited longer than 30 minutes is closed and replaced, so no Client Destination lives long enough to become a stable identifier. Closing spares is cheap compared with the anonymity it preserves.

---

## Request Pipelining

Consumers MUST pipeline block requests. Waiting for each block before requesting the next one costs a full round trip per block.

```
Sequential (10 blocks, 800 ms RTT, 2 s transfer each):
  WANT₀ ─800ms─ BLOCK₀ (2s) ─ WANT₁ ─800ms─ BLOCK₁ (2s) …     ≈ 28 s

Pipelined (window = 2):
  WANT₀ WANT₁ ─800ms─ BLOCK₀ (2s) ─ BLOCK₁ (2s) …             ≈ 20.8 s
                      └─ slot freed → WANT₂ already in flight
```

Once the pipe is full, total time ≈ one RTT + N × transfer time. The window is sized to cover the bandwidth-delay product, plus one block of slack:

```rust
/// srtt from the session's own measurements; bandwidth = observed bytes/s.
pub fn window_size(srtt_ms: f64, bandwidth_bps: f64) -> usize {
    let transfer_ms = 32_768.0 * 1000.0 / bandwidth_bps.max(1.0);
    ((srtt_ms / transfer_ms).ceil() as usize + 1).clamp(2, 6)
}
```

| RTT | Throughput | Transfer per block | Window |
|---|---|---|---|
| 800 ms | 16 KiB/s | 2,000 ms | 2 |
| 2,000 ms | 32 KiB/s | 1,000 ms | 3 |
| 5,000 ms | 64 KiB/s | 500 ms | 6 (cap) |

The cap of 6 (192 KiB in flight) exists because, at typical I2P rates, a deeper queue only adds delay inside the tunnels. It increases the time to notice a failed provider and does not improve throughput.

!!! note "v1.0 draft erratum"
    The v1.0 formula computed the transfer time as `(32768 × 8) / (kbps × 1000)`, which gives **seconds** (and expects kilobits), then used the result as milliseconds. v1.1 uses bytes per second throughout.

---

## Timeout Escalation

A single fixed timeout either gives up on slow-but-working providers or waits forever on dead ones. I2PFS escalates instead: it adds parallel providers over time, and the first valid copy wins.

| Elapsed since WANT | Action |
|---|---|
| 0 s | Request from provider P₁ |
| 30 s | Also request from P₂; keep waiting for P₁ |
| 60 s | Also request from P₃ |
| on any `DONT_HAVE` or session failure | Escalate to the next provider **immediately**, without waiting for the stage timer |
| 90 s, no copy | New `GET_PROVIDERS` lookup (the list may be stale after an epoch change); continue with fresh providers |
| 120 s without progress on the retrieval | Suspend: persist the checkpoint and return `RETRIEVAL_STALLED`; the caller may resume later |

The stage timer for a pipelined request starts when that request reaches the head of the provider's queue, not when it was sent. Otherwise the fourth request in a window would time out just from waiting behind the first three. In practice: `deadline = sent_at + 30 s + queue_position × transfer_time`.

```rust
/// Races providers with staged escalation; the first verified copy wins.
pub async fn fetch_with_escalation<F, Fut>(providers: &[Contact], stage: Duration, fetch: F) -> Option<Vec<u8>>
where
    F: Fn(Contact) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<u8>>>,
{
    let mut racing = FuturesUnordered::new();
    let mut next = providers.iter().take(3);
    let mut escalate_at = Instant::now();
    loop {
        if Instant::now() >= escalate_at {
            if let Some(p) = next.next() {
                racing.push(fetch(p.clone()));
                escalate_at = Instant::now() + stage;
            } else if racing.is_empty() {
                return None;
            }
        }
        tokio::select! {
            Some(res) = racing.next() => {
                if res.is_some() {
                    return res;
                }
                escalate_at = Instant::now(); // failed fast: escalate now
            }
            _ = sleep(escalate_at.saturating_duration_since(Instant::now())), if next.len() > 0 => {}
            else => return None,
        }
    }
}
```

Here `fetch` returns `Some` only for a block that has passed ACI verification. When a race is won, the losing requests are cancelled with `CANCEL` frames as their futures are dropped.

---

## Root-Only Lookup

Only root ACIs are announced in the DHT. A provider that announces a root MUST hold the entire DAG. So once a consumer has providers for the root, it already has providers for every leaf, and no further lookups are needed. For a 1 GiB file, that replaces 32,768 lookups of 20–90 s each with one.

The root lookup itself is the main cost of a cold retrieval:

| Step | Typical |
|---|---|
| `GET_PROVIDERS`, 3–4 hops, α = 1 then 3 | 15–60 s |
| b33 → LeaseSet resolution for the first provider | 5–20 s (cached afterwards for the epoch) |
| Stream connect + handshake with 0-RTT `WANT(root)` | 1–2 RTT |

---

## Frame Coalescing

Frames bound for the same AnonSwap stream that become ready within `COALESCE_WINDOW_MS` (50 ms) are packed into one Noise transport message, up to `COALESCE_MAX_BYTES` (48 KiB). Typical results:

- A burst of `WANT`s after the root arrives becomes one `WANT` frame of up to 16 ACIs (3 + 576 bytes) instead of 16 messages.
- `CANCEL`s and the next `WANT` share a message.
- A provider packs a `DONT_HAVE` with the next `BLOCK`.

Frames on the P0 path (`CLOSE` and handshake messages) skip the coalescing delay.

---

## Prefetch for Streaming Reads

Applications that read sequentially, such as media players or archive extractors, can use a streaming read API. It keeps the pipeline filled ahead of the read cursor rather than downloading in arbitrary order:

```
prefetch_depth = window_size(srtt, bandwidth)   (the same 2–6 blocks)
on read(offset):
    ensure chunks [offset / 32768, offset / 32768 + prefetch_depth) are requested
    block until chunk offset / 32768 is available
```

Prefetched blocks are stored as `CACHED` content, which follows the normal 7-day retention.

---

## Expected Latency

| Operation | Typical | Worst case |
|---|---|---|
| Inline file (≤ 32 KiB), cold | 25–70 s | 120 s |
| 1 MiB file, cold | 35–90 s | 150 s |
| 1 MiB file, provider list cached | 10–30 s | 60 s |
| Resolve a Mutable Pointer | 15–60 s | 120 s |
| Publish: `put()` returns | < 1 s (local only) | — |
| Publish: first replica complete (1 MiB) | 2–8 min (includes 0–300 s jitter) | 30 min |
