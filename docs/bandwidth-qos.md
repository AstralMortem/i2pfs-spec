# Bandwidth & QoS Management

---

## Goals

I2PFS shares an I2P router with other applications and with the router's own participating traffic. Bandwidth management has three goals:

1. Never starve the router: I2P's anonymity set depends on routers relaying other people's tunnels.
2. Serve the local user first. Their own retrievals beat background work.
3. Back off before the network forces it. I2P gives no explicit congestion signal, so I2PFS infers congestion and slows down early.

All shaping happens **in the application's send path**, before data reaches SAM. Through SAM an application cannot control how the router schedules or bundles traffic.

---

## Flow Control

AnonSwap is pull-only, so flow control lives entirely with the consumer:

- **Consumer window.** At most `window` (2–6) outstanding `WANT`s per session, sized from that session's measured RTT and throughput (see [Latency](latency.md#request-pipelining)). On a block timeout, `window = max(2, window / 2)`. Each block received on time grows the window by 1/window, up to the computed size (AIMD).
- **Provider cap.** At most `ANONSWAP_MAX_OUTSTANDING` (8) queued WANTs per session. Excess WANTs get `DONT_HAVE(BUSY)`.
- **Stream backpressure.** The I2P streaming library has its own window. A provider writes the next `BLOCK` only when the previous write has been accepted by the SAM socket; it never buffers more than one block ahead per session.

The v1.0 draft's provider-side `SEND_WINDOW` with `ACK` frames is gone. In a pull protocol, the arrival of a requested block already is the acknowledgement.

---

## Bandwidth Quotas

Each traffic class has a token bucket. Defaults:

| Class | Default | Covers |
|---|---|---|
| `download` | 24 KiB/s | The node's own retrievals (inbound `BLOCK`s) |
| `upload` | 16 KiB/s | Serving blocks to consumers and replicas |
| `replication` | 6 KiB/s | Repair and offer-driven fetches (a sub-quota of `download`) |
| `dht` | 2 KiB/s | All DHT RPCs and responses |

Bucket capacity is 3 × the largest message of its class (≈ 96 KiB for block classes, 30 KiB for DHT). Short bursts can therefore use idle capacity without exceeding the long-run rate.

```rust
pub struct TokenBucket {
    rate_bps: f64,
    capacity: f64,
    tokens: f64,
    last: std::time::Instant,
}

impl TokenBucket {
    pub fn new(rate_bps: f64, capacity: f64) -> Self {
        TokenBucket { rate_bps, capacity, tokens: capacity, last: std::time::Instant::now() }
    }

    /// Charges `bytes` and returns how long to wait before sending (zero = now).
    /// Tokens may go negative, so a large block is never starved by small ones.
    pub fn reserve(&mut self, bytes: usize) -> std::time::Duration {
        let now = std::time::Instant::now();
        let refill = now.duration_since(self.last).as_secs_f64() * self.rate_bps;
        self.tokens = (self.tokens + refill).min(self.capacity);
        self.last = now;
        self.tokens -= bytes as f64;
        if self.tokens >= 0.0 {
            std::time::Duration::ZERO
        } else {
            std::time::Duration::from_secs_f64(-self.tokens / self.rate_bps)
        }
    }
}
```

Operators SHOULD set the sum of I2PFS quotas below about 50 % of the router's configured share bandwidth.

---

## Priority Classes

The outbound scheduler serves queues in strict priority order. Within a class, sessions are served round-robin.

| Priority | Class | Traffic | Quota |
|---|---|---|---|
| **P0** | Control | Noise handshakes, `CLOSE`, `DONT_HAVE`, `RESULT` | Exempt (tiny, and latency-critical) |
| **P1** | Interactive | Everything that serves a retrieval the local user is waiting for: its DHT lookup, `WANT`s, `CANCEL`s | `download` / `dht` |
| **P2** | Serving | `BLOCK`s sent to other nodes' consumers | `upload` |
| **P3** | Maintenance | `PING`, `FIND_NODE` refresh, epoch announcements, `PUT_MP` republishing | `dht` |
| **P4** | Bulk | Replication fetches, repair, seeding beyond the first replica, GC-related I/O | `replication` / `upload` |

Strict priority could starve P4 completely. To prevent that, P4 is guaranteed 10 % of its class quota whenever it has work queued, unless the node is congested (see below).

!!! note "Serving vs. anonymity"
    A node that stops serving whenever its user downloads would make "this provider is slow right now" a signal that its operator is active. P2 therefore keeps at least 25 % of the `upload` quota even while P1 traffic is queued.

---

## Congestion Detection

The only congestion signals I2P exposes are indirect. I2PFS watches four of them:

| Signal | Threshold | Response |
|---|---|---|
| RTT inflation | Session `srtt` > 1.5 × its 10-minute minimum, sustained for 60 s | Window − 1 for that session; P4 rate −25 % |
| RPC timeout rate | > 20 % of DHT RPCs in the last 5 min | α capped at 1; P3 rate −50 %; P4 paused |
| Session failure rate | > 30 % of AnonSwap connects fail in the last 10 min | No new P4 sessions; P2 limited to 16 inbound sessions |
| Repeated `DONT_HAVE(BUSY)` | > 3 from one provider in a retrieval | Move that provider to the end of the list for this retrieval |

A response is reversed only after its signal has stayed below threshold for 120 s, which prevents oscillation. Thresholds compare a node against its own recent history, never against absolute values, so they work on slow and fast routers alike.

---

## Configuration

```toml
[bandwidth]
download_kib_s       = 24
upload_kib_s         = 16
replication_kib_s    = 6
dht_kib_s            = 2
window_max           = 6
coalesce_window_ms   = 50
coalesce_max_bytes   = 49152
serving_min_share    = 0.25   # P2 floor while P1 is busy
bulk_min_share       = 0.10   # P4 floor while not congested
```

See the [Implementation Guide](implementation.md#configuration-reference) for the full configuration file.
